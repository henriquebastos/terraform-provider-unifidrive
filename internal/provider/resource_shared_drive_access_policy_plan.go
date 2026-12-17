package provider

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

func (r *sharedDriveAccessPolicyResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		resp.Diagnostics.AddWarning(
			"Access policy will only be detached from state",
			"Destroying unifidrive_shared_drive_access_policy only removes it from Terraform/OpenTofu state and does NOT revoke existing NAS permissions, "+
				"preventing accidental mass revocation. To revoke permissions, update `members`/`groups` on this policy or destroy an individual `unifidrive_shared_drive_access_grant`.",
		)
		return
	}

	var plan sharedDriveAccessPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	proposedMembers, proposedGroups, setsKnown := extractKnownAccessPolicySets(ctx, plan.Members, plan.Groups, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	knownProposedGroups := extractKnownProposedGroups(plan.Groups)

	if req.State.Raw.IsNull() {
		if r.c == nil || plan.SharedDriveID.IsNull() || plan.SharedDriveID.IsUnknown() {
			return
		}
		driveID := plan.SharedDriveID.ValueString()
		analysis, err := r.c.GetSharedDriveAccessAnalysis(ctx, driveID)
		if err != nil {
			appendClientError(&resp.Diagnostics, diagContext{
				Action:       "inspect shared drive access policy",
				ResourceType: "unifidrive_shared_drive_access_policy",
				ResourceID:   driveID,
				Secrets:      r.secrets,
			}, err)
			return
		}
		if setsKnown {
			if err := checkCreateAccessPolicyBaseline(analysis, proposedMembers, proposedGroups); err != nil {
				resp.Diagnostics.AddError("Existing access policy differs on NAS", err.Error())
				return
			}
		}
		if !plan.RequireExclusivityProof.IsUnknown() && plan.RequireExclusivityProof.ValueBool() {
			checkExclusivityProof(analysis, knownProposedGroups, &resp.Diagnostics)
		}
		return
	}

	var state sharedDriveAccessPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !plan.SharedDriveID.IsUnknown() && plan.SharedDriveID.ValueString() != state.SharedDriveID.ValueString() {
		resp.Diagnostics.AddAttributeError(
			path.Root("shared_drive_id"),
			"shared_drive_id is immutable",
			fmt.Sprintf("Cannot move an access policy from shared drive %q to %q. Create a separate access policy resource for the other shared drive.",
				state.SharedDriveID.ValueString(), plan.SharedDriveID.ValueString()),
		)
		return
	}
	if r.c == nil || state.SharedDriveID.IsNull() || state.SharedDriveID.IsUnknown() {
		return
	}

	driveID := state.SharedDriveID.ValueString()
	analysis, err := r.c.GetSharedDriveAccessAnalysis(ctx, driveID)
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "inspect shared drive access policy",
			ResourceType: "unifidrive_shared_drive_access_policy",
			ResourceID:   driveID,
			Secrets:      r.secrets,
		}, err)
		return
	}

	if !plan.RequireExclusivityProof.IsUnknown() && plan.RequireExclusivityProof.ValueBool() {
		checkExclusivityProof(analysis, knownProposedGroups, &resp.Diagnostics)
		if resp.Diagnostics.HasError() {
			return
		}
	}

	isUpdate := !req.Plan.Raw.Equal(req.State.Raw)
	liveDigest := client.AccessPolicyDigest(driveID, analysis.DirectUsers, analysis.DirectGroups)

	var priorDigest string
	if isUpdate {
		priorDigest = requirePrivateDigest(ctx, nonNilPrivateReader(req.Private), privateKeyAccessPolicyDigest, &resp.Diagnostics)
	} else {
		priorDigest, _ = getOptionalPrivateDigest(ctx, nonNilPrivateReader(req.Private), privateKeyAccessPolicyDigest, &resp.Diagnostics)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	if isUpdate && priorDigest != "" && liveDigest != priorDigest {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "plan shared drive access policy update",
			ResourceType: "unifidrive_shared_drive_access_policy",
			ResourceID:   driveID,
			Secrets:      r.secrets,
		}, &client.Error{
			Kind:    client.KindPreconditionFailed,
			Code:    "precondition_failed",
			Path:    "/drives/" + driveID + "/members",
			Message: fmt.Sprintf("access policy for drive %q (%s) changed on the NAS since plan (expected digest %s, got %s)", analysis.DriveName, driveID, priorDigest, liveDigest),
			Detail:  "Re-run plan to refresh access policy state before applying.",
		})
		return
	}

	if isUpdate {
		setPrivateString(ctx, nonNilPrivateWriter(resp.Private), privateKeyAccessPolicyDigest, liveDigest, &resp.Diagnostics)
	}
}

func checkCreateAccessPolicyBaseline(live client.SharedDriveAccessAnalysis, desiredMembers []client.DriveMember, desiredGroups []client.DriveGroup) error {
	if len(live.DirectUsers) == 0 && len(live.DirectGroups) == 0 {
		return nil
	}
	liveDigest := client.AccessPolicyDigest(live.DriveID, live.DirectUsers, live.DirectGroups)
	wantDigest := client.AccessPolicyDigest(live.DriveID, desiredMembers, desiredGroups)
	if liveDigest == wantDigest {
		return nil
	}
	return fmt.Errorf(
		"shared drive %q (%s) already has %d direct user grant(s) and %d direct group grant(s) on the NAS that differ from this configuration: "+
			"to prevent silently overwriting or revoking existing permissions, import the existing policy first (`tofu import unifidrive_shared_drive_access_policy.<name> %s`) and review the plan before applying",
		live.DriveName, live.DriveID, len(live.DirectUsers), len(live.DirectGroups), live.DriveID,
	)
}

func checkExclusivityProof(a client.SharedDriveAccessAnalysis, proposedGroups []client.DriveGroup, diags *diag.Diagnostics) {
	unverifiableSet := make(map[string]bool, len(a.UnverifiableChannels))
	for _, ch := range a.UnverifiableChannels {
		unverifiableSet[ch] = true
	}
	for _, ch := range a.UnverifiableProposedGroups(proposedGroups) {
		unverifiableSet[ch] = true
	}
	unverifiable := make([]string, 0, len(unverifiableSet))
	for ch := range unverifiableSet {
		unverifiable = append(unverifiable, ch)
	}
	sort.Strings(unverifiable)

	var reasons []string
	if !a.ExclusivityVerifiable || len(unverifiable) > 0 {
		reasons = append(reasons, fmt.Sprintf("access exclusivity is not fully verifiable (unverifiable channels: %s)", strings.Join(unverifiable, ", ")))
	}
	if len(a.NFSExports) > 0 {
		clients := make([]string, 0, len(a.NFSExports))
		for _, e := range a.NFSExports {
			clients = append(clients, fmt.Sprintf("%s (%s)", e.Client, e.Permission))
		}
		reasons = append(reasons, fmt.Sprintf("active NFS exports exist outside RBAC: %s", strings.Join(clients, ", ")))
	}
	if len(a.PublicLinks) > 0 {
		reasons = append(reasons, fmt.Sprintf("%d active public file-sharing link(s) are attributed to this shared drive", len(a.PublicLinks)))
	}
	if len(reasons) > 0 {
		diags.AddAttributeError(
			path.Root("require_exclusivity_proof"),
			"Exclusivity proof failed",
			fmt.Sprintf("Shared drive %q (%s) failed require_exclusivity_proof: %s.", a.DriveName, a.DriveID, strings.Join(reasons, "; ")),
		)
	}
}
