package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

const privateKeyAccessGrantDigest = "access_grant_digest"

var (
	_ resource.ResourceWithConfigure      = (*sharedDriveAccessGrantResource)(nil)
	_ resource.ResourceWithImportState    = (*sharedDriveAccessGrantResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*sharedDriveAccessGrantResource)(nil)
	_ resource.ResourceWithValidateConfig = (*sharedDriveAccessGrantResource)(nil)
)

// sharedDriveAccessGrantResource: resource "unifidrive_shared_drive_access_grant".
//
// Additive, surgical single-principal RBAC grant for a shared drive:
//   - Preserves all other user and group grants on the shared drive.
//   - First-time `Create` fails closed if this principal already holds a
//     differing role on the NAS (requiring `import` first) and passes the
//     verified baseline `AccessGrantDigest` to `UpsertDriveAccessGrant`.
//   - Scoped TOCTOU digest covers ONLY this (shared_drive_id, principal_type,
//     principal_id) tuple so concurrent grants on the same drive never conflict.
//   - `Delete` requires a valid `AccessGrantDigest` whenever the parent drive
//     exists and revokes ONLY this principal; if the parent drive has already
//     vanished (`ErrDriveNotFound`), emits a warning and detaches cleanly
//     without deadlocking.
type sharedDriveAccessGrantResource struct {
	c       *client.Client
	secrets []string
}

type sharedDriveAccessGrantModel struct {
	ID            types.String `tfsdk:"id"`
	SharedDriveID types.String `tfsdk:"shared_drive_id"`
	PrincipalType types.String `tfsdk:"principal_type"`
	PrincipalID   types.String `tfsdk:"principal_id"`
	Role          types.String `tfsdk:"role"`
}

func newSharedDriveAccessGrantResource() resource.Resource {
	return &sharedDriveAccessGrantResource{}
}

func (r *sharedDriveAccessGrantResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_shared_drive_access_grant"
}

func (r *sharedDriveAccessGrantResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	const (
		descResource = "Manages a single additive RBAC access grant for one user or group on a UniFi Drive shared drive.\n\n" +
			"All operations are surgical: granting, updating, or revoking this principal preserves every other user and group grant on the drive. " +
			"Do not combine this resource with `unifidrive_shared_drive_access_policy` on the same shared drive.\n\n" +
			"**Adopt before overwriting**: creating a new `unifidrive_shared_drive_access_grant` when the principal already holds a differing role on the NAS is rejected; " +
			"import the existing grant first (`tofu import unifidrive_shared_drive_access_grant.<name> <shared_drive_id>:<principal_type>:<principal_id>`).\n\n" +
			"**Fail-closed parent checks**: if the parent shared drive disappears, `Read` fails closed instead of silently proposing recreation. " +
			"If the parent drive exists and only this single grant was revoked externally, `Read` removes this grant from state so the next plan proposes re-creating it. " +
			"If the parent drive is already gone during `Delete`, the provider emits a warning and removes the grant from state cleanly without deadlocking."
		descID            = "Composite identifier `<shared_drive_id>:<principal_type>:<principal_id>`. Import using this exact format."
		descDriveID       = "ID of the shared drive. Immutable after creation."
		descPrincipalType = "Principal kind: `user` or `group`. Immutable after creation."
		descPrincipalID   = "UniFi OS user unique ID (when `principal_type = \"user\"`) or group ID (when `principal_type = \"group\"`). Immutable after creation."
		descRole          = "Drive 4.6.4 RBAC role: `admin`, `owner`, `editor`, or `viewer`."
	)
	resp.Schema = schema.Schema{
		Description:         descResource,
		MarkdownDescription: descResource,
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				Description:         descID,
				MarkdownDescription: descID,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"shared_drive_id": schema.StringAttribute{
				Required:            true,
				Description:         descDriveID,
				MarkdownDescription: descDriveID,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"principal_type": schema.StringAttribute{
				Required:            true,
				Description:         descPrincipalType,
				MarkdownDescription: descPrincipalType,
				Validators:          []validator.String{stringvalidator.OneOf(client.PrincipalTypeUser, client.PrincipalTypeGroup)},
			},
			"principal_id": schema.StringAttribute{
				Required:            true,
				Description:         descPrincipalID,
				MarkdownDescription: descPrincipalID,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"role": schema.StringAttribute{
				Required:            true,
				Description:         descRole,
				MarkdownDescription: descRole,
				Validators:          []validator.String{stringvalidator.OneOf(client.RoleAdmin, client.RoleOwner, client.RoleEditor, client.RoleViewer)},
			},
		},
	}
}

func (r *sharedDriveAccessGrantResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c, r.secrets = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *sharedDriveAccessGrantResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg sharedDriveAccessGrantModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	validateNoOuterWhitespaceID(cfg.SharedDriveID, path.Root("shared_drive_id"), "shared_drive_id", &resp.Diagnostics)
	validateNoOuterWhitespaceID(cfg.PrincipalID, path.Root("principal_id"), "principal_id", &resp.Diagnostics)
}

func (r *sharedDriveAccessGrantResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	// Destroy plan: require valid prior digest when parent exists, or warn cleanly when parent vanished.
	if req.Plan.Raw.IsNull() {
		var state sharedDriveAccessGrantModel
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
		if resp.Diagnostics.HasError() || r.c == nil || state.SharedDriveID.IsNull() || state.SharedDriveID.IsUnknown() {
			return
		}
		driveID := state.SharedDriveID.ValueString()
		pType := state.PrincipalType.ValueString()
		pID := state.PrincipalID.ValueString()

		live, err := r.c.LookupSharedDriveByID(ctx, driveID, "")
		if err != nil {
			if errors.Is(err, client.ErrDriveNotFound) {
				resp.Diagnostics.AddWarning(
					"Parent shared drive not found",
					fmt.Sprintf("Shared drive %q is no longer present on the NAS; destroying this access grant will detach it from state without calling the NAS.", driveID),
				)
				return
			}
			appendClientError(&resp.Diagnostics, diagContext{
				Action:       "inspect shared drive before revoking access grant",
				ResourceType: "unifidrive_shared_drive_access_grant",
				ResourceID:   driveID,
				Secrets:      r.secrets,
			}, err)
			return
		}
		exists, liveRole := lookupGrantInDrive(live, pType, pID)
		liveDigest := client.AccessGrantDigest(driveID, pType, pID, exists, liveRole)
		priorDigest := requirePrivateDigest(ctx, nonNilPrivateReader(req.Private), privateKeyAccessGrantDigest, &resp.Diagnostics)
		if resp.Diagnostics.HasError() {
			return
		}
		if liveDigest != priorDigest {
			appendClientError(&resp.Diagnostics, diagContext{
				Action:       "plan access grant revocation",
				ResourceType: "unifidrive_shared_drive_access_grant",
				ResourceID:   driveID,
				Secrets:      r.secrets,
			}, &client.Error{
				Kind:    client.KindPreconditionFailed,
				Code:    "precondition_failed",
				Path:    "/drives/" + driveID + "/members",
				Message: fmt.Sprintf("access grant (%s %q) on drive %s changed on the NAS since plan (expected digest %s, got %s)", pType, pID, driveID, priorDigest, liveDigest),
				Detail:  "Re-run plan to refresh grant state before revoking.",
			})
			return
		}
		setPrivateString(ctx, nonNilPrivateWriter(resp.Private), privateKeyAccessGrantDigest, liveDigest, &resp.Diagnostics)
		return
	}

	var plan sharedDriveAccessGrantModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if req.State.Raw.IsNull() {
		if r.c == nil || plan.SharedDriveID.IsNull() || plan.SharedDriveID.IsUnknown() {
			return
		}
		driveID := plan.SharedDriveID.ValueString()
		live, err := r.c.LookupSharedDriveByID(ctx, driveID, "")
		if err != nil {
			appendClientError(&resp.Diagnostics, diagContext{
				Action:       "verify parent shared drive for access grant",
				ResourceType: "unifidrive_shared_drive_access_grant",
				ResourceID:   driveID,
				Secrets:      r.secrets,
			}, err)
			return
		}
		if !plan.PrincipalType.IsUnknown() && !plan.PrincipalID.IsUnknown() && !plan.Role.IsUnknown() {
			if err := checkCreateAccessGrantBaseline(live, plan.PrincipalType.ValueString(), plan.PrincipalID.ValueString(), plan.Role.ValueString()); err != nil {
				resp.Diagnostics.AddError("Existing access grant differs on NAS", err.Error())
			}
		}
		return
	}

	var state sharedDriveAccessGrantModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if !plan.SharedDriveID.IsUnknown() && plan.SharedDriveID.ValueString() != state.SharedDriveID.ValueString() {
		resp.Diagnostics.AddAttributeError(path.Root("shared_drive_id"), "shared_drive_id is immutable",
			"Cannot change shared_drive_id on an existing access grant. Destroy this grant and create a new one instead.")
		return
	}
	if !plan.PrincipalType.IsUnknown() && plan.PrincipalType.ValueString() != state.PrincipalType.ValueString() {
		resp.Diagnostics.AddAttributeError(path.Root("principal_type"), "principal_type is immutable",
			"Cannot change principal_type on an existing access grant. Destroy this grant and create a new one instead.")
		return
	}
	if !plan.PrincipalID.IsUnknown() && plan.PrincipalID.ValueString() != state.PrincipalID.ValueString() {
		resp.Diagnostics.AddAttributeError(path.Root("principal_id"), "principal_id is immutable",
			"Cannot change principal_id on an existing access grant. Destroy this grant and create a new one instead.")
		return
	}

	if r.c == nil || state.SharedDriveID.IsNull() || state.SharedDriveID.IsUnknown() {
		return
	}
	driveID := state.SharedDriveID.ValueString()
	pType := state.PrincipalType.ValueString()
	pID := state.PrincipalID.ValueString()

	live, err := r.c.LookupSharedDriveByID(ctx, driveID, "")
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "inspect shared drive access grant",
			ResourceType: "unifidrive_shared_drive_access_grant",
			ResourceID:   driveID,
			Secrets:      r.secrets,
		}, err)
		return
	}

	isUpdate := !req.Plan.Raw.Equal(req.State.Raw)
	exists, liveRole := lookupGrantInDrive(live, pType, pID)
	liveDigest := client.AccessGrantDigest(driveID, pType, pID, exists, liveRole)

	var priorDigest string
	if isUpdate {
		priorDigest = requirePrivateDigest(ctx, nonNilPrivateReader(req.Private), privateKeyAccessGrantDigest, &resp.Diagnostics)
	} else {
		priorDigest, _ = getOptionalPrivateDigest(ctx, nonNilPrivateReader(req.Private), privateKeyAccessGrantDigest, &resp.Diagnostics)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	if isUpdate && priorDigest != "" && liveDigest != priorDigest {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "plan shared drive access grant update",
			ResourceType: "unifidrive_shared_drive_access_grant",
			ResourceID:   driveID,
			Secrets:      r.secrets,
		}, &client.Error{
			Kind:    client.KindPreconditionFailed,
			Code:    "precondition_failed",
			Path:    "/drives/" + driveID + "/members",
			Message: fmt.Sprintf("access grant (%s %q) on drive %s changed on the NAS since plan (expected digest %s, got %s)", pType, pID, driveID, priorDigest, liveDigest),
			Detail:  "Re-run plan to refresh grant state before applying.",
		})
		return
	}

	if isUpdate {
		setPrivateString(ctx, nonNilPrivateWriter(resp.Private), privateKeyAccessGrantDigest, liveDigest, &resp.Diagnostics)
	}
}

func (r *sharedDriveAccessGrantResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.c == nil {
		resp.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	var plan sharedDriveAccessGrantModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	driveID := plan.SharedDriveID.ValueString()
	pType := plan.PrincipalType.ValueString()
	pID := plan.PrincipalID.ValueString()
	role := plan.Role.ValueString()

	live, err := r.c.LookupSharedDriveByID(ctx, driveID, "")
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "inspect shared drive baseline before creating access grant",
			ResourceType: "unifidrive_shared_drive_access_grant",
			ResourceID:   driveID,
			Secrets:      r.secrets,
		}, err)
		return
	}
	if err := checkCreateAccessGrantBaseline(live, pType, pID, role); err != nil {
		resp.Diagnostics.AddError("Existing access grant differs on NAS", err.Error())
		return
	}

	exists, liveRole := lookupGrantInDrive(live, pType, pID)
	baselineDigest := client.AccessGrantDigest(driveID, pType, pID, exists, liveRole)
	if _, err := r.c.UpsertDriveAccessGrant(ctx, driveID, pType, pID, role, baselineDigest); err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "create shared drive access grant",
			ResourceType: "unifidrive_shared_drive_access_grant",
			ResourceID:   driveID,
			Secrets:      r.secrets,
		}, err)
		return
	}

	plan.ID = types.StringValue(formatAccessGrantID(driveID, pType, pID))
	setPrivateString(ctx, nonNilPrivateWriter(resp.Private), privateKeyAccessGrantDigest, client.AccessGrantDigest(driveID, pType, pID, true, role), &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *sharedDriveAccessGrantResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.c == nil {
		resp.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	var state sharedDriveAccessGrantModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	driveID := state.SharedDriveID.ValueString()
	pType := state.PrincipalType.ValueString()
	pID := state.PrincipalID.ValueString()

	// Fail closed if the parent shared drive vanished (NEVER RemoveResource).
	live, err := r.c.LookupSharedDriveByID(ctx, driveID, "")
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "read shared drive access grant",
			ResourceType: "unifidrive_shared_drive_access_grant",
			ResourceID:   driveID,
			Secrets:      r.secrets,
		}, err)
		return
	}

	exists, liveRole := lookupGrantInDrive(live, pType, pID)
	if !exists {
		// Parent drive still exists, and ONLY this grant was revoked externally:
		// remove the grant from state so the next plan proposes re-creating it.
		resp.State.RemoveResource(ctx)
		return
	}

	state.ID = types.StringValue(formatAccessGrantID(driveID, pType, pID))
	state.Role = types.StringValue(liveRole)
	setPrivateString(ctx, nonNilPrivateWriter(resp.Private), privateKeyAccessGrantDigest, client.AccessGrantDigest(driveID, pType, pID, true, liveRole), &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *sharedDriveAccessGrantResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.c == nil {
		resp.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	var plan, state sharedDriveAccessGrantModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if plan.SharedDriveID.ValueString() != state.SharedDriveID.ValueString() ||
		plan.PrincipalType.ValueString() != state.PrincipalType.ValueString() ||
		plan.PrincipalID.ValueString() != state.PrincipalID.ValueString() {
		resp.Diagnostics.AddError("Immutable access grant identity",
			"shared_drive_id, principal_type, and principal_id cannot be modified on an existing access grant.")
		return
	}

	expectedDigest := requirePrivateDigest(ctx, nonNilPrivateReader(req.Private), privateKeyAccessGrantDigest, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	driveID := state.SharedDriveID.ValueString()
	pType := state.PrincipalType.ValueString()
	pID := state.PrincipalID.ValueString()
	role := plan.Role.ValueString()

	if _, err := r.c.UpsertDriveAccessGrant(ctx, driveID, pType, pID, role, expectedDigest); err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "update shared drive access grant",
			ResourceType: "unifidrive_shared_drive_access_grant",
			ResourceID:   driveID,
			Secrets:      r.secrets,
		}, err)
		return
	}

	plan.ID = types.StringValue(formatAccessGrantID(driveID, pType, pID))
	setPrivateString(ctx, nonNilPrivateWriter(resp.Private), privateKeyAccessGrantDigest, client.AccessGrantDigest(driveID, pType, pID, true, role), &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *sharedDriveAccessGrantResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if r.c == nil {
		resp.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	var state sharedDriveAccessGrantModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	driveID := state.SharedDriveID.ValueString()
	pType := state.PrincipalType.ValueString()
	pID := state.PrincipalID.ValueString()

	// Check whether parent drive exists first: confirmed ErrDriveNotFound
	// detaches cleanly with warning (no deadlock), whereas an existing parent
	// MUST carry a valid private precondition digest before revoking.
	if _, err := r.c.LookupSharedDriveByID(ctx, driveID, ""); err != nil {
		if errors.Is(err, client.ErrDriveNotFound) {
			resp.Diagnostics.AddWarning(
				"Parent shared drive not found during grant revoke",
				fmt.Sprintf("Shared drive %q was not found on the NAS; removing access grant (%s %q) from state cleanly.", driveID, pType, pID),
			)
			return
		}
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "verify parent shared drive before revoking access grant",
			ResourceType: "unifidrive_shared_drive_access_grant",
			ResourceID:   driveID,
			Secrets:      r.secrets,
		}, err)
		return
	}

	expectedDigest := requirePrivateDigest(ctx, nonNilPrivateReader(req.Private), privateKeyAccessGrantDigest, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	err := r.c.RevokeDriveAccessGrant(ctx, driveID, pType, pID, expectedDigest)
	if err != nil {
		if errors.Is(err, client.ErrDriveNotFound) {
			resp.Diagnostics.AddWarning(
				"Parent shared drive not found during grant revoke",
				fmt.Sprintf("Shared drive %q was not found on the NAS; removing access grant (%s %q) from state cleanly.", driveID, pType, pID),
			)
			return
		}
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "revoke shared drive access grant",
			ResourceType: "unifidrive_shared_drive_access_grant",
			ResourceID:   driveID,
			Secrets:      r.secrets,
		}, err)
	}
}

func (r *sharedDriveAccessGrantResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	parts := strings.Split(req.ID, ":")
	if len(parts) != 3 ||
		strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[0]) != parts[0] ||
		(parts[1] != client.PrincipalTypeUser && parts[1] != client.PrincipalTypeGroup) ||
		strings.TrimSpace(parts[2]) == "" || strings.TrimSpace(parts[2]) != parts[2] {
		resp.Diagnostics.AddError(
			"Invalid access grant import ID",
			"Expected format `<shared_drive_id>:<principal_type>:<principal_id>` without whitespace padding where `principal_type` is `user` or `group`.",
		)
		return
	}
	driveID, pType, pID := parts[0], parts[1], parts[2]
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), formatAccessGrantID(driveID, pType, pID))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("shared_drive_id"), driveID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("principal_type"), pType)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("principal_id"), pID)...)
}

func checkCreateAccessGrantBaseline(live client.Drive, principalType, principalID, desiredRole string) error {
	exists, liveRole := lookupGrantInDrive(live, principalType, principalID)
	if !exists || liveRole == desiredRole {
		return nil
	}
	return fmt.Errorf(
		"access grant for %s %q on shared drive %q (%s) already exists on the NAS with role %q (planned %q): "+
			"import the existing grant first (`tofu import unifidrive_shared_drive_access_grant.<name> %s`) instead of overwriting it via Create",
		principalType, principalID, live.Name, live.ID, liveRole, desiredRole, formatAccessGrantID(live.ID, principalType, principalID),
	)
}

func formatAccessGrantID(driveID, principalType, principalID string) string {
	return driveID + ":" + principalType + ":" + principalID
}

func lookupGrantInDrive(d client.Drive, principalType, principalID string) (bool, string) {
	if principalType == client.PrincipalTypeUser {
		for _, m := range d.Members {
			if m.ID == principalID {
				return true, m.Role
			}
		}
		return false, ""
	}
	for _, g := range d.Groups {
		if g.ID == principalID {
			return true, g.Role
		}
	}
	return false, ""
}
