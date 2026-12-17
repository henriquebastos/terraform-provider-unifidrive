package provider

import (
	"context"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

const privateKeyAccessPolicyDigest = "access_policy_digest"

var (
	_ resource.ResourceWithConfigure      = (*sharedDriveAccessPolicyResource)(nil)
	_ resource.ResourceWithImportState    = (*sharedDriveAccessPolicyResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*sharedDriveAccessPolicyResource)(nil)
	_ resource.ResourceWithValidateConfig = (*sharedDriveAccessPolicyResource)(nil)
)

// sharedDriveAccessPolicyResource: resource "unifidrive_shared_drive_access_policy".
//
// Authoritative RBAC ACL management for one shared drive:
//   - Both `members` and `groups` are required sets so omitting either cannot
//     accidentally wipe permissions. Pass explicit `[]` for empty sets.
//   - First-time `Create` fails closed if the drive already has differing
//     existing NAS grants (requiring `import` first) and passes the verified
//     live baseline digest to `ReconcileDriveAccessPolicy`.
//   - Do NOT combine with `unifidrive_shared_drive_access_grant` on the same
//     shared drive (they will fight over the same ACL).
//   - `Delete` is detach-only with an explicit warning so state removal never
//     triggers accidental mass revocation.
type sharedDriveAccessPolicyResource struct {
	c       *client.Client
	secrets []string
}

func newSharedDriveAccessPolicyResource() resource.Resource {
	return &sharedDriveAccessPolicyResource{}
}

func (r *sharedDriveAccessPolicyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_shared_drive_access_policy"
}

func (r *sharedDriveAccessPolicyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	const (
		descResource = "Manages the complete, authoritative RBAC access policy (direct user members and direct group permissions) for a UniFi Drive shared drive.\n\n" +
			"Both `members` and `groups` are **required** sets (pass `[]` explicitly for an empty set) so omitting an attribute can never accidentally wipe ACLs. " +
			"Order within sets does not matter, and external UI grants appear as drift on the next plan.\n\n" +
			"**Adopt before overwriting**: creating a new `unifidrive_shared_drive_access_policy` on a drive that already has differing NAS permissions is rejected; " +
			"import the existing policy first (`tofu import unifidrive_shared_drive_access_policy.<name> <shared_drive_id>`).\n\n" +
			"**Mutually exclusive with `unifidrive_shared_drive_access_grant`**: do not manage the same shared drive with both an authoritative policy and individual surgical grants.\n\n" +
			"**Fail-closed refresh**: if the parent shared drive disappears from the NAS, `Read` keeps this resource in state and fails with recovery instructions.\n\n" +
			"**Deletion is detach-only**: destroying this resource removes it from state without revoking permissions on the NAS to prevent accidental mass revocation. " +
			"To revoke individual access, update `members`/`groups` or destroy a `unifidrive_shared_drive_access_grant`."
		descID           = "Resource identifier, equal to `shared_drive_id`. Import with `tofu import unifidrive_shared_drive_access_policy.<name> <shared_drive_id>`."
		descDriveID      = "ID of the shared drive whose RBAC policy is managed. Immutable after creation."
		descMembers      = "Authoritative set of direct user grants for the shared drive. Pass `[]` explicitly to grant no direct users."
		descGroups       = "Authoritative set of direct group grants for the shared drive. Pass `[]` explicitly to grant no direct groups."
		descUserID       = "UniFi OS user unique ID."
		descGroupID      = "UniFi OS or Drive group ID."
		descRole         = "Drive 4.6.4 RBAC role: `admin`, `owner`, `editor`, or `viewer`."
		descExclusivity  = "When `true`, fails plan and apply unless `exclusivity_verifiable` is `true` (including every proposed group in `groups`) and the drive has zero NFS exports and zero public share links. Defaults to `false`."
		descAdmins       = "UniFi OS user IDs that hold implicit Drive admin access regardless of per-drive RBAC entries."
		descNFSClients   = "Sorted list of unique NFS client addresses currently exporting this shared drive."
		descPublicLinks  = "Number of active public file-sharing links attributed to this shared drive."
		descSMB          = "Whether the global SMB service is enabled on the NAS."
		descTimeMachine  = "Whether global Time Machine service is enabled on the NAS (global-only in Drive 4.6.4; does not prove client access or completed backups)."
		descVerifiable   = "Whether every access channel affecting this shared drive (RBAC state, group memberships, NFS service settings, file sharing links, and Advanced ACL settings) could be verified."
		descUnverifiable = "Sorted list of channel identifiers that prevented full exclusivity verification (empty when `exclusivity_verifiable` is `true`)."
	)

	roleValidator := stringvalidator.OneOf(client.RoleAdmin, client.RoleOwner, client.RoleEditor, client.RoleViewer)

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
			"members": schema.SetNestedAttribute{
				Required:            true,
				Description:         descMembers,
				MarkdownDescription: descMembers,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"user_id": schema.StringAttribute{
							Required:            true,
							Description:         descUserID,
							MarkdownDescription: descUserID,
							Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
						},
						"role": schema.StringAttribute{
							Required:            true,
							Description:         descRole,
							MarkdownDescription: descRole,
							Validators:          []validator.String{roleValidator},
						},
					},
				},
			},
			"groups": schema.SetNestedAttribute{
				Required:            true,
				Description:         descGroups,
				MarkdownDescription: descGroups,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"group_id": schema.StringAttribute{
							Required:            true,
							Description:         descGroupID,
							MarkdownDescription: descGroupID,
							Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
						},
						"role": schema.StringAttribute{
							Required:            true,
							Description:         descRole,
							MarkdownDescription: descRole,
							Validators:          []validator.String{roleValidator},
						},
					},
				},
			},
			"require_exclusivity_proof": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
				Description:         descExclusivity,
				MarkdownDescription: descExclusivity,
			},
			"implicit_admin_ids": schema.ListAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				Description:         descAdmins,
				MarkdownDescription: descAdmins,
			},
			"nfs_export_clients": schema.ListAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				Description:         descNFSClients,
				MarkdownDescription: descNFSClients,
			},
			"public_link_count": schema.Int64Attribute{
				Computed:            true,
				Description:         descPublicLinks,
				MarkdownDescription: descPublicLinks,
			},
			"smb_enabled": schema.BoolAttribute{
				Computed:            true,
				Description:         descSMB,
				MarkdownDescription: descSMB,
			},
			"time_machine_enabled": schema.BoolAttribute{
				Computed:            true,
				Description:         descTimeMachine,
				MarkdownDescription: descTimeMachine,
			},
			"exclusivity_verifiable": schema.BoolAttribute{
				Computed:            true,
				Description:         descVerifiable,
				MarkdownDescription: descVerifiable,
			},
			"unverifiable_channels": schema.ListAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				Description:         descUnverifiable,
				MarkdownDescription: descUnverifiable,
			},
		},
	}
}

func (r *sharedDriveAccessPolicyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c, r.secrets = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *sharedDriveAccessPolicyResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg sharedDriveAccessPolicyModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	validateNoOuterWhitespaceID(cfg.SharedDriveID, path.Root("shared_drive_id"), "shared_drive_id", &resp.Diagnostics)
	validateUniqueMemberSet(ctx, cfg.Members, path.Root("members"), &resp.Diagnostics)
	validateUniqueGroupSet(ctx, cfg.Groups, path.Root("groups"), &resp.Diagnostics)
}

func (r *sharedDriveAccessPolicyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.c == nil {
		resp.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	var plan sharedDriveAccessPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	driveID := plan.SharedDriveID.ValueString()
	members, groups := extractAccessPolicySets(ctx, plan.Members, plan.Groups, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	preAnalysis, err := r.c.GetSharedDriveAccessAnalysis(ctx, driveID)
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "inspect shared drive baseline before creating access policy",
			ResourceType: "unifidrive_shared_drive_access_policy",
			ResourceID:   driveID,
			Secrets:      r.secrets,
		}, err)
		return
	}
	if err := checkCreateAccessPolicyBaseline(preAnalysis, members, groups); err != nil {
		resp.Diagnostics.AddError("Existing access policy differs on NAS", err.Error())
		return
	}
	if plan.RequireExclusivityProof.ValueBool() {
		checkExclusivityProof(preAnalysis, groups, &resp.Diagnostics)
		if resp.Diagnostics.HasError() {
			return
		}
	}

	baselineDigest := client.AccessPolicyDigest(driveID, preAnalysis.DirectUsers, preAnalysis.DirectGroups)
	if _, err := r.c.ReconcileDriveAccessPolicy(ctx, driveID, members, groups, baselineDigest); err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "apply shared drive access policy",
			ResourceType: "unifidrive_shared_drive_access_policy",
			ResourceID:   driveID,
			Secrets:      r.secrets,
		}, err)
		return
	}

	analysis, err := r.c.GetSharedDriveAccessAnalysis(ctx, driveID)
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "read shared drive access policy after apply",
			ResourceType: "unifidrive_shared_drive_access_policy",
			ResourceID:   driveID,
			Secrets:      r.secrets,
		}, err)
		return
	}
	state := accessPolicyModelFromAnalysis(ctx, analysis, plan.RequireExclusivityProof, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	setPrivateString(ctx, nonNilPrivateWriter(resp.Private), privateKeyAccessPolicyDigest, client.AccessPolicyDigest(driveID, analysis.DirectUsers, analysis.DirectGroups), &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if plan.RequireExclusivityProof.ValueBool() {
		checkExclusivityProof(analysis, groups, &resp.Diagnostics)
	}
}

func (r *sharedDriveAccessPolicyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.c == nil {
		resp.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	var prior sharedDriveAccessPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}

	driveID := prior.SharedDriveID.ValueString()
	if driveID == "" {
		driveID = prior.ID.ValueString()
	}

	// Fail-closed: NEVER call resp.State.RemoveResource(ctx) when the parent drive vanishes.
	analysis, err := r.c.GetSharedDriveAccessAnalysis(ctx, driveID)
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "read shared drive access policy",
			ResourceType: "unifidrive_shared_drive_access_policy",
			ResourceID:   driveID,
			Secrets:      r.secrets,
		}, err)
		return
	}

	reqProof := prior.RequireExclusivityProof
	if reqProof.IsNull() || reqProof.IsUnknown() {
		reqProof = types.BoolValue(false)
	}
	state := accessPolicyModelFromAnalysis(ctx, analysis, reqProof, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	setPrivateString(ctx, nonNilPrivateWriter(resp.Private), privateKeyAccessPolicyDigest, client.AccessPolicyDigest(driveID, analysis.DirectUsers, analysis.DirectGroups), &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *sharedDriveAccessPolicyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.c == nil {
		resp.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	var plan, state sharedDriveAccessPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if plan.SharedDriveID.ValueString() != state.SharedDriveID.ValueString() {
		resp.Diagnostics.AddAttributeError(
			path.Root("shared_drive_id"),
			"shared_drive_id is immutable",
			"Cannot change shared_drive_id of an existing access policy.",
		)
		return
	}

	expectedDigest := requirePrivateDigest(ctx, nonNilPrivateReader(req.Private), privateKeyAccessPolicyDigest, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	driveID := state.SharedDriveID.ValueString()
	members, groups := extractAccessPolicySets(ctx, plan.Members, plan.Groups, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	if plan.RequireExclusivityProof.ValueBool() {
		preAnalysis, err := r.c.GetSharedDriveAccessAnalysis(ctx, driveID)
		if err != nil {
			appendClientError(&resp.Diagnostics, diagContext{
				Action:       "verify shared drive exclusivity before updating access policy",
				ResourceType: "unifidrive_shared_drive_access_policy",
				ResourceID:   driveID,
				Secrets:      r.secrets,
			}, err)
			return
		}
		checkExclusivityProof(preAnalysis, groups, &resp.Diagnostics)
		if resp.Diagnostics.HasError() {
			return
		}
	}

	if _, err := r.c.ReconcileDriveAccessPolicy(ctx, driveID, members, groups, expectedDigest); err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "update shared drive access policy",
			ResourceType: "unifidrive_shared_drive_access_policy",
			ResourceID:   driveID,
			Secrets:      r.secrets,
		}, err)
		return
	}

	analysis, err := r.c.GetSharedDriveAccessAnalysis(ctx, driveID)
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "read shared drive access policy after update",
			ResourceType: "unifidrive_shared_drive_access_policy",
			ResourceID:   driveID,
			Secrets:      r.secrets,
		}, err)
		return
	}
	updated := accessPolicyModelFromAnalysis(ctx, analysis, plan.RequireExclusivityProof, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	setPrivateString(ctx, nonNilPrivateWriter(resp.Private), privateKeyAccessPolicyDigest, client.AccessPolicyDigest(driveID, analysis.DirectUsers, analysis.DirectGroups), &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &updated)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if plan.RequireExclusivityProof.ValueBool() {
		checkExclusivityProof(analysis, groups, &resp.Diagnostics)
	}
}

// Delete is intentionally detach-only to prevent accidental mass revocation.
func (r *sharedDriveAccessPolicyResource) Delete(_ context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddWarning(
		"Access policy detached from state",
		"unifidrive_shared_drive_access_policy was removed from state without revoking permissions on the NAS.",
	)
}

func (r *sharedDriveAccessPolicyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if strings.TrimSpace(req.ID) == "" || strings.TrimSpace(req.ID) != req.ID {
		resp.Diagnostics.AddError("Invalid import ID", "Import ID must be a non-empty shared_drive_id without leading or trailing whitespace.")
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("shared_drive_id"), req.ID)...)
}
