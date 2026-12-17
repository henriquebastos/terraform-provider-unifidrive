package provider

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

const (
	privateKeyDriveDigest = "drive_digest"
	siBytesPerGB          = int64(1_000_000_000)
	maxQuotaGB            = math.MaxInt64 / siBytesPerGB
)

var (
	_ resource.ResourceWithConfigure      = (*sharedDriveResource)(nil)
	_ resource.ResourceWithImportState    = (*sharedDriveResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*sharedDriveResource)(nil)
	_ resource.ResourceWithValidateConfig = (*sharedDriveResource)(nil)
)

// sharedDriveResource: resource "unifidrive_shared_drive".
//
// Scope, by design:
//   - creation of a shared drive on an operational storage pool with optional
//     quota_policy, recycle_bin, creation-only encryption (WriteOnly pool
//     password), and creation-only atomic initial_access;
//   - import and fail-closed read of an existing shared drive (omitted optional
//     blocks remain unmanaged on adoption with zero drift, and preserve legacy
//     /v1/drives-only refresh fallback when /v1/shared returns 404/405);
//   - updates to quota_policy, recycle_bin, and guarded renames (rejected
//     unless allow_rename = true), all guarded by a fail-closed DriveDigest
//     TOCTOU precondition;
//   - post-creation encryption toggles are rejected because Drive's in-place
//     encryption/decryption wipes all snapshots and removes NFS connections;
//   - deletion is NEVER sent to the NAS: deleting a shared drive erases its
//     data. Removing the resource only removes it from state.
type sharedDriveResource struct {
	c       *client.Client
	secrets []string
}

type sharedDriveQuotaPolicyModel struct {
	Unlimited       types.Bool  `tfsdk:"unlimited"`
	LimitGB         types.Int64 `tfsdk:"limit_gb"`
	AllowBelowUsage types.Bool  `tfsdk:"allow_below_usage"`
}

type sharedDriveRecycleBinModel struct {
	Enabled types.Bool `tfsdk:"enabled"`
}

type sharedDriveEncryptionModel struct {
	Enabled        types.Bool   `tfsdk:"enabled"`
	PoolPasswordWO types.String `tfsdk:"pool_password_wo"`
}

type sharedDriveMemberModel struct {
	UserID types.String `tfsdk:"user_id"`
	Role   types.String `tfsdk:"role"`
}

type sharedDriveGroupModel struct {
	GroupID types.String `tfsdk:"group_id"`
	Role    types.String `tfsdk:"role"`
}

type sharedDriveInitialAccessModel struct {
	Members types.Set `tfsdk:"members"`
	Groups  types.Set `tfsdk:"groups"`
}

var (
	sharedDriveMemberAttrTypes = map[string]attr.Type{
		"user_id": types.StringType,
		"role":    types.StringType,
	}
	sharedDriveGroupAttrTypes = map[string]attr.Type{
		"group_id": types.StringType,
		"role":     types.StringType,
	}
	sharedDriveQuotaPolicyAttrTypes = map[string]attr.Type{
		"unlimited":         types.BoolType,
		"limit_gb":          types.Int64Type,
		"allow_below_usage": types.BoolType,
	}
	sharedDriveRecycleBinAttrTypes = map[string]attr.Type{
		"enabled": types.BoolType,
	}
	sharedDriveEncryptionAttrTypes = map[string]attr.Type{
		"enabled":          types.BoolType,
		"pool_password_wo": types.StringType,
	}
	sharedDriveInitialAccessAttrTypes = map[string]attr.Type{
		"members": types.SetType{ElemType: types.ObjectType{AttrTypes: sharedDriveMemberAttrTypes}},
		"groups":  types.SetType{ElemType: types.ObjectType{AttrTypes: sharedDriveGroupAttrTypes}},
	}
)

type sharedDriveResourceModel struct {
	ID                     types.String `tfsdk:"id"`
	Name                   types.String `tfsdk:"name"`
	Type                   types.String `tfsdk:"type"`
	Status                 types.String `tfsdk:"status"`
	NFSIsolated            types.Bool   `tfsdk:"nfs_isolated"`
	Quota                  types.Int64  `tfsdk:"quota"`
	ObservedQuotaBytes     types.Int64  `tfsdk:"observed_quota_bytes"`
	ObservedQuotaUnlimited types.Bool   `tfsdk:"observed_quota_unlimited"`
	ObservedQuotaKnown     types.Bool   `tfsdk:"observed_quota_known"`
	ObservedQuotaGB        types.Int64  `tfsdk:"observed_quota_gb"`
	UsageBytes             types.Int64  `tfsdk:"usage_bytes"`
	SambaRecycleEnabled    types.Bool   `tfsdk:"samba_recycle_enabled"`
	Security               types.String `tfsdk:"security"`
	EncryptionStatus       types.String `tfsdk:"encryption_status"`
	SnapshotEnabled        types.Bool   `tfsdk:"snapshot_enabled"`
	RemoteBackupEnabled    types.Bool   `tfsdk:"remote_backup_enabled"`
	AllowRename            types.Bool   `tfsdk:"allow_rename"`
	StoragePoolID          types.String `tfsdk:"storage_pool_id"`
	QuotaPolicy            types.Object `tfsdk:"quota_policy"`
	RecycleBin             types.Object `tfsdk:"recycle_bin"`
	Encryption             types.Object `tfsdk:"encryption"`
	InitialAccess          types.Object `tfsdk:"initial_access"`
}

func newSharedDriveResource() resource.Resource { return &sharedDriveResource{} }

func (r *sharedDriveResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_shared_drive"
}

func (r *sharedDriveResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	const (
		descResource = "A UniFi Drive shared drive, managed through the private, undocumented API of the UniFi Drive web application.\n\n" +
			"Creating the resource creates a shared drive on an operational storage pool resolved via `GET /proxy/drive/api/v2/storage` " +
			"(supporting empty NASes with zero existing shared drives) with optional `quota_policy`, `recycle_bin`, creation-only `encryption`, " +
			"and creation-only atomic `initial_access` (and not exported to any NFS client). Existing shared drives can be imported by id; " +
			"omitted optional blocks remain unmanaged on adoption with zero drift.\n\n" +
			"**Fail-closed refresh**: if a tracked shared drive disappears from the NAS or is replaced by another drive with the same name, " +
			"`Read` keeps the resource in state and fails with recovery instructions instead of proposing an empty recreate.\n\n" +
			"**Deletion never deletes data**: destroying the resource or removing its block only removes it from state; " +
			"the shared drive and its data stay on the NAS. Delete a shared drive from the UniFi Drive web UI if you really mean to.\n\n" +
			"**Renaming** is rejected unless `allow_rename = true`. A rename changes the NFS export path " +
			"(`/var/nfs/shared/<name>`) as well as SMB and Time Machine share paths.\n\n" +
			"**Encryption is creation-only**: toggling `encryption.enabled` after creation is rejected because UniFi Drive's in-place " +
			"encryption/decryption permanently deletes all snapshots (including locked ones) and removes NFS connections.\n\n" +
			"**Post-creation access control**: `initial_access` bootstraps permissions atomically during `POST /v1/shared`. " +
			"Manage ongoing permissions with `unifidrive_shared_drive_access_policy` (authoritative) or `unifidrive_shared_drive_access_grant` (additive)."
		descID                     = "Drive id. Import an existing shared drive with `tofu import unifidrive_shared_drive.<name> <id>` (or `terraform import`)."
		descName                   = "Name of the shared drive. Changing it RENAMES the drive and changes its NFS export path (`/var/nfs/shared/<name>`) and SMB/Time Machine path: rejected unless `allow_rename = true`. Allowed characters: letters, digits, `_` and `.` (no leading dot, no `..`, no hyphen, at most 63 bytes, not a reserved system name)."
		descAllow                  = "Allow renaming the shared drive. Defaults to `false`. Set it only for a reviewed change: a rename breaks NFS, SMB, and Time Machine clients using the old path."
		descType                   = "Drive type, always `shared`."
		descStatus                 = "Drive status as reported by the NAS."
		descIsolated               = "Whether the drive is in NFS Isolated mode (read-only; this provider never enables it, as it is permanent on the NAS)."
		descQuota                  = "Raw quota value as reported by the NAS (read-only). Deprecated: use `observed_quota_gb`, `observed_quota_unlimited`, and `observed_quota_known` instead."
		descObservedQuotaBytes     = "Observed raw finite quota value reported by the NAS when limited; null when unlimited or unknown. Prefer `observed_quota_gb` on Drive 4.6.4."
		descObservedQuotaUnlimited = "Whether the drive quota is observed as unlimited (`-1` on the NAS); null when unknown."
		descObservedQuotaKnown     = "Whether the NAS reported a known quota state (`observed_quota_gb` or `observed_quota_unlimited`)."
		descObservedQuotaGB        = "Observed finite quota limit in SI GB (1 GB = 1,000,000,000 bytes, matching Drive 4.6.4); null when unlimited or unknown."
		descUsageBytes             = "Observed current storage usage in bytes reported by the NAS; null when unreported."
		descSambaRecycle           = "Observed per-share SMB recycle bin state reported by the NAS; null when unreported."
		descSecurity               = "Observed share security mode reported by the NAS (`none` or `encryption`); null when unreported."
		descEnc                    = "Encryption status as reported by the NAS."
		descSnapshot               = "Whether snapshots are enabled on the drive as reported by the NAS; null when unreported."
		descRemoteBackup           = "Whether remote backup is enabled on the drive as reported by the NAS; null when unreported."
		descPool                   = "Storage pool of the drive. On creation, resolved via `GET /proxy/drive/api/v2/storage` (defaulting to the sole operational pool when omitted, even on a NAS with zero existing shared drives; falling back to legacy existing-drive pool discovery only if the storage route is absent). Must be non-empty when set. Cannot be changed afterwards."

		descQuotaPolicy     = "Optional managed quota policy. Omit (`null`) to leave the drive's existing quota unmanaged with zero drift on adoption."
		descQuotaUnlimited  = "Set `true` for an unlimited quota (`-1` on Drive 4.6.4). Mutually exclusive with `limit_gb`."
		descQuotaLimitGB    = "Finite quota limit in SI GB (integer >= 1, matching Drive 4.6.4). Mutually exclusive with `unlimited = true`."
		descAllowBelowUsage = "Allow setting `limit_gb` below current `usage_bytes` (or when NAS usage is unknown). Defaults to `false`."

		descRecycleBin        = "Optional managed per-share SMB recycle bin configuration. Omit (`null`) to leave existing recycle bin settings unmanaged with zero drift."
		descRecycleBinEnabled = "Whether the per-share SMB recycle bin (`sambaRecycleEnabled`) is enabled."

		descEncryption       = "Optional creation-only encryption configuration. Omit (`null`) on adoption to leave encryption state observed-only. Post-creation changes to `enabled` are rejected because Drive's in-place encryption/decryption permanently deletes all snapshots and removes NFS connections."
		descEncryptionEnable = "Whether the shared drive is encrypted (`security = \"encryption\"`). Immutable after creation."
		descPoolPasswordWO   = "Write-only storage pool encryption password used strictly in memory during encrypted drive creation (`POST /v1/encryption/storage/pools/:poolId/auth`). Never stored in Terraform/OpenTofu plan or state. Required when creating with `encryption.enabled = true`."

		descInitialAccess        = "Optional creation-only atomic initial RBAC access grants passed directly in `POST /v1/shared` so the drive is private from instant zero. Manage ongoing permissions after creation with `unifidrive_shared_drive_access_policy` or `unifidrive_shared_drive_access_grant`."
		descInitialAccessMembers = "Initial direct user grants applied atomically on drive creation."
		descInitialAccessGroups  = "Initial direct group grants applied atomically on drive creation."
		descMemberUserID         = "UniFi OS user unique ID."
		descGroupID              = "UniFi OS or Drive group ID."
		descRole                 = "Drive 4.6.4 RBAC role: `admin`, `owner`, `editor`, or `viewer`."
	)
	computed := func(d string) schema.StringAttribute {
		return schema.StringAttribute{
			Computed:            true,
			Description:         d,
			MarkdownDescription: d,
			PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
		}
	}
	roleValidator := stringvalidator.OneOf(client.RoleAdmin, client.RoleOwner, client.RoleEditor, client.RoleViewer)

	resp.Schema = schema.Schema{
		Description:         descResource,
		MarkdownDescription: descResource,
		Attributes: map[string]schema.Attribute{
			"id": computed(descID),
			"name": schema.StringAttribute{
				Required:            true,
				Description:         descName,
				MarkdownDescription: descName,
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 63),
				},
			},
			"allow_rename": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
				Description:         descAllow,
				MarkdownDescription: descAllow,
			},
			"type":         computed(descType),
			"status":       computed(descStatus),
			"nfs_isolated": schema.BoolAttribute{Computed: true, Description: descIsolated, MarkdownDescription: descIsolated},
			"quota": schema.Int64Attribute{
				Computed:            true,
				DeprecationMessage:  "Use observed_quota_gb, observed_quota_unlimited, and observed_quota_known instead.",
				Description:         descQuota,
				MarkdownDescription: descQuota,
			},
			"observed_quota_bytes":     schema.Int64Attribute{Computed: true, Description: descObservedQuotaBytes, MarkdownDescription: descObservedQuotaBytes},
			"observed_quota_unlimited": schema.BoolAttribute{Computed: true, Description: descObservedQuotaUnlimited, MarkdownDescription: descObservedQuotaUnlimited},
			"observed_quota_known":     schema.BoolAttribute{Computed: true, Description: descObservedQuotaKnown, MarkdownDescription: descObservedQuotaKnown},
			"observed_quota_gb":        schema.Int64Attribute{Computed: true, Description: descObservedQuotaGB, MarkdownDescription: descObservedQuotaGB},
			"usage_bytes":              schema.Int64Attribute{Computed: true, Description: descUsageBytes, MarkdownDescription: descUsageBytes},
			"samba_recycle_enabled":    schema.BoolAttribute{Computed: true, Description: descSambaRecycle, MarkdownDescription: descSambaRecycle},
			"security":                 schema.StringAttribute{Computed: true, Description: descSecurity, MarkdownDescription: descSecurity},
			"encryption_status":        computed(descEnc),
			"snapshot_enabled":         schema.BoolAttribute{Computed: true, Description: descSnapshot, MarkdownDescription: descSnapshot},
			"remote_backup_enabled":    schema.BoolAttribute{Computed: true, Description: descRemoteBackup, MarkdownDescription: descRemoteBackup},
			"storage_pool_id": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Description:         descPool,
				MarkdownDescription: descPool,
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"quota_policy": schema.SingleNestedAttribute{
				Optional:            true,
				Description:         descQuotaPolicy,
				MarkdownDescription: descQuotaPolicy,
				Attributes: map[string]schema.Attribute{
					"unlimited": schema.BoolAttribute{
						Optional:            true,
						Description:         descQuotaUnlimited,
						MarkdownDescription: descQuotaUnlimited,
					},
					"limit_gb": schema.Int64Attribute{
						Optional:            true,
						Description:         descQuotaLimitGB,
						MarkdownDescription: descQuotaLimitGB,
						Validators: []validator.Int64{
							int64validator.Between(1, maxQuotaGB),
						},
					},
					"allow_below_usage": schema.BoolAttribute{
						Optional:            true,
						Computed:            true,
						Default:             booldefault.StaticBool(false),
						Description:         descAllowBelowUsage,
						MarkdownDescription: descAllowBelowUsage,
					},
				},
			},
			"recycle_bin": schema.SingleNestedAttribute{
				Optional:            true,
				Description:         descRecycleBin,
				MarkdownDescription: descRecycleBin,
				Attributes: map[string]schema.Attribute{
					"enabled": schema.BoolAttribute{
						Required:            true,
						Description:         descRecycleBinEnabled,
						MarkdownDescription: descRecycleBinEnabled,
					},
				},
			},
			"encryption": schema.SingleNestedAttribute{
				Optional:            true,
				Description:         descEncryption,
				MarkdownDescription: descEncryption,
				Attributes: map[string]schema.Attribute{
					"enabled": schema.BoolAttribute{
						Required:            true,
						Description:         descEncryptionEnable,
						MarkdownDescription: descEncryptionEnable,
					},
					"pool_password_wo": schema.StringAttribute{
						Optional:            true,
						WriteOnly:           true,
						Sensitive:           true,
						Description:         descPoolPasswordWO,
						MarkdownDescription: descPoolPasswordWO,
						Validators: []validator.String{
							stringvalidator.LengthAtLeast(1),
						},
					},
				},
			},
			"initial_access": schema.SingleNestedAttribute{
				Optional:            true,
				Description:         descInitialAccess,
				MarkdownDescription: descInitialAccess,
				Attributes: map[string]schema.Attribute{
					"members": schema.SetNestedAttribute{
						Optional:            true,
						Description:         descInitialAccessMembers,
						MarkdownDescription: descInitialAccessMembers,
						NestedObject: schema.NestedAttributeObject{
							Attributes: map[string]schema.Attribute{
								"user_id": schema.StringAttribute{
									Required:            true,
									Description:         descMemberUserID,
									MarkdownDescription: descMemberUserID,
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
						Optional:            true,
						Description:         descInitialAccessGroups,
						MarkdownDescription: descInitialAccessGroups,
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
				},
			},
		},
	}
}

func (r *sharedDriveResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c, r.secrets = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func decodeQuotaPolicy(ctx context.Context, obj types.Object, diags *diag.Diagnostics) (*sharedDriveQuotaPolicyModel, bool) {
	if obj.IsNull() {
		return nil, true
	}
	if obj.IsUnknown() {
		return nil, false
	}
	var m sharedDriveQuotaPolicyModel
	diags.Append(obj.As(ctx, &m, basetypes.ObjectAsOptions{})...)
	if diags.HasError() {
		return nil, false
	}
	return &m, true
}

func decodeRecycleBin(ctx context.Context, obj types.Object, diags *diag.Diagnostics) (*sharedDriveRecycleBinModel, bool) {
	if obj.IsNull() {
		return nil, true
	}
	if obj.IsUnknown() {
		return nil, false
	}
	var m sharedDriveRecycleBinModel
	diags.Append(obj.As(ctx, &m, basetypes.ObjectAsOptions{})...)
	if diags.HasError() {
		return nil, false
	}
	return &m, true
}

func decodeEncryption(ctx context.Context, obj types.Object, diags *diag.Diagnostics) (*sharedDriveEncryptionModel, bool) {
	if obj.IsNull() {
		return nil, true
	}
	if obj.IsUnknown() {
		return nil, false
	}
	var m sharedDriveEncryptionModel
	diags.Append(obj.As(ctx, &m, basetypes.ObjectAsOptions{})...)
	if diags.HasError() {
		return nil, false
	}
	return &m, true
}

func decodeInitialAccess(ctx context.Context, obj types.Object, diags *diag.Diagnostics) (*sharedDriveInitialAccessModel, bool) {
	if obj.IsNull() {
		return nil, true
	}
	if obj.IsUnknown() {
		return nil, false
	}
	var m sharedDriveInitialAccessModel
	diags.Append(obj.As(ctx, &m, basetypes.ObjectAsOptions{})...)
	if diags.HasError() {
		return nil, false
	}
	return &m, true
}

func hasManagedV464Blocks(m sharedDriveResourceModel) bool {
	return !m.QuotaPolicy.IsNull() || !m.RecycleBin.IsNull() || !m.Encryption.IsNull() || !m.InitialAccess.IsNull()
}

// ValidateConfig validates static invariants across name, quota_policy,
// encryption, and initial_access without contacting the NAS.
func (r *sharedDriveResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg sharedDriveResourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if !cfg.Name.IsNull() && !cfg.Name.IsUnknown() {
		if err := client.ValidateSharedDriveName(cfg.Name.ValueString()); err != nil {
			resp.Diagnostics.AddAttributeError(path.Root("name"), "Invalid shared drive name", err.Error())
		}
	}

	if qp, known := decodeQuotaPolicy(ctx, cfg.QuotaPolicy, &resp.Diagnostics); known && qp != nil {
		uKnown := !qp.Unlimited.IsUnknown()
		lKnown := !qp.LimitGB.IsUnknown()
		isUnlimited := uKnown && !qp.Unlimited.IsNull() && qp.Unlimited.ValueBool()
		hasLimit := lKnown && !qp.LimitGB.IsNull()
		if isUnlimited && hasLimit {
			resp.Diagnostics.AddAttributeError(
				path.Root("quota_policy"),
				"Conflicting quota_policy attributes",
				"`quota_policy.unlimited = true` is mutually exclusive with `quota_policy.limit_gb`.",
			)
		} else if uKnown && lKnown && !isUnlimited && !hasLimit {
			resp.Diagnostics.AddAttributeError(
				path.Root("quota_policy"),
				"Incomplete quota_policy",
				"`quota_policy` must set either `unlimited = true` or `limit_gb` (>= 1 SI GB).",
			)
		}
	}

	if enc, known := decodeEncryption(ctx, cfg.Encryption, &resp.Diagnostics); known && enc != nil {
		if !enc.Enabled.IsUnknown() && !enc.Enabled.IsNull() && !enc.Enabled.ValueBool() {
			if !enc.PoolPasswordWO.IsNull() && !enc.PoolPasswordWO.IsUnknown() {
				resp.Diagnostics.AddAttributeError(
					path.Root("encryption").AtName("pool_password_wo"),
					"Unexpected encryption pool password",
					"`encryption.pool_password_wo` must not be set when `encryption.enabled = false`.",
				)
			}
		}
	}

	if ia, known := decodeInitialAccess(ctx, cfg.InitialAccess, &resp.Diagnostics); known && ia != nil {
		validateUniqueMemberSet(ctx, ia.Members, path.Root("initial_access").AtName("members"), &resp.Diagnostics)
		validateUniqueGroupSet(ctx, ia.Groups, path.Root("initial_access").AtName("groups"), &resp.Diagnostics)
	}
}

func validateNoOuterWhitespaceID(val types.String, attrPath path.Path, label string, diags *diag.Diagnostics) {
	if val.IsNull() || val.IsUnknown() {
		return
	}
	raw := val.ValueString()
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		diags.AddAttributeError(attrPath, "Blank "+label, fmt.Sprintf("%s must be non-empty.", label))
		return
	}
	if trimmed != raw {
		diags.AddAttributeError(attrPath, "Whitespace-padded "+label, fmt.Sprintf("%s must not contain leading or trailing whitespace.", label))
	}
}

func validateUniqueMemberSet(ctx context.Context, set types.Set, attrPath path.Path, diags *diag.Diagnostics) {
	if set.IsNull() || set.IsUnknown() {
		return
	}
	var elems []sharedDriveMemberModel
	diags.Append(set.ElementsAs(ctx, &elems, false)...)
	if diags.HasError() {
		return
	}
	seen := make(map[string]bool, len(elems))
	for _, e := range elems {
		if e.UserID.IsNull() || e.UserID.IsUnknown() {
			continue
		}
		raw := e.UserID.ValueString()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			diags.AddAttributeError(attrPath, "Blank user_id", "Each member entry must have a non-blank user_id.")
			return
		}
		if trimmed != raw {
			diags.AddAttributeError(attrPath, "Whitespace-padded user_id", fmt.Sprintf("user_id %q must not contain leading or trailing whitespace.", raw))
			return
		}
		if seen[raw] {
			diags.AddAttributeError(attrPath, "Duplicate user_id in members", fmt.Sprintf("User %q appears more than once in members; each user may have only one role per shared drive.", raw))
			return
		}
		seen[raw] = true
	}
}

func validateUniqueGroupSet(ctx context.Context, set types.Set, attrPath path.Path, diags *diag.Diagnostics) {
	if set.IsNull() || set.IsUnknown() {
		return
	}
	var elems []sharedDriveGroupModel
	diags.Append(set.ElementsAs(ctx, &elems, false)...)
	if diags.HasError() {
		return
	}
	seen := make(map[string]bool, len(elems))
	for _, e := range elems {
		if e.GroupID.IsNull() || e.GroupID.IsUnknown() {
			continue
		}
		raw := e.GroupID.ValueString()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			diags.AddAttributeError(attrPath, "Blank group_id", "Each group entry must have a non-blank group_id.")
			return
		}
		if trimmed != raw {
			diags.AddAttributeError(attrPath, "Whitespace-padded group_id", fmt.Sprintf("group_id %q must not contain leading or trailing whitespace.", raw))
			return
		}
		if seen[raw] {
			diags.AddAttributeError(attrPath, "Duplicate group_id in groups", fmt.Sprintf("Group %q appears more than once in groups; each group may have only one role per shared drive.", raw))
			return
		}
		seen[raw] = true
	}
}

// ModifyPlan checks creation at plan time (free name, known pool, encryption
// password), warns on removal, rejects pool changes, encryption toggles,
// initial_access edits, quota reductions below usage, and renames without
// allow_rename, verifies the prior TOCTOU drive digest on updates, and reports
// NFS/SMB/Time Machine rename impact.
func (r *sharedDriveResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	switch {
	case req.Plan.Raw.IsNull():
		resp.Diagnostics.AddWarning("The shared drive will not be deleted",
			"unifidrive_shared_drive will only be removed from state. The shared drive and its data stay untouched on the NAS. "+
				"To delete a shared drive, use the UniFi Drive web UI.")
	case req.State.Raw.IsNull():
		r.planCreate(ctx, req, resp)
	default:
		r.planUpdate(ctx, req, resp)
	}
}

// planCreate reads the NAS (read-only), rejects at plan time a name already
// taken or an unknown pool, checks encryption WriteOnly password presence,
// sets the chosen pool in the plan, and warns about creation and state-loss limits.
// CreateRequest has no Private field in Plugin Framework v1.19.0, so resp.Private
// is deliberately not touched here.
func (r *sharedDriveResource) planCreate(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	var plan, cfg sharedDriveResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	planEnc, planEncKnown := decodeEncryption(ctx, plan.Encryption, &resp.Diagnostics)
	cfgEnc, cfgEncKnown := decodeEncryption(ctx, cfg.Encryption, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if planEncKnown && planEnc != nil && !planEnc.Enabled.IsUnknown() && planEnc.Enabled.ValueBool() {
		if cfgEncKnown && (cfgEnc == nil || cfgEnc.PoolPasswordWO.IsNull()) {
			resp.Diagnostics.AddAttributeError(
				path.Root("encryption").AtName("pool_password_wo"),
				"Missing encryption pool password",
				"`encryption.pool_password_wo` is required when creating an encrypted shared drive (`encryption.enabled = true`).",
			)
			return
		}
	}

	if r.c == nil || plan.Name.IsUnknown() {
		return
	}
	var configuredPool types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("storage_pool_id"), &configuredPool)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if configuredPool.IsUnknown() {
		r.checkLiveBlacklist(ctx, plan.Name.ValueString(), path.Root("name"), diagContext{
			Action:       "read reserved share name blacklist",
			ResourceType: "unifidrive_shared_drive",
			ResourceName: plan.Name.ValueString(),
			Secrets:      r.secrets,
		}, &resp.Diagnostics)
		return
	}
	ds, err := r.c.ListDrives(ctx)
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "read drives",
			ResourceType: "unifidrive_shared_drive",
			ResourceName: plan.Name.ValueString(),
			Secrets:      r.secrets,
		}, err)
		return
	}
	if !r.checkLiveBlacklist(ctx, plan.Name.ValueString(), path.Root("name"), diagContext{
		Action:       "read reserved share name blacklist",
		ResourceType: "unifidrive_shared_drive",
		ResourceName: plan.Name.ValueString(),
		Secrets:      r.secrets,
	}, &resp.Diagnostics) {
		return
	}

	var pools []client.StoragePool
	if storageInv, storageErr := r.c.GetStorage(ctx); storageErr == nil {
		pools = storageInv.Pools
	} else if !client.IsMissingRouteError(storageErr, "/storage", "/proxy/drive/api/v2/storage") {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "read storage pools",
			ResourceType: "unifidrive_shared_drive",
			ResourceName: plan.Name.ValueString(),
			Secrets:      r.secrets,
		}, storageErr)
		return
	}

	pool, _, err := client.PlanCreateSharedDriveWithPools(ds, pools, plan.Name.ValueString(), configuredPool.ValueString())
	if err != nil {
		if client.IsKind(err, client.KindConflict) {
			appendClientAttributeError(&resp.Diagnostics, path.Root("name"), diagContext{
				Action:       "create shared drive",
				ResourceType: "unifidrive_shared_drive",
				ResourceName: plan.Name.ValueString(),
				Secrets:      r.secrets,
			}, err)
			return
		}
		if client.IsKind(err, client.KindPreconditionFailed) {
			dctx := diagContext{
				Action:       "create shared drive",
				ResourceType: "unifidrive_shared_drive",
				ResourceName: plan.Name.ValueString(),
				Secrets:      r.secrets,
			}
			if !configuredPool.IsNull() {
				appendClientAttributeError(&resp.Diagnostics, path.Root("storage_pool_id"), dctx, err)
			} else {
				appendClientError(&resp.Diagnostics, dctx, err)
			}
			return
		}
		resp.Diagnostics.AddAttributeError(path.Root("name"), "Creation rejected", redactDiagText(err.Error(), r.secrets...))
		return
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("storage_pool_id"), pool)...)

	var summaryParts []string
	if qp, qpKnown := decodeQuotaPolicy(ctx, plan.QuotaPolicy, &resp.Diagnostics); qpKnown {
		if q, ok := desiredQuotaGB(qp); ok {
			if q == -1 {
				summaryParts = append(summaryParts, "unlimited quota")
			} else {
				summaryParts = append(summaryParts, fmt.Sprintf("%d GB quota", q))
			}
		} else {
			summaryParts = append(summaryParts, "unlimited quota")
		}
	}
	if planEncKnown && planEnc != nil && !planEnc.Enabled.IsUnknown() && planEnc.Enabled.ValueBool() {
		summaryParts = append(summaryParts, "encrypted")
	} else if planEncKnown {
		summaryParts = append(summaryParts, "unencrypted")
	}
	if rb, rbKnown := decodeRecycleBin(ctx, plan.RecycleBin, &resp.Diagnostics); rbKnown && rb != nil && !rb.Enabled.IsUnknown() && rb.Enabled.ValueBool() {
		summaryParts = append(summaryParts, "SMB recycle bin enabled")
	}
	if !plan.InitialAccess.IsNull() && !plan.InitialAccess.IsUnknown() {
		summaryParts = append(summaryParts, "atomic initial_access grants")
	} else if plan.InitialAccess.IsNull() {
		summaryParts = append(summaryParts, "no initial member")
	}
	resp.Diagnostics.AddWarning("Creating a shared drive",
		fmt.Sprintf("%q will be created empty on pool %s (%s, not exported to any NFS client). "+
			"Note: if both state and a previously managed drive with this name disappeared from the NAS, the provider cannot detect prior history and will create a new empty drive.",
			plan.Name.ValueString(), pool, strings.Join(summaryParts, ", ")))
}

func (r *sharedDriveResource) lookupSharedDriveForResource(ctx context.Context, id, expectedName string, requireRich bool) (client.Drive, error) {
	d, err := r.c.LookupSharedDriveByID(ctx, id, expectedName)
	if err == nil {
		return d, nil
	}
	if !requireRich && client.IsMissingRouteError(err, "/shared", "/proxy/drive/api/v1/shared") {
		return r.c.LookupDriveByID(ctx, id, expectedName)
	}
	return client.Drive{}, err
}

func (r *sharedDriveResource) planUpdate(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	var before, after sharedDriveResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &before)...)
	resp.Diagnostics.Append(req.Plan.Get(ctx, &after)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !after.StoragePoolID.IsUnknown() && !after.StoragePoolID.IsNull() && !before.StoragePoolID.IsNull() &&
		after.StoragePoolID.ValueString() != before.StoragePoolID.ValueString() {
		resp.Diagnostics.AddAttributeError(path.Root("storage_pool_id"), "Storage pool change rejected",
			"A shared drive cannot be moved to another storage pool by this provider (current pool: "+before.StoragePoolID.ValueString()+").")
		return
	}

	if !after.InitialAccess.IsUnknown() && !before.InitialAccess.IsUnknown() && !before.InitialAccess.Equal(after.InitialAccess) {
		resp.Diagnostics.AddAttributeError(
			path.Root("initial_access"),
			"initial_access is creation-only",
			"`initial_access` is applied atomically only during shared drive creation (`POST /v1/shared`). "+
				"Manage post-creation permissions with `unifidrive_shared_drive_access_policy` (authoritative) or `unifidrive_shared_drive_access_grant` (additive).",
		)
		return
	}

	beforeEnc, beforeEncKnown := decodeEncryption(ctx, before.Encryption, &resp.Diagnostics)
	afterEnc, afterEncKnown := decodeEncryption(ctx, after.Encryption, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if beforeEncKnown && afterEncKnown && beforeEnc != nil && afterEnc != nil &&
		!afterEnc.Enabled.IsUnknown() && !beforeEnc.Enabled.IsUnknown() &&
		beforeEnc.Enabled.ValueBool() != afterEnc.Enabled.ValueBool() {
		addInPlaceEncryptionError(&resp.Diagnostics)
		return
	}

	nameChanged := !after.Name.IsUnknown() && after.Name.ValueString() != before.Name.ValueString()
	if nameChanged && !after.AllowRename.ValueBool() {
		resp.Diagnostics.AddAttributeError(path.Root("name"), "Rename rejected",
			`"`+before.Name.ValueString()+`" -> "`+after.Name.ValueString()+`": renaming changes the NFS export path `+
				"and SMB/Time Machine paths, breaking existing mounts. To rename anyway, set allow_rename = true.")
		return
	}

	if r.c == nil || before.ID.IsNull() || before.ID.IsUnknown() {
		return
	}

	requireRich := hasManagedV464Blocks(before) || hasManagedV464Blocks(after)
	live, err := r.lookupSharedDriveForResource(ctx, before.ID.ValueString(), before.Name.ValueString(), requireRich)
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "read shared drive",
			ResourceType: "unifidrive_shared_drive",
			ResourceID:   before.ID.ValueString(),
			ResourceName: before.Name.ValueString(),
			Secrets:      r.secrets,
		}, err)
		return
	}
	if live.Type != "shared" {
		resp.Diagnostics.AddError("Not a shared drive", "unifidrive_shared_drive only manages shared drives; "+before.ID.ValueString()+" is of type "+live.Type+".")
		return
	}

	if afterEncKnown && afterEnc != nil && !afterEnc.Enabled.IsUnknown() {
		liveEncrypted := isDriveEncrypted(live)
		if afterEnc.Enabled.ValueBool() != liveEncrypted {
			addInPlaceEncryptionError(&resp.Diagnostics)
			return
		}
	}

	afterQP, afterQPKnown := decodeQuotaPolicy(ctx, after.QuotaPolicy, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	// Enforce finite quota vs live usage guard at plan time when known.
	if afterQPKnown {
		if quotaGB, ok := desiredQuotaGB(afterQP); ok && quotaGB > 0 && quotaGB != live.Quota {
			allowBelow := !afterQP.AllowBelowUsage.IsNull() && !afterQP.AllowBelowUsage.IsUnknown() && afterQP.AllowBelowUsage.ValueBool()
			if !live.UsageKnown && !allowBelow {
				resp.Diagnostics.AddAttributeError(
					path.Root("quota_policy").AtName("limit_gb"),
					"Quota reduction blocked (usage unknown)",
					fmt.Sprintf("Cannot verify finite quota %d GB against current usage on %q because the NAS omitted usage. Set `quota_policy.allow_below_usage = true` to explicitly bypass the usage guard.", quotaGB, live.Name),
				)
				return
			}
			quotaBytes := quotaGB * siBytesPerGB
			if live.UsageKnown && quotaBytes < live.Usage && !allowBelow {
				resp.Diagnostics.AddAttributeError(
					path.Root("quota_policy").AtName("limit_gb"),
					"Quota below current usage rejected",
					fmt.Sprintf("Requested quota %d GB (%d bytes) is below current drive usage (%d bytes) on %q. Raise `quota_policy.limit_gb` above current usage or set `quota_policy.allow_below_usage = true` to explicitly allow shrinking quota below current usage.", quotaGB, quotaBytes, live.Usage, live.Name),
				)
				return
			}
		}
	}

	if !before.QuotaPolicy.IsNull() && after.QuotaPolicy.IsNull() {
		resp.Diagnostics.AddWarning("Quota policy unmanaged",
			"`quota_policy` was removed from configuration; the existing quota on the NAS will be left untouched.")
	}
	if !before.RecycleBin.IsNull() && after.RecycleBin.IsNull() {
		resp.Diagnostics.AddWarning("Recycle bin policy unmanaged",
			"`recycle_bin` was removed from configuration; the existing SMB recycle bin setting on the NAS will be left untouched.")
	}

	isUpdate := !req.Plan.Raw.Equal(req.State.Raw)
	liveDigest := client.DriveDigest(live)

	// Fail closed on Update plans lacking a trustworthy prior digest (such as
	// legacy v0 state planned with -refresh=false) so OpenTofu's apply-time
	// ModifyPlan can never overwrite an absent digest with mutated NAS state.
	var priorDigest string
	if isUpdate {
		priorDigest = requirePrivateDigest(ctx, req.Private, privateKeyDriveDigest, &resp.Diagnostics)
	} else {
		priorDigest, _ = getOptionalPrivateDigest(ctx, req.Private, privateKeyDriveDigest, &resp.Diagnostics)
	}
	if resp.Diagnostics.HasError() {
		return
	}
	if isUpdate && priorDigest != "" && liveDigest != priorDigest {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "plan shared drive update",
			ResourceType: "unifidrive_shared_drive",
			ResourceID:   before.ID.ValueString(),
			ResourceName: before.Name.ValueString(),
			Secrets:      r.secrets,
		}, &client.Error{
			Kind:    client.KindPreconditionFailed,
			Code:    "precondition_failed",
			Path:    "/drives",
			Message: fmt.Sprintf("drive %q (%s) changed on the NAS since plan (expected digest %s, got %s)", live.Name, before.ID.ValueString(), priorDigest, liveDigest),
			Detail:  "Re-run plan to refresh state before applying.",
		})
		return
	}

	if isUpdate {
		setPrivateString(ctx, resp.Private, privateKeyDriveDigest, liveDigest, &resp.Diagnostics)
		if resp.Diagnostics.HasError() {
			return
		}
	}

	if nameChanged && after.AllowRename.ValueBool() {
		if !r.checkLiveBlacklist(ctx, after.Name.ValueString(), path.Root("name"), diagContext{
			Action:       "read reserved share name blacklist",
			ResourceType: "unifidrive_shared_drive",
			ResourceID:   before.ID.ValueString(),
			ResourceName: after.Name.ValueString(),
			Secrets:      r.secrets,
		}, &resp.Diagnostics) {
			return
		}
		r.warnRenameImpact(ctx, before.ID.ValueString(), before.Name.ValueString(), after.Name.ValueString(), resp)
	}
}

func addInPlaceEncryptionError(diags *diag.Diagnostics) {
	diags.AddAttributeError(
		path.Root("encryption").AtName("enabled"),
		"In-place encryption change rejected",
		"UniFi Drive's in-place encryption and decryption permanently delete all existing snapshots (including locked snapshots) and remove NFS connections for the shared drive. "+
			"Encryption can only be selected at creation time.",
	)
}

func (r *sharedDriveResource) checkLiveBlacklist(ctx context.Context, name string, attrPath path.Path, dctx diagContext, diags *diag.Diagnostics) bool {
	blacklist, err := r.c.GetBlacklist(ctx)
	if err != nil {
		if client.IsMissingRouteError(err, "/blacklist", "/proxy/drive/api/v1/blacklist") {
			return true
		}
		appendClientError(diags, dctx, err)
		return false
	}
	for _, reserved := range blacklist {
		if strings.EqualFold(reserved, name) {
			diags.AddAttributeError(
				attrPath,
				"Reserved shared drive name",
				"The proposed shared drive name is reserved by the NAS blacklist (GET /proxy/drive/api/v1/blacklist) and cannot be used.",
			)
			return false
		}
	}
	return true
}

func (r *sharedDriveResource) warnRenameImpact(ctx context.Context, driveID, oldName, newName string, resp *resource.ModifyPlanResponse) {
	var b strings.Builder
	fmt.Fprintf(&b, "%q will be renamed to %q.\n", oldName, newName)
	fmt.Fprintf(&b, "- NFS export path change: %s%s -> %s%s (mounts using the old path will break).\n", nfsExportPathPrefix, oldName, nfsExportPathPrefix, newName)
	b.WriteString("- SMB / Time Machine impact: clients mounting this share by name or backing up via Time Machine must be reconfigured for the new share name.\n")

	nfs, err := r.c.ReadNFS(ctx)
	if err != nil {
		fmt.Fprintf(&b, "- Affected NFS clients: unable to inspect live NFS exports (%s); verify NFS mounts manually before applying.", redactDiagText(err.Error(), r.secrets...))
	} else {
		var affected []string
		for _, conn := range nfs.Connections {
			for _, sd := range conn.SharedDrives {
				if sd.ID == driveID {
					affected = append(affected, fmt.Sprintf("%s (%s)", conn.Client, sd.Permission))
					break
				}
			}
		}
		sort.Strings(affected)
		if len(affected) == 0 {
			b.WriteString("- Affected NFS clients: none currently export this drive.")
		} else {
			fmt.Fprintf(&b, "- Affected NFS clients: %s.", strings.Join(affected, ", "))
		}
	}

	resp.Diagnostics.AddWarning("Renaming a shared drive", b.String())
}

func (r *sharedDriveResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if r.c == nil {
		resp.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	var plan, cfg sharedDriveResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	planQP, _ := decodeQuotaPolicy(ctx, plan.QuotaPolicy, &resp.Diagnostics)
	planRB, _ := decodeRecycleBin(ctx, plan.RecycleBin, &resp.Diagnostics)
	planEnc, _ := decodeEncryption(ctx, plan.Encryption, &resp.Diagnostics)
	cfgEnc, _ := decodeEncryption(ctx, cfg.Encryption, &resp.Diagnostics)
	planIA, _ := decodeInitialAccess(ctx, plan.InitialAccess, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	opts := client.CreateSharedDriveOptions{
		Name:          plan.Name.ValueString(),
		StoragePoolID: plan.StoragePoolID.ValueString(),
		QuotaGB:       -1,
		Security:      client.SecurityNone,
	}
	if q, ok := desiredQuotaGB(planQP); ok {
		opts.QuotaGB = q
	}
	if planRB != nil {
		opts.SambaRecycleEnabled = planRB.Enabled.ValueBool()
	}

	secrets := r.secrets
	if planEnc != nil && planEnc.Enabled.ValueBool() {
		if cfgEnc == nil || cfgEnc.PoolPasswordWO.IsNull() || cfgEnc.PoolPasswordWO.ValueString() == "" {
			resp.Diagnostics.AddAttributeError(
				path.Root("encryption").AtName("pool_password_wo"),
				"Missing encryption pool password",
				"`encryption.pool_password_wo` is required when creating an encrypted shared drive (`encryption.enabled = true`).",
			)
			return
		}
		opts.Security = client.SecurityEncryption
		opts.EncryptionPoolPassword = cfgEnc.PoolPasswordWO.ValueString()
		secrets = collectSecrets(append(append([]string(nil), r.secrets...), opts.EncryptionPoolPassword)...)
	}

	if planIA != nil {
		members, groups := extractInitialAccess(ctx, planIA, &resp.Diagnostics)
		if resp.Diagnostics.HasError() {
			return
		}
		opts.Members = members
		opts.Groups = groups
	}

	d, err := r.c.CreateSharedDriveWithOptions(ctx, opts)
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "create shared drive",
			ResourceType: "unifidrive_shared_drive",
			ResourceName: plan.Name.ValueString(),
			Secrets:      secrets,
		}, err)
		return
	}

	m := modelFromDrive(d)
	m.AllowRename = plan.AllowRename
	m.QuotaPolicy = refreshQuotaPolicyObject(ctx, plan.QuotaPolicy, d, &resp.Diagnostics)
	m.RecycleBin = refreshRecycleBinObject(ctx, plan.RecycleBin, d, &resp.Diagnostics)
	m.Encryption = refreshEncryptionObject(ctx, plan.Encryption, d, &resp.Diagnostics)
	m.InitialAccess = plan.InitialAccess
	if resp.Diagnostics.HasError() {
		return
	}

	setPrivateString(ctx, resp.Private, privateKeyDriveDigest, client.DriveDigest(d), &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *sharedDriveResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var prior sharedDriveResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if r.c == nil {
		resp.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	id := prior.ID.ValueString()
	expectedName := ""
	if !prior.Name.IsNull() && !prior.Name.IsUnknown() {
		expectedName = prior.Name.ValueString()
	}
	// Fail-closed: NEVER call resp.State.RemoveResource(ctx) on vanished or
	// replaced drives. Keep the resource in state and surface recovery guidance.
	// Only unmanaged legacy configs (all v4.6.4 optional blocks null) fall back
	// to /v1/drives when /v1/shared returns confirmed 404/405.
	d, err := r.lookupSharedDriveForResource(ctx, id, expectedName, hasManagedV464Blocks(prior))
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       "read shared drive",
			ResourceType: "unifidrive_shared_drive",
			ResourceID:   id,
			ResourceName: expectedName,
			Secrets:      r.secrets,
		}, err)
		return
	}
	if d.Type != "shared" {
		resp.Diagnostics.AddError("Not a shared drive", "unifidrive_shared_drive only manages shared drives; "+id+" is of type "+d.Type+".")
		return
	}
	m := modelFromDrive(d)
	m.AllowRename = prior.AllowRename
	if m.AllowRename.IsNull() || m.AllowRename.IsUnknown() {
		m.AllowRename = types.BoolValue(false) // after an import
	}
	// Preserve unmanaged nil blocks on adoption/import; refresh managed blocks from live NAS.
	m.QuotaPolicy = refreshQuotaPolicyObject(ctx, prior.QuotaPolicy, d, &resp.Diagnostics)
	m.RecycleBin = refreshRecycleBinObject(ctx, prior.RecycleBin, d, &resp.Diagnostics)
	m.Encryption = refreshEncryptionObject(ctx, prior.Encryption, d, &resp.Diagnostics)
	m.InitialAccess = prior.InitialAccess
	if resp.Diagnostics.HasError() {
		return
	}

	setPrivateString(ctx, resp.Private, privateKeyDriveDigest, client.DriveDigest(d), &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *sharedDriveResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if r.c == nil {
		resp.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	var plan, state sharedDriveResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if !state.InitialAccess.Equal(plan.InitialAccess) {
		resp.Diagnostics.AddAttributeError(
			path.Root("initial_access"),
			"initial_access is creation-only",
			"`initial_access` is applied atomically only during shared drive creation (`POST /v1/shared`). "+
				"Manage post-creation permissions with `unifidrive_shared_drive_access_policy` (authoritative) or `unifidrive_shared_drive_access_grant` (additive).",
		)
		return
	}

	stateEnc, _ := decodeEncryption(ctx, state.Encryption, &resp.Diagnostics)
	planEnc, _ := decodeEncryption(ctx, plan.Encryption, &resp.Diagnostics)
	planQP, _ := decodeQuotaPolicy(ctx, plan.QuotaPolicy, &resp.Diagnostics)
	planRB, _ := decodeRecycleBin(ctx, plan.RecycleBin, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	// Second lock on encryption immutability.
	if stateEnc != nil && planEnc != nil &&
		stateEnc.Enabled.ValueBool() != planEnc.Enabled.ValueBool() {
		addInPlaceEncryptionError(&resp.Diagnostics)
		return
	}

	// Fail closed: every Update MUST carry a valid sha256 precondition digest.
	expectedDigest := requirePrivateDigest(ctx, req.Private, privateKeyDriveDigest, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	id := state.ID.ValueString()
	renaming := plan.Name.ValueString() != state.Name.ValueString()
	if renaming && !plan.AllowRename.ValueBool() {
		// Already rejected at plan time; second lock.
		resp.Diagnostics.AddError("Rename rejected", "allow_rename = true is required to rename a shared drive.")
		return
	}

	// Second lock on encryption vs live NAS when adopting encryption block onto an existing drive.
	if planEnc != nil {
		liveCheck, err := r.c.LookupSharedDriveByID(ctx, id, state.Name.ValueString())
		if err != nil {
			appendClientError(&resp.Diagnostics, diagContext{
				Action:       "verify shared drive before update",
				ResourceType: "unifidrive_shared_drive",
				ResourceID:   id,
				ResourceName: state.Name.ValueString(),
				Secrets:      r.secrets,
			}, err)
			return
		}
		if planEnc.Enabled.ValueBool() != isDriveEncrypted(liveCheck) {
			addInPlaceEncryptionError(&resp.Diagnostics)
			return
		}
	}

	opts := client.UpdateSharedDriveOptions{
		ExpectedDigest: expectedDigest,
	}
	if renaming {
		n := plan.Name.ValueString()
		opts.Name = &n
	}
	if q, ok := desiredQuotaGB(planQP); ok {
		opts.QuotaGB = &q
		opts.AllowBelowUsage = !planQP.AllowBelowUsage.IsNull() && planQP.AllowBelowUsage.ValueBool()
	}
	if planRB != nil {
		rb := planRB.Enabled.ValueBool()
		opts.SambaRecycleEnabled = &rb
	}

	action := "update shared drive"
	if renaming && opts.QuotaGB == nil && opts.SambaRecycleEnabled == nil {
		action = "rename shared drive"
	}

	updated, err := r.c.UpdateSharedDrive(ctx, id, opts)
	if err != nil && !hasManagedV464Blocks(plan) && !hasManagedV464Blocks(state) &&
		client.IsMissingRouteError(err, "/shared", "/proxy/drive/api/v1/shared") {
		// Legacy firmware fallback when /v1/shared is confirmed absent (404/405)
		// and no Drive 4.6.4 managed blocks are configured.
		if renaming {
			if renameErr := r.c.RenameSharedDriveWithOptions(ctx, id, plan.Name.ValueString(), expectedDigest); renameErr != nil {
				appendClientError(&resp.Diagnostics, diagContext{
					Action:       "rename shared drive",
					ResourceType: "unifidrive_shared_drive",
					ResourceID:   id,
					ResourceName: state.Name.ValueString(),
					Secrets:      r.secrets,
				}, renameErr)
				return
			}
			updated, err = r.c.LookupDriveByID(ctx, id, plan.Name.ValueString())
		} else {
			var live client.Drive
			live, err = r.c.LookupDriveByID(ctx, id, state.Name.ValueString())
			if err == nil {
				if live.Type != "shared" {
					resp.Diagnostics.AddError("Not a shared drive", "unifidrive_shared_drive only manages shared drives; "+id+" is of type "+live.Type+".")
					return
				}
				if actual := client.DriveDigest(live); actual != expectedDigest {
					err = &client.Error{
						Kind:    client.KindPreconditionFailed,
						Code:    "precondition_failed",
						Path:    "/drives",
						Message: fmt.Sprintf("drive %q (%s) changed on the NAS since plan (expected digest %s, got %s)", live.Name, id, expectedDigest, actual),
						Detail:  "Re-run plan to refresh state before applying.",
					}
				} else {
					updated = live
				}
			}
		}
	}
	if err != nil {
		appendClientError(&resp.Diagnostics, diagContext{
			Action:       action,
			ResourceType: "unifidrive_shared_drive",
			ResourceID:   id,
			ResourceName: state.Name.ValueString(),
			Secrets:      r.secrets,
		}, err)
		return
	}

	setPrivateString(ctx, resp.Private, privateKeyDriveDigest, client.DriveDigest(updated), &resp.Diagnostics)
	m := modelFromDrive(updated)
	m.AllowRename = plan.AllowRename
	m.QuotaPolicy = refreshQuotaPolicyObject(ctx, plan.QuotaPolicy, updated, &resp.Diagnostics)
	m.RecycleBin = refreshRecycleBinObject(ctx, plan.RecycleBin, updated, &resp.Diagnostics)
	m.Encryption = refreshEncryptionObject(ctx, plan.Encryption, updated, &resp.Diagnostics)
	m.InitialAccess = plan.InitialAccess
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// Delete deliberately makes no call to the NAS.
func (r *sharedDriveResource) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {
}

func (r *sharedDriveResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func modelFromDrive(d client.Drive) sharedDriveResourceModel {
	quotaBytes, quotaUnlimited, quotaKnown := observeQuota(d.Quota)
	observedQuotaGB := types.Int64Null()
	if d.Quota > 0 {
		observedQuotaGB = types.Int64Value(d.Quota)
	}
	usageBytes := types.Int64Null()
	if d.UsageKnown {
		usageBytes = types.Int64Value(d.Usage)
	}
	return sharedDriveResourceModel{
		ID:                     types.StringValue(d.ID),
		Name:                   types.StringValue(d.Name),
		Type:                   types.StringValue(d.Type),
		Status:                 types.StringValue(d.Status),
		NFSIsolated:            boolPtrValueOrNull(d.NFSIsolated),
		Quota:                  types.Int64Value(d.Quota),
		ObservedQuotaBytes:     quotaBytes,
		ObservedQuotaUnlimited: quotaUnlimited,
		ObservedQuotaKnown:     quotaKnown,
		ObservedQuotaGB:        observedQuotaGB,
		UsageBytes:             usageBytes,
		SambaRecycleEnabled:    boolPtrValueOrNull(d.SambaRecycleEnabled),
		Security:               stringValueOrNull(d.Security),
		EncryptionStatus:       types.StringValue(d.EffectiveEncryptionStatus()),
		SnapshotEnabled:        boolPtrValueOrNull(d.Protections.SnapshotEnabled),
		RemoteBackupEnabled:    boolPtrValueOrNull(d.Protections.RemoteBackupEnabled),
		StoragePoolID:          stringValueOrNull(d.StoragePoolID),
		QuotaPolicy:            types.ObjectNull(sharedDriveQuotaPolicyAttrTypes),
		RecycleBin:             types.ObjectNull(sharedDriveRecycleBinAttrTypes),
		Encryption:             types.ObjectNull(sharedDriveEncryptionAttrTypes),
		InitialAccess:          types.ObjectNull(sharedDriveInitialAccessAttrTypes),
	}
}

func desiredQuotaGB(qp *sharedDriveQuotaPolicyModel) (int64, bool) {
	if qp == nil {
		return 0, false
	}
	if !qp.Unlimited.IsNull() && !qp.Unlimited.IsUnknown() && qp.Unlimited.ValueBool() {
		return -1, true
	}
	if !qp.LimitGB.IsNull() && !qp.LimitGB.IsUnknown() {
		return qp.LimitGB.ValueInt64(), true
	}
	return 0, false
}

func isDriveEncrypted(d client.Drive) bool {
	return strings.EqualFold(d.EffectiveEncryptionStatus(), "encrypted") || d.EffectiveSecurity() == client.SecurityEncryption
}

func refreshQuotaPolicyObject(ctx context.Context, priorObj types.Object, d client.Drive, diags *diag.Diagnostics) types.Object {
	if priorObj.IsNull() || priorObj.IsUnknown() {
		return types.ObjectNull(sharedDriveQuotaPolicyAttrTypes)
	}
	prior, ok := decodeQuotaPolicy(ctx, priorObj, diags)
	if !ok || prior == nil {
		return types.ObjectNull(sharedDriveQuotaPolicyAttrTypes)
	}
	allowBelow := prior.AllowBelowUsage
	if allowBelow.IsNull() || allowBelow.IsUnknown() {
		allowBelow = types.BoolValue(false)
	}
	var unlimited types.Bool
	var limitGB types.Int64
	switch {
	case d.Quota == -1:
		unlimited = types.BoolValue(true)
		limitGB = types.Int64Null()
	case d.Quota > 0:
		unlimited = types.BoolNull()
		if !prior.Unlimited.IsNull() && !prior.Unlimited.IsUnknown() {
			unlimited = types.BoolValue(false)
		}
		limitGB = types.Int64Value(d.Quota)
	default:
		unlimited = types.BoolNull()
		limitGB = types.Int64Null()
	}
	obj, d2 := types.ObjectValue(sharedDriveQuotaPolicyAttrTypes, map[string]attr.Value{
		"unlimited":         unlimited,
		"limit_gb":          limitGB,
		"allow_below_usage": allowBelow,
	})
	diags.Append(d2...)
	return obj
}

func refreshRecycleBinObject(_ context.Context, priorObj types.Object, d client.Drive, diags *diag.Diagnostics) types.Object {
	if priorObj.IsNull() || priorObj.IsUnknown() {
		return types.ObjectNull(sharedDriveRecycleBinAttrTypes)
	}
	obj, d2 := types.ObjectValue(sharedDriveRecycleBinAttrTypes, map[string]attr.Value{
		"enabled": boolPtrValueOrNull(d.SambaRecycleEnabled),
	})
	diags.Append(d2...)
	return obj
}

func refreshEncryptionObject(_ context.Context, priorObj types.Object, d client.Drive, diags *diag.Diagnostics) types.Object {
	if priorObj.IsNull() || priorObj.IsUnknown() {
		return types.ObjectNull(sharedDriveEncryptionAttrTypes)
	}
	obj, d2 := types.ObjectValue(sharedDriveEncryptionAttrTypes, map[string]attr.Value{
		"enabled":          types.BoolValue(isDriveEncrypted(d)),
		"pool_password_wo": types.StringNull(),
	})
	diags.Append(d2...)
	return obj
}

func extractInitialAccess(ctx context.Context, ia *sharedDriveInitialAccessModel, diags *diag.Diagnostics) ([]client.DriveMember, []client.DriveGroup) {
	if ia == nil {
		return nil, nil
	}
	var members []client.DriveMember
	if !ia.Members.IsNull() && !ia.Members.IsUnknown() {
		var raw []sharedDriveMemberModel
		diags.Append(ia.Members.ElementsAs(ctx, &raw, false)...)
		if !diags.HasError() {
			members = make([]client.DriveMember, 0, len(raw))
			for _, m := range raw {
				members = append(members, client.DriveMember{
					ID:   m.UserID.ValueString(),
					Role: m.Role.ValueString(),
				})
			}
		}
	}
	var groups []client.DriveGroup
	if !ia.Groups.IsNull() && !ia.Groups.IsUnknown() {
		var raw []sharedDriveGroupModel
		diags.Append(ia.Groups.ElementsAs(ctx, &raw, false)...)
		if !diags.HasError() {
			groups = make([]client.DriveGroup, 0, len(raw))
			for _, g := range raw {
				groups = append(groups, client.DriveGroup{
					ID:   g.GroupID.ValueString(),
					Role: g.Role.ValueString(),
				})
			}
		}
	}
	return members, groups
}
