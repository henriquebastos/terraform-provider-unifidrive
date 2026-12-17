package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
	"github.com/henriquebastos/terraform-provider-unifidrive/internal/drivecore"
)

func (r *sharedDriveResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	storagePath := client.EndpointPath(client.EndpointStorage)
	descResource := "A UniFi Drive shared drive, managed through the private, undocumented API of the UniFi Drive web application.\n\n" +
		fmt.Sprintf("Creating the resource creates a shared drive on an operational storage pool resolved via `GET %s` ", storagePath) +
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
	descPool := fmt.Sprintf("Storage pool of the drive. On creation, resolved via `GET %s` (defaulting to the sole operational pool when omitted, even on a NAS with zero existing shared drives; falling back to legacy existing-drive pool discovery only if the storage route is absent). Must be non-empty when set. Cannot be changed afterwards.", storagePath)
	const (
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
							int64validator.Between(1, drivecore.MaxQuotaGB),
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
