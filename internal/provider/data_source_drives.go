package provider

import (
	"context"
	"sort"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

var _ datasource.DataSourceWithConfigure = (*drivesDataSource)(nil)

// drivesDataSource: data "unifidrive_drives". Read-only list of all drives.
type drivesDataSource struct {
	c       *client.Client
	secrets []string
}

type driveMemberSummaryModel struct {
	UserID types.String `tfsdk:"user_id"`
	Role   types.String `tfsdk:"role"`
}

type driveGroupSummaryModel struct {
	GroupID types.String `tfsdk:"group_id"`
	Role    types.String `tfsdk:"role"`
}

type driveModel struct {
	ID                  types.String              `tfsdk:"id"`
	Name                types.String              `tfsdk:"name"`
	Type                types.String              `tfsdk:"type"`
	Status              types.String              `tfsdk:"status"`
	NFSIsolated         types.Bool                `tfsdk:"nfs_isolated"`
	Quota               types.Int64               `tfsdk:"quota"`
	QuotaBytes          types.Int64               `tfsdk:"quota_bytes"`
	QuotaUnlimited      types.Bool                `tfsdk:"quota_unlimited"`
	QuotaKnown          types.Bool                `tfsdk:"quota_known"`
	UsageBytes          types.Int64               `tfsdk:"usage_bytes"`
	SambaRecycleEnabled types.Bool                `tfsdk:"samba_recycle_enabled"`
	MemberCount         types.Int64               `tfsdk:"member_count"`
	Role                types.String              `tfsdk:"role"`
	Members             []driveMemberSummaryModel `tfsdk:"members"`
	Groups              []driveGroupSummaryModel  `tfsdk:"groups"`
	EncryptionStatus    types.String              `tfsdk:"encryption_status"`
	StoragePoolID       types.String              `tfsdk:"storage_pool_id"`
	SnapshotEnabled     types.Bool                `tfsdk:"snapshot_enabled"`
	RemoteBackupEnabled types.Bool                `tfsdk:"remote_backup_enabled"`
}

type drivesModel struct {
	Drives []driveModel `tfsdk:"drives"`
}

func newDrivesDataSource() datasource.DataSource { return &drivesDataSource{} }

func (d *drivesDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, r *datasource.MetadataResponse) {
	r.TypeName = req.ProviderTypeName + "_drives"
}

func (d *drivesDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, r *datasource.SchemaResponse) {
	const (
		descDS             = "Lists every UniFi Drive drive of the NAS, shared and personal, including drives in NFS isolated mode. Read-only."
		descDrives         = "Drives, sorted by name."
		descID             = "Drive id. Use it as a key in the `shares` map of `unifidrive_nfs_clients`, or to import a `unifidrive_shared_drive`."
		descName           = "Drive name."
		descType           = "Drive type: `shared` or `personal`."
		descStatus         = "Drive status as reported by the NAS, for example `active`."
		descIsolated       = "Whether the drive is in NFS Isolated mode. This mode is permanent on the NAS and is never changed by this provider. Null for a personal drive."
		descQuota          = "Raw quota value as reported by the NAS. Prefer `quota_bytes`, `quota_unlimited`, and `quota_known`."
		descQuotaBytes     = "Observed quota limit value when limited; null when unlimited or unknown."
		descQuotaUnlimited = "Whether the drive quota is observed as unlimited (`-1` on the NAS); null when unknown."
		descQuotaKnown     = "Whether the NAS reported a known quota state (`quota_bytes` or `quota_unlimited`)."
		descUsageBytes     = "Observed current storage usage in bytes reported by the NAS; null when unreported."
		descSambaRecycle   = "Whether the per-share SMB recycle bin is enabled; null when unreported."
		descMemberCount    = "Number of direct member entries reported for the drive."
		descRole           = "Authenticated caller's role on the drive (for example `admin`, `owner`, `editor`, or `viewer`); null when unreported."
		descMembers        = "Direct user RBAC entries reported for shared drives, sorted by `user_id`."
		descGroups         = "Direct group RBAC entries reported for the drive, sorted by `group_id`."
		descUserID         = "UniFi OS user unique ID."
		descGroupID        = "UniFi OS or Drive group ID."
		descGrantRole      = "Drive 4.6.4 RBAC role (`admin`, `owner`, `editor`, or `viewer`)."
		descEnc            = "Encryption status as reported by the NAS."
		descPool           = "Storage pool id of the drive; null when unreported by the NAS."
		descSnapshot       = "Whether snapshots are enabled on the drive as reported by the NAS; null when unreported."
		descRemoteBackup   = "Whether remote backup is enabled on the drive as reported by the NAS; null when unreported."
	)
	str := func(desc string) schema.StringAttribute {
		return schema.StringAttribute{Computed: true, Description: desc, MarkdownDescription: desc}
	}
	boolAttr := func(desc string) schema.BoolAttribute {
		return schema.BoolAttribute{Computed: true, Description: desc, MarkdownDescription: desc}
	}
	r.Schema = schema.Schema{
		Description:         descDS,
		MarkdownDescription: descDS,
		Attributes: map[string]schema.Attribute{
			"drives": schema.ListNestedAttribute{
				Computed:            true,
				Description:         descDrives,
				MarkdownDescription: descDrives,
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"id":                    str(descID),
					"name":                  str(descName),
					"type":                  str(descType),
					"status":                str(descStatus),
					"nfs_isolated":          boolAttr(descIsolated),
					"quota":                 schema.Int64Attribute{Computed: true, Description: descQuota, MarkdownDescription: descQuota},
					"quota_bytes":           schema.Int64Attribute{Computed: true, Description: descQuotaBytes, MarkdownDescription: descQuotaBytes},
					"quota_unlimited":       boolAttr(descQuotaUnlimited),
					"quota_known":           boolAttr(descQuotaKnown),
					"usage_bytes":           schema.Int64Attribute{Computed: true, Description: descUsageBytes, MarkdownDescription: descUsageBytes},
					"samba_recycle_enabled": boolAttr(descSambaRecycle),
					"member_count":          schema.Int64Attribute{Computed: true, Description: descMemberCount, MarkdownDescription: descMemberCount},
					"role":                  str(descRole),
					"members": schema.ListNestedAttribute{
						Computed:            true,
						Description:         descMembers,
						MarkdownDescription: descMembers,
						NestedObject: schema.NestedAttributeObject{
							Attributes: map[string]schema.Attribute{
								"user_id": str(descUserID),
								"role":    str(descGrantRole),
							},
						},
					},
					"groups": schema.ListNestedAttribute{
						Computed:            true,
						Description:         descGroups,
						MarkdownDescription: descGroups,
						NestedObject: schema.NestedAttributeObject{
							Attributes: map[string]schema.Attribute{
								"group_id": str(descGroupID),
								"role":     str(descGrantRole),
							},
						},
					},
					"encryption_status":     str(descEnc),
					"storage_pool_id":       str(descPool),
					"snapshot_enabled":      boolAttr(descSnapshot),
					"remote_backup_enabled": boolAttr(descRemoteBackup),
				}},
			},
		},
	}
}

func (d *drivesDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, r *datasource.ConfigureResponse) {
	d.c, d.secrets = clientFrom(req.ProviderData, &r.Diagnostics)
}

func (d *drivesDataSource) Read(ctx context.Context, _ datasource.ReadRequest, r *datasource.ReadResponse) {
	if d.c == nil {
		r.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	ds, err := d.c.ListDrives(ctx)
	if err != nil {
		appendClientError(&r.Diagnostics, diagContext{Action: "read drives", Secrets: d.secrets}, err)
		return
	}

	sharedByID := make(map[string]client.Drive)
	if shared, sharedErr := d.c.ListSharedDrives(ctx); sharedErr == nil {
		for _, sd := range shared {
			sharedByID[sd.ID] = sd
		}
	} else if !client.IsMissingRouteError(sharedErr, "/shared", "/proxy/drive/api/v1/shared") {
		appendClientError(&r.Diagnostics, diagContext{Action: "read shared drives", Secrets: d.secrets}, sharedErr)
		return
	}

	sortDrives(ds)
	m := drivesModel{Drives: make([]driveModel, 0, len(ds))}
	for _, x := range ds {
		members := x.Members
		groups := x.Groups
		sambaRecycle := x.SambaRecycleEnabled
		usage := x.Usage
		usageKnown := x.UsageKnown
		if sd, ok := sharedByID[x.ID]; ok {
			members = sd.Members
			groups = sd.Groups
			if sambaRecycle == nil && sd.SambaRecycleEnabled != nil {
				sambaRecycle = sd.SambaRecycleEnabled
			}
			if !usageKnown && sd.UsageKnown {
				usage = sd.Usage
				usageKnown = true
			}
		}

		sortedMembers := append([]client.DriveMember(nil), members...)
		sort.Slice(sortedMembers, func(i, j int) bool { return sortedMembers[i].ID < sortedMembers[j].ID })
		memberModels := make([]driveMemberSummaryModel, 0, len(sortedMembers))
		for _, mem := range sortedMembers {
			memberModels = append(memberModels, driveMemberSummaryModel{
				UserID: types.StringValue(mem.ID),
				Role:   types.StringValue(mem.Role),
			})
		}

		sortedGroups := append([]client.DriveGroup(nil), groups...)
		sort.Slice(sortedGroups, func(i, j int) bool { return sortedGroups[i].ID < sortedGroups[j].ID })
		groupModels := make([]driveGroupSummaryModel, 0, len(sortedGroups))
		for _, grp := range sortedGroups {
			groupModels = append(groupModels, driveGroupSummaryModel{
				GroupID: types.StringValue(grp.ID),
				Role:    types.StringValue(grp.Role),
			})
		}

		memberCount := x.MemberCount
		if len(memberModels) > memberCount {
			memberCount = len(memberModels)
		}

		usageBytes := types.Int64Null()
		if usageKnown {
			usageBytes = types.Int64Value(usage)
		}

		quotaBytes, quotaUnlimited, quotaKnown := observeQuota(x.Quota)
		m.Drives = append(m.Drives, driveModel{
			ID:                  types.StringValue(x.ID),
			Name:                types.StringValue(x.Name),
			Type:                types.StringValue(x.Type),
			Status:              types.StringValue(x.Status),
			NFSIsolated:         boolPtrValueOrNull(x.NFSIsolated),
			Quota:               types.Int64Value(x.Quota),
			QuotaBytes:          quotaBytes,
			QuotaUnlimited:      quotaUnlimited,
			QuotaKnown:          quotaKnown,
			UsageBytes:          usageBytes,
			SambaRecycleEnabled: boolPtrValueOrNull(sambaRecycle),
			MemberCount:         types.Int64Value(int64(memberCount)),
			Role:                stringValueOrNull(x.Role),
			Members:             memberModels,
			Groups:              groupModels,
			EncryptionStatus:    types.StringValue(x.EffectiveEncryptionStatus()),
			StoragePoolID:       stringValueOrNull(x.StoragePoolID),
			SnapshotEnabled:     boolPtrValueOrNull(x.Protections.SnapshotEnabled),
			RemoteBackupEnabled: boolPtrValueOrNull(x.Protections.RemoteBackupEnabled),
		})
	}
	r.Diagnostics.Append(r.State.Set(ctx, &m)...)
}
