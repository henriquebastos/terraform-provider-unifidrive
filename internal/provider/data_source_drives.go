package provider

import (
	"context"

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

type driveModel struct {
	ID                  types.String `tfsdk:"id"`
	Name                types.String `tfsdk:"name"`
	Type                types.String `tfsdk:"type"`
	Status              types.String `tfsdk:"status"`
	NFSIsolated         types.Bool   `tfsdk:"nfs_isolated"`
	Quota               types.Int64  `tfsdk:"quota"`
	QuotaBytes          types.Int64  `tfsdk:"quota_bytes"`
	QuotaUnlimited      types.Bool   `tfsdk:"quota_unlimited"`
	QuotaKnown          types.Bool   `tfsdk:"quota_known"`
	EncryptionStatus    types.String `tfsdk:"encryption_status"`
	StoragePoolID       types.String `tfsdk:"storage_pool_id"`
	SnapshotEnabled     types.Bool   `tfsdk:"snapshot_enabled"`
	RemoteBackupEnabled types.Bool   `tfsdk:"remote_backup_enabled"`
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
		descQuotaBytes     = "Observed quota limit in bytes when limited; null when unlimited or unknown."
		descQuotaUnlimited = "Whether the drive quota is observed as unlimited (`-1` on the NAS); null when unknown."
		descQuotaKnown     = "Whether the NAS reported a known quota state (`quota_bytes` or `quota_unlimited`)."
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
	sortDrives(ds)
	m := drivesModel{Drives: make([]driveModel, 0, len(ds))}
	for _, x := range ds {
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
			EncryptionStatus:    types.StringValue(x.Protections.EncryptionStatus),
			StoragePoolID:       stringValueOrNull(x.StoragePoolID),
			SnapshotEnabled:     boolPtrValueOrNull(x.Protections.SnapshotEnabled),
			RemoteBackupEnabled: boolPtrValueOrNull(x.Protections.RemoteBackupEnabled),
		})
	}
	r.Diagnostics.Append(r.State.Set(ctx, &m)...)
}
