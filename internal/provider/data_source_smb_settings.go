package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

var _ datasource.DataSourceWithConfigure = (*smbSettingsDataSource)(nil)

// smbSettingsDataSource: data "unifidrive_smb_settings". Read-only summary of
// global SMB, Time Machine, NFS, file sharing, and Advanced ACL settings on
// UniFi Drive 4.6.4 (requires local session authentication).
type smbSettingsDataSource struct {
	c       *client.Client
	secrets []string
}

type smbSettingsModel struct {
	SMBEnabled                  types.Bool  `tfsdk:"smb_enabled"`
	PersonalDriveRecycleEnabled types.Bool  `tfsdk:"personal_drive_recycle_enabled"`
	TimeMachineEnabled          types.Bool  `tfsdk:"time_machine_enabled"`
	NFSEnabled                  types.Bool  `tfsdk:"nfs_enabled"`
	FileSharingEnabled          types.Bool  `tfsdk:"file_sharing_enabled"`
	GuestUploadsEnabled         types.Bool  `tfsdk:"guest_uploads_enabled"`
	PublicLinkCount             types.Int64 `tfsdk:"public_link_count"`
	AdvancedACLEnabled          types.Bool  `tfsdk:"advanced_acl_enabled"`
	AdvancedACLDefaultOn        types.Bool  `tfsdk:"advanced_acl_default_on"`
}

func newSMBSettingsDataSource() datasource.DataSource { return &smbSettingsDataSource{} }

func (d *smbSettingsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, r *datasource.MetadataResponse) {
	r.TypeName = req.ProviderTypeName + "_smb_settings"
}

func (d *smbSettingsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, r *datasource.SchemaResponse) {
	const (
		descDS = "Reads global SMB, Time Machine, NFS, file-sharing, and Advanced ACL service flags from UniFi Drive 4.6.4. " +
			"Requires local session authentication (`username` and `password`). Read-only.\n\n" +
			"Note: Time Machine is global-only in Drive 4.6.4 (`time_machine_enabled` reports only whether the global service is enabled; " +
			"it does not prove client connectivity or completed backups). Per-share SMB recycle bin settings are managed on `unifidrive_shared_drive`."
		descSMB            = "Whether the global SMB file service is enabled (`GET /v1/services/smb/settings`)."
		descPersonalRecycl = "Whether the personal-drive SMB recycle bin is enabled globally (`GET /v1/services/smb/advanced-settings`)."
		descTimeMachine    = "Whether the global Time Machine service is enabled (`GET /v1/services/time-machine/settings`). Global-only in Drive 4.6.4; does not prove client access or completed backup."
		descNFS            = "Whether the global NFS service is enabled (`GET /v1/services/nfs/settings`)."
		descFileSharing    = "Whether global public file sharing is enabled (`GET /v1/file-sharing/info` and `GET /v1/file-sharing/settings`)."
		descGuestUploads   = "Whether non-admin personal-drive guest uploads are enabled (`GET /v1/file-sharing/settings`)."
		descPublicLinks    = "Total number of active public file-sharing links across the NAS (`GET /v1/file-sharing/links`)."
		descAdvACL         = "Whether global Advanced ACL mode is enabled (`GET /v2/acl/settings`)."
		descAdvACLDefault  = "Whether Advanced ACL mode is enabled by default for new drives (`GET /v2/acl/settings`)."
	)

	boolAttr := func(desc string) schema.BoolAttribute {
		return schema.BoolAttribute{Computed: true, Description: desc, MarkdownDescription: desc}
	}

	r.Schema = schema.Schema{
		Description:         descDS,
		MarkdownDescription: descDS,
		Attributes: map[string]schema.Attribute{
			"smb_enabled":                    boolAttr(descSMB),
			"personal_drive_recycle_enabled": boolAttr(descPersonalRecycl),
			"time_machine_enabled":           boolAttr(descTimeMachine),
			"nfs_enabled":                    boolAttr(descNFS),
			"file_sharing_enabled":           boolAttr(descFileSharing),
			"guest_uploads_enabled":          boolAttr(descGuestUploads),
			"public_link_count": schema.Int64Attribute{
				Computed:            true,
				Description:         descPublicLinks,
				MarkdownDescription: descPublicLinks,
			},
			"advanced_acl_enabled":    boolAttr(descAdvACL),
			"advanced_acl_default_on": boolAttr(descAdvACLDefault),
		},
	}
}

func (d *smbSettingsDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, r *datasource.ConfigureResponse) {
	d.c, d.secrets = clientFrom(req.ProviderData, &r.Diagnostics)
}

func (d *smbSettingsDataSource) Read(ctx context.Context, _ datasource.ReadRequest, r *datasource.ReadResponse) {
	if d.c == nil {
		r.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	summary, err := d.c.GetServicesSummary(ctx)
	if err != nil {
		appendClientError(&r.Diagnostics, diagContext{
			Action:       "read SMB and global service settings",
			ResourceType: "unifidrive_smb_settings",
			Secrets:      d.secrets,
		}, err)
		return
	}

	m := smbSettingsModel{
		SMBEnabled:                  types.BoolValue(summary.SMB.Enabled),
		PersonalDriveRecycleEnabled: types.BoolValue(summary.SMB.PersonalDriveRecycleEnabled),
		TimeMachineEnabled:          types.BoolValue(summary.TimeMachine.Enabled),
		NFSEnabled:                  types.BoolValue(summary.NFS.Enabled),
		FileSharingEnabled:          types.BoolValue(summary.FileSharing.Enabled || summary.FileSharing.InfoEnabled),
		GuestUploadsEnabled:         types.BoolValue(summary.FileSharing.NonAdminPersonalDriveGuestUploads),
		PublicLinkCount:             types.Int64Value(int64(len(summary.FileSharing.Links))),
		AdvancedACLEnabled:          types.BoolValue(summary.ACL.Enabled),
		AdvancedACLDefaultOn:        types.BoolValue(summary.ACL.DefaultOn),
	}
	r.Diagnostics.Append(r.State.Set(ctx, &m)...)
}
