package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

var _ datasource.DataSourceWithConfigure = (*sharedDriveAccessDataSource)(nil)

// sharedDriveAccessDataSource: data "unifidrive_shared_drive_access".
// Read-only effective access and exclusivity analysis for one shared drive.
type sharedDriveAccessDataSource struct {
	c       *client.Client
	secrets []string
}

type accessEffectiveUserModel struct {
	UserID        types.String `tfsdk:"user_id"`
	Username      types.String `tfsdk:"username"`
	EffectiveRole types.String `tfsdk:"effective_role"`
	IsDriveAdmin  types.Bool   `tfsdk:"is_drive_admin"`
	Sources       types.List   `tfsdk:"sources"`
}

type accessNFSExportModel struct {
	Client       types.String `tfsdk:"client"`
	Async        types.Bool   `tfsdk:"async"`
	Permission   types.String `tfsdk:"permission"`
	NoRootSquash types.Bool   `tfsdk:"no_root_squash"`
}

type accessPublicLinkModel struct {
	ID            types.String `tfsdk:"id"`
	Type          types.String `tfsdk:"type"`
	Path          types.String `tfsdk:"path"`
	ExpiresAt     types.String `tfsdk:"expires_at"`
	UploadEnabled types.Bool   `tfsdk:"upload_enabled"`
	HasPassword   types.Bool   `tfsdk:"has_password"`
	Status        types.String `tfsdk:"status"`
}

type sharedDriveAccessDataSourceModel struct {
	SharedDriveID         types.String               `tfsdk:"shared_drive_id"`
	DirectUsers           []driveMemberSummaryModel  `tfsdk:"direct_users"`
	DirectGroups          []driveGroupSummaryModel   `tfsdk:"direct_groups"`
	EffectiveUsers        []accessEffectiveUserModel `tfsdk:"effective_users"`
	ImplicitAdminIDs      types.List                 `tfsdk:"implicit_admin_ids"`
	NFSExports            []accessNFSExportModel     `tfsdk:"nfs_exports"`
	PublicLinks           []accessPublicLinkModel    `tfsdk:"public_links"`
	SMBEnabled            types.Bool                 `tfsdk:"smb_enabled"`
	NFSEnabled            types.Bool                 `tfsdk:"nfs_enabled"`
	TimeMachineEnabled    types.Bool                 `tfsdk:"time_machine_enabled"`
	AdvancedACLEnabled    types.Bool                 `tfsdk:"advanced_acl_enabled"`
	ExclusivityVerifiable types.Bool                 `tfsdk:"exclusivity_verifiable"`
	UnverifiableChannels  types.List                 `tfsdk:"unverifiable_channels"`
}

func newSharedDriveAccessDataSource() datasource.DataSource { return &sharedDriveAccessDataSource{} }

func (d *sharedDriveAccessDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, r *datasource.MetadataResponse) {
	r.TypeName = req.ProviderTypeName + "_shared_drive_access"
}

func (d *sharedDriveAccessDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, r *datasource.SchemaResponse) {
	const (
		descDS = "Analyzes effective access and exclusivity verifiability for one UniFi Drive shared drive by combining direct RBAC grants, " +
			"expanded group memberships, implicit Drive admins, NFS exports, public share links, and global service flags. Requires local session authentication. Read-only."
		descDriveID       = "ID of the shared drive to analyze."
		descDirectUsers   = "Direct user RBAC entries on this shared drive, sorted by `user_id`."
		descDirectGroups  = "Direct group RBAC entries on this shared drive, sorted by `group_id`."
		descEffective     = "Effective user access combining direct user grants, expanded group memberships, and implicit Drive admins, sorted by `user_id`."
		descUserID        = "UniFi OS user unique ID."
		descUsername      = "UniFi OS username when resolved from user inventory; null otherwise."
		descEffRole       = "Highest effective RBAC role (`admin`, `owner`, `editor`, or `viewer`)."
		descIsDriveAdmin  = "Whether this user holds implicit UniFi Drive admin privileges."
		descSources       = "Sorted provenance labels explaining why this user has access (for example `direct`, `group:<id>`, `drive_admin`)."
		descGroupID       = "UniFi OS or Drive group ID."
		descRole          = "Drive 4.6.4 RBAC role (`admin`, `owner`, `editor`, or `viewer`)."
		descImplicitAdmin = "Sorted list of UniFi OS user IDs holding implicit Drive admin privileges."
		descNFSExports    = "Active NFS client exports referencing this shared drive."
		descNFSClient     = "NFS client IP address or CIDR."
		descNFSAsync      = "Whether async mode is enabled on the NFS client entry."
		descNFSPerm       = "NFS export permission (`ro` or `rw`)."
		descNFSNoRootSq   = "Whether `no_root_squash` (NFS Isolated mode) applies to this export."
		descPublicLinks   = "Active public file-sharing links attributed to this shared drive."
		descLinkID        = "Public link ID."
		descLinkType      = "Link type (for example `public`)."
		descLinkPath      = "Shared drive path exposed by the link."
		descLinkExpires   = "Expiration timestamp if configured; null otherwise."
		descLinkUpload    = "Whether uploads are enabled on the link."
		descLinkPassword  = "Whether the link is password-protected."
		descLinkStatus    = "Link status reported by Drive."
		descSMB           = "Whether the global SMB service is enabled."
		descNFS           = "Whether the global NFS service is enabled."
		descTM            = "Whether the global Time Machine service is enabled (global-only in Drive 4.6.4)."
		descAdvACL        = "Whether global Advanced ACL mode is enabled."
		descExclusivity   = "Whether every access channel affecting this shared drive could be verified."
		descUnverifiable  = "Sorted list of channel identifiers that prevented full exclusivity verification."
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
			"shared_drive_id": schema.StringAttribute{
				Required:            true,
				Description:         descDriveID,
				MarkdownDescription: descDriveID,
				Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"direct_users": schema.ListNestedAttribute{
				Computed:            true,
				Description:         descDirectUsers,
				MarkdownDescription: descDirectUsers,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"user_id": str(descUserID),
						"role":    str(descRole),
					},
				},
			},
			"direct_groups": schema.ListNestedAttribute{
				Computed:            true,
				Description:         descDirectGroups,
				MarkdownDescription: descDirectGroups,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"group_id": str(descGroupID),
						"role":     str(descRole),
					},
				},
			},
			"effective_users": schema.ListNestedAttribute{
				Computed:            true,
				Description:         descEffective,
				MarkdownDescription: descEffective,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"user_id":        str(descUserID),
						"username":       str(descUsername),
						"effective_role": str(descEffRole),
						"is_drive_admin": boolAttr(descIsDriveAdmin),
						"sources": schema.ListAttribute{
							Computed:            true,
							ElementType:         types.StringType,
							Description:         descSources,
							MarkdownDescription: descSources,
						},
					},
				},
			},
			"implicit_admin_ids": schema.ListAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				Description:         descImplicitAdmin,
				MarkdownDescription: descImplicitAdmin,
			},
			"nfs_exports": schema.ListNestedAttribute{
				Computed:            true,
				Description:         descNFSExports,
				MarkdownDescription: descNFSExports,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"client":         str(descNFSClient),
						"async":          boolAttr(descNFSAsync),
						"permission":     str(descNFSPerm),
						"no_root_squash": boolAttr(descNFSNoRootSq),
					},
				},
			},
			"public_links": schema.ListNestedAttribute{
				Computed:            true,
				Description:         descPublicLinks,
				MarkdownDescription: descPublicLinks,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"id":             str(descLinkID),
						"type":           str(descLinkType),
						"path":           str(descLinkPath),
						"expires_at":     str(descLinkExpires),
						"upload_enabled": boolAttr(descLinkUpload),
						"has_password":   boolAttr(descLinkPassword),
						"status":         str(descLinkStatus),
					},
				},
			},
			"smb_enabled":            boolAttr(descSMB),
			"nfs_enabled":            boolAttr(descNFS),
			"time_machine_enabled":   boolAttr(descTM),
			"advanced_acl_enabled":   boolAttr(descAdvACL),
			"exclusivity_verifiable": boolAttr(descExclusivity),
			"unverifiable_channels": schema.ListAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				Description:         descUnverifiable,
				MarkdownDescription: descUnverifiable,
			},
		},
	}
}

func (d *sharedDriveAccessDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, r *datasource.ConfigureResponse) {
	d.c, d.secrets = clientFrom(req.ProviderData, &r.Diagnostics)
}

func (d *sharedDriveAccessDataSource) Read(ctx context.Context, req datasource.ReadRequest, r *datasource.ReadResponse) {
	if d.c == nil {
		r.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	var cfg sharedDriveAccessDataSourceModel
	r.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if r.Diagnostics.HasError() {
		return
	}

	driveID := cfg.SharedDriveID.ValueString()
	a, err := d.c.GetSharedDriveAccessAnalysis(ctx, driveID)
	if err != nil {
		appendClientError(&r.Diagnostics, diagContext{
			Action:       "analyze shared drive access",
			ResourceType: "unifidrive_shared_drive_access",
			ResourceID:   driveID,
			Secrets:      d.secrets,
		}, err)
		return
	}

	directUsers := make([]driveMemberSummaryModel, 0, len(a.DirectUsers))
	for _, u := range a.DirectUsers {
		directUsers = append(directUsers, driveMemberSummaryModel{
			UserID: types.StringValue(u.ID),
			Role:   types.StringValue(u.Role),
		})
	}
	directGroups := make([]driveGroupSummaryModel, 0, len(a.DirectGroups))
	for _, g := range a.DirectGroups {
		directGroups = append(directGroups, driveGroupSummaryModel{
			GroupID: types.StringValue(g.ID),
			Role:    types.StringValue(g.Role),
		})
	}
	effectiveUsers := make([]accessEffectiveUserModel, 0, len(a.EffectiveUsers))
	for _, eu := range a.EffectiveUsers {
		srcList, diags := types.ListValueFrom(ctx, types.StringType, nonNilStringSlice(eu.Sources))
		r.Diagnostics.Append(diags...)
		effectiveUsers = append(effectiveUsers, accessEffectiveUserModel{
			UserID:        types.StringValue(eu.UserID),
			Username:      stringValueOrNull(eu.Username),
			EffectiveRole: types.StringValue(eu.EffectiveRole),
			IsDriveAdmin:  types.BoolValue(eu.IsDriveAdmin),
			Sources:       srcList,
		})
	}
	nfsExports := make([]accessNFSExportModel, 0, len(a.NFSExports))
	for _, e := range a.NFSExports {
		nfsExports = append(nfsExports, accessNFSExportModel{
			Client:       types.StringValue(e.Client),
			Async:        types.BoolValue(e.Async),
			Permission:   types.StringValue(e.Permission),
			NoRootSquash: types.BoolValue(e.NoRootSquash),
		})
	}
	publicLinks := make([]accessPublicLinkModel, 0, len(a.PublicLinks))
	for _, l := range a.PublicLinks {
		publicLinks = append(publicLinks, accessPublicLinkModel{
			ID:            types.StringValue(l.ID),
			Type:          stringValueOrNull(l.Type),
			Path:          stringValueOrNull(l.Path),
			ExpiresAt:     stringValueOrNull(l.ExpiresAt),
			UploadEnabled: types.BoolValue(l.UploadEnabled),
			HasPassword:   types.BoolValue(l.HasPassword),
			Status:        stringValueOrNull(l.Status),
		})
	}

	adminList, diags := types.ListValueFrom(ctx, types.StringType, nonNilStringSlice(a.ImplicitAdminIDs))
	r.Diagnostics.Append(diags...)
	unverifiableList, diags := types.ListValueFrom(ctx, types.StringType, nonNilStringSlice(a.UnverifiableChannels))
	r.Diagnostics.Append(diags...)
	if r.Diagnostics.HasError() {
		return
	}

	state := sharedDriveAccessDataSourceModel{
		SharedDriveID:         types.StringValue(a.DriveID),
		DirectUsers:           directUsers,
		DirectGroups:          directGroups,
		EffectiveUsers:        effectiveUsers,
		ImplicitAdminIDs:      adminList,
		NFSExports:            nfsExports,
		PublicLinks:           publicLinks,
		SMBEnabled:            types.BoolValue(a.SMBEnabled),
		NFSEnabled:            types.BoolValue(a.NFSEnabled),
		TimeMachineEnabled:    types.BoolValue(a.TimeMachineEnabled),
		AdvancedACLEnabled:    types.BoolValue(a.AdvancedACLEnabled),
		ExclusivityVerifiable: types.BoolValue(a.ExclusivityVerifiable),
		UnverifiableChannels:  unverifiableList,
	}
	r.Diagnostics.Append(r.State.Set(ctx, &state)...)
}
