package provider

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

var (
	_ datasource.DataSourceWithConfigure = (*identitiesDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*userDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*groupDataSource)(nil)
)

type identityRoleModel struct {
	ID         types.String `tfsdk:"id"`
	Name       types.String `tfsdk:"name"`
	SystemRole types.Bool   `tfsdk:"system_role"`
}

type identityUserModel struct {
	ID                types.String        `tfsdk:"id"`
	SSOUUID           types.String        `tfsdk:"sso_uuid"`
	Username          types.String        `tfsdk:"username"`
	DisplayName       types.String        `tfsdk:"display_name"`
	Email             types.String        `tfsdk:"email"`
	Status            types.String        `tfsdk:"status"`
	UserStatus        types.String        `tfsdk:"user_status"`
	OnlyLocalAccount  types.Bool          `tfsdk:"only_local_account"`
	LocalAccountExist types.Bool          `tfsdk:"local_account_exist"`
	Roles             []identityRoleModel `tfsdk:"roles"`
	DrivePermissions  types.List          `tfsdk:"drive_permissions"`
	IsDriveAdmin      types.Bool          `tfsdk:"is_drive_admin"`
	GroupIDs          types.List          `tfsdk:"group_ids"`
}

type identityGroupModel struct {
	ID            types.String `tfsdk:"id"`
	Name          types.String `tfsdk:"name"`
	MemberUserIDs types.List   `tfsdk:"member_user_ids"`
}

type identitiesDataSourceModel struct {
	Users  []identityUserModel  `tfsdk:"users"`
	Groups []identityGroupModel `tfsdk:"groups"`
}

func identityUserSchemaAttributes(idOptional, usernameOptional bool) map[string]schema.Attribute {
	const (
		descID          = "Stable UniFi OS user identifier (`unique_id`)."
		descSSOUUID     = "UniFi SSO UUID for cloud-linked accounts; null for local-only accounts."
		descUsername    = "Username of the account; null when absent."
		descDisplayName = "Display name derived from `full_name`, `first_name` + `last_name`, or `username`; null when absent."
		descEmail       = "Email address of the user; null when absent."
		descStatus      = "Account status (for example `ACTIVE`); null when absent."
		descUserStatus  = "UniFi user status (for example `ACTIVE`); null when absent."
		descOnlyLocal   = "Whether this account exists only locally on the UniFi OS console."
		descLocalExist  = "Whether local credentials exist for this account."
		descRoles       = "UniFi OS roles assigned to the user, sorted by `id` then `name`."
		descRoleID      = "Role identifier (`unique_id`)."
		descRoleName    = "Role display name."
		descSystemRole  = "Whether this is a built-in UniFi OS system role."
		descDrivePerms  = "Sorted list of permissions under `drive.management`."
		descDriveAdmin  = "Whether the user holds administrative privileges over UniFi Drive."
		descGroupIDs    = "Sorted list of group IDs the user belongs to."
	)
	str := func(desc string) schema.StringAttribute {
		return schema.StringAttribute{Computed: true, Description: desc, MarkdownDescription: desc}
	}
	boolAttr := func(desc string) schema.BoolAttribute {
		return schema.BoolAttribute{Computed: true, Description: desc, MarkdownDescription: desc}
	}
	strList := func(desc string) schema.ListAttribute {
		return schema.ListAttribute{Computed: true, ElementType: types.StringType, Description: desc, MarkdownDescription: desc}
	}

	idAttr := str(descID)
	if idOptional {
		idAttr.Optional = true
		idAttr.Description = "Stable UniFi OS user identifier (`unique_id`) to look up. Exactly one of `id` or `username` must be set."
		idAttr.MarkdownDescription = idAttr.Description
		idAttr.Validators = []validator.String{
			stringvalidator.ExactlyOneOf(path.MatchRoot("id"), path.MatchRoot("username")),
			stringvalidator.LengthAtLeast(1),
		}
	}
	usernameAttr := str(descUsername)
	if usernameOptional {
		usernameAttr.Optional = true
		usernameAttr.Description = "Username to look up (matched case-insensitively; errors if ambiguous). Exactly one of `id` or `username` must be set."
		usernameAttr.MarkdownDescription = usernameAttr.Description
		usernameAttr.Validators = []validator.String{
			stringvalidator.LengthAtLeast(1),
		}
	}

	return map[string]schema.Attribute{
		"id":                  idAttr,
		"sso_uuid":            str(descSSOUUID),
		"username":            usernameAttr,
		"display_name":        str(descDisplayName),
		"email":               str(descEmail),
		"status":              str(descStatus),
		"user_status":         str(descUserStatus),
		"only_local_account":  boolAttr(descOnlyLocal),
		"local_account_exist": boolAttr(descLocalExist),
		"roles": schema.ListNestedAttribute{
			Computed:            true,
			Description:         descRoles,
			MarkdownDescription: descRoles,
			NestedObject: schema.NestedAttributeObject{
				Attributes: map[string]schema.Attribute{
					"id":          str(descRoleID),
					"name":        str(descRoleName),
					"system_role": boolAttr(descSystemRole),
				},
			},
		},
		"drive_permissions": strList(descDrivePerms),
		"is_drive_admin":    boolAttr(descDriveAdmin),
		"group_ids":         strList(descGroupIDs),
	}
}

func identityGroupSchemaAttributes(lookup bool) map[string]schema.Attribute {
	const (
		descID      = "Stable UniFi OS user group identifier (`unique_id`)."
		descName    = "User group display name."
		descMembers = "Sorted list of member user IDs belonging to this group."
	)
	idAttr := schema.StringAttribute{Computed: true, Description: descID, MarkdownDescription: descID}
	nameAttr := schema.StringAttribute{Computed: true, Description: descName, MarkdownDescription: descName}
	if lookup {
		idAttr.Optional = true
		idAttr.Description = "Stable UniFi OS user group identifier (`unique_id`) to look up. Exactly one of `id` or `name` must be set."
		idAttr.MarkdownDescription = idAttr.Description
		idAttr.Validators = []validator.String{
			stringvalidator.ExactlyOneOf(path.MatchRoot("id"), path.MatchRoot("name")),
			stringvalidator.LengthAtLeast(1),
		}
		nameAttr.Optional = true
		nameAttr.Description = "User group name to look up (matched case-insensitively; errors if ambiguous). Exactly one of `id` or `name` must be set."
		nameAttr.MarkdownDescription = nameAttr.Description
		nameAttr.Validators = []validator.String{
			stringvalidator.LengthAtLeast(1),
		}
	}
	return map[string]schema.Attribute{
		"id":   idAttr,
		"name": nameAttr,
		"member_user_ids": schema.ListAttribute{
			Computed:            true,
			ElementType:         types.StringType,
			Description:         descMembers,
			MarkdownDescription: descMembers,
		},
	}
}

func modelFromIdentityUser(ctx context.Context, u client.IdentityUser, diags *diag.Diagnostics) identityUserModel {
	roles := append([]client.IdentityRole(nil), u.Roles...)
	sort.Slice(roles, func(i, j int) bool {
		if roles[i].UniqueID != roles[j].UniqueID {
			return roles[i].UniqueID < roles[j].UniqueID
		}
		return roles[i].Name < roles[j].Name
	})
	roleModels := make([]identityRoleModel, 0, len(roles))
	for _, role := range roles {
		roleModels = append(roleModels, identityRoleModel{
			ID:         types.StringValue(role.UniqueID),
			Name:       types.StringValue(role.Name),
			SystemRole: types.BoolValue(role.SystemRole),
		})
	}
	return identityUserModel{
		ID:                types.StringValue(u.UniqueID),
		SSOUUID:           stringValueOrNull(u.SSOUUID),
		Username:          stringValueOrNull(u.Username),
		DisplayName:       deriveUserDisplayName(u),
		Email:             stringValueOrNull(u.Email),
		Status:            stringValueOrNull(u.Status),
		UserStatus:        stringValueOrNull(u.UserStatus),
		OnlyLocalAccount:  types.BoolValue(u.OnlyLocalAccount),
		LocalAccountExist: types.BoolValue(u.LocalAccountExist),
		Roles:             roleModels,
		DrivePermissions:  stringSliceToListValue(ctx, u.Permissions["drive.management"], diags),
		IsDriveAdmin:      types.BoolValue(u.IsDriveAdmin()),
		GroupIDs:          stringSliceToListValue(ctx, u.GroupIDs, diags),
	}
}

func deriveUserDisplayName(u client.IdentityUser) types.String {
	if s := strings.TrimSpace(u.FullName); s != "" {
		return types.StringValue(s)
	}
	combined := strings.TrimSpace(strings.TrimSpace(u.FirstName) + " " + strings.TrimSpace(u.LastName))
	if combined != "" {
		return types.StringValue(combined)
	}
	if s := strings.TrimSpace(u.Username); s != "" {
		return types.StringValue(s)
	}
	return types.StringNull()
}

func modelFromIdentityGroup(ctx context.Context, g client.IdentityGroup, diags *diag.Diagnostics) identityGroupModel {
	return identityGroupModel{
		ID:            types.StringValue(g.UniqueID),
		Name:          types.StringValue(g.Name),
		MemberUserIDs: stringSliceToListValue(ctx, g.MemberUserIDs, diags),
	}
}

// identitiesDataSource: data "unifidrive_identities". Lists all UniFi OS users
// and user groups. Works with both api_key and local session authentication.
type identitiesDataSource struct {
	c       *client.Client
	secrets []string
}

func newIdentitiesDataSource() datasource.DataSource { return &identitiesDataSource{} }

func (d *identitiesDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, r *datasource.MetadataResponse) {
	r.TypeName = req.ProviderTypeName + "_identities"
}

func (d *identitiesDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, r *datasource.SchemaResponse) {
	descDS := fmt.Sprintf("Lists all UniFi OS users and user groups from `%s` and `%s`. Works with both `api_key` and local session authentication. Read-only.",
		client.EndpointPath(client.EndpointUsers), client.EndpointPath(client.EndpointUserGroups))
	const (
		descUsers  = "UniFi OS users, sorted by `id`."
		descGroups = "UniFi OS user groups, sorted by `id`."
	)
	r.Schema = schema.Schema{
		Description:         descDS,
		MarkdownDescription: descDS,
		Attributes: map[string]schema.Attribute{
			"users": schema.ListNestedAttribute{
				Computed:            true,
				Description:         descUsers,
				MarkdownDescription: descUsers,
				NestedObject: schema.NestedAttributeObject{
					Attributes: identityUserSchemaAttributes(false, false),
				},
			},
			"groups": schema.ListNestedAttribute{
				Computed:            true,
				Description:         descGroups,
				MarkdownDescription: descGroups,
				NestedObject: schema.NestedAttributeObject{
					Attributes: identityGroupSchemaAttributes(false),
				},
			},
		},
	}
}

func (d *identitiesDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, r *datasource.ConfigureResponse) {
	d.c, d.secrets = clientFrom(req.ProviderData, &r.Diagnostics)
}

func (d *identitiesDataSource) Read(ctx context.Context, _ datasource.ReadRequest, r *datasource.ReadResponse) {
	if d.c == nil {
		r.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}

	users, err := d.c.ListUsers(ctx)
	if err != nil {
		appendClientError(&r.Diagnostics, diagContext{
			Action:       "read UniFi OS users",
			ResourceType: "unifidrive_identities",
			Secrets:      d.secrets,
		}, err)
		return
	}
	groups, err := d.c.ListGroups(ctx)
	if err != nil {
		appendClientError(&r.Diagnostics, diagContext{
			Action:       "read UniFi OS user groups",
			ResourceType: "unifidrive_identities",
			Secrets:      d.secrets,
		}, err)
		return
	}

	sort.Slice(users, func(i, j int) bool { return users[i].UniqueID < users[j].UniqueID })
	sort.Slice(groups, func(i, j int) bool { return groups[i].UniqueID < groups[j].UniqueID })

	userModels := make([]identityUserModel, 0, len(users))
	for _, u := range users {
		userModels = append(userModels, modelFromIdentityUser(ctx, u, &r.Diagnostics))
		if r.Diagnostics.HasError() {
			return
		}
	}
	groupModels := make([]identityGroupModel, 0, len(groups))
	for _, g := range groups {
		groupModels = append(groupModels, modelFromIdentityGroup(ctx, g, &r.Diagnostics))
		if r.Diagnostics.HasError() {
			return
		}
	}

	m := identitiesDataSourceModel{
		Users:  userModels,
		Groups: groupModels,
	}
	r.Diagnostics.Append(r.State.Set(ctx, &m)...)
}

// userDataSource: data "unifidrive_user". Looks up a single UniFi OS user by id
// or username. Fails closed on missing or ambiguous matches.
type userDataSource struct {
	c       *client.Client
	secrets []string
}

func newUserDataSource() datasource.DataSource { return &userDataSource{} }

func (d *userDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, r *datasource.MetadataResponse) {
	r.TypeName = req.ProviderTypeName + "_user"
}

func (d *userDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, r *datasource.SchemaResponse) {
	const descDS = "Looks up a single UniFi OS user by exact `id` or case-insensitive `username`. Fails if no user matches or if `username` matches more than one user. Works with both `api_key` and local session authentication. Read-only."
	r.Schema = schema.Schema{
		Description:         descDS,
		MarkdownDescription: descDS,
		Attributes:          identityUserSchemaAttributes(true, true),
	}
}

func (d *userDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, r *datasource.ConfigureResponse) {
	d.c, d.secrets = clientFrom(req.ProviderData, &r.Diagnostics)
}

func (d *userDataSource) Read(ctx context.Context, req datasource.ReadRequest, r *datasource.ReadResponse) {
	if d.c == nil {
		r.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	var cfg identityUserModel
	r.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if r.Diagnostics.HasError() {
		return
	}

	var (
		u   client.IdentityUser
		err error
	)
	if !cfg.ID.IsNull() && !cfg.ID.IsUnknown() {
		u, err = d.c.UserByID(ctx, cfg.ID.ValueString())
	} else {
		u, err = d.c.UserByUsername(ctx, cfg.Username.ValueString())
	}
	if err != nil {
		appendClientError(&r.Diagnostics, diagContext{
			Action:       "look up UniFi OS user",
			ResourceType: "unifidrive_user",
			Secrets:      d.secrets,
		}, err)
		return
	}

	m := modelFromIdentityUser(ctx, u, &r.Diagnostics)
	if r.Diagnostics.HasError() {
		return
	}
	r.Diagnostics.Append(r.State.Set(ctx, &m)...)
}

// groupDataSource: data "unifidrive_group". Looks up a single UniFi OS user
// group by id or name. Fails closed on missing or ambiguous matches.
type groupDataSource struct {
	c       *client.Client
	secrets []string
}

func newGroupDataSource() datasource.DataSource { return &groupDataSource{} }

func (d *groupDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, r *datasource.MetadataResponse) {
	r.TypeName = req.ProviderTypeName + "_group"
}

func (d *groupDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, r *datasource.SchemaResponse) {
	const descDS = "Looks up a single UniFi OS user group by exact `id` or case-insensitive `name`. Fails if no group matches or if `name` matches more than one group. Works with both `api_key` and local session authentication. Read-only."
	r.Schema = schema.Schema{
		Description:         descDS,
		MarkdownDescription: descDS,
		Attributes:          identityGroupSchemaAttributes(true),
	}
}

func (d *groupDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, r *datasource.ConfigureResponse) {
	d.c, d.secrets = clientFrom(req.ProviderData, &r.Diagnostics)
}

func (d *groupDataSource) Read(ctx context.Context, req datasource.ReadRequest, r *datasource.ReadResponse) {
	if d.c == nil {
		r.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}
	var cfg identityGroupModel
	r.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if r.Diagnostics.HasError() {
		return
	}

	var (
		g   client.IdentityGroup
		err error
	)
	if !cfg.ID.IsNull() && !cfg.ID.IsUnknown() {
		g, err = d.c.GroupByID(ctx, cfg.ID.ValueString())
	} else {
		g, err = d.c.GroupByName(ctx, cfg.Name.ValueString())
	}
	if err != nil {
		appendClientError(&r.Diagnostics, diagContext{
			Action:       "look up UniFi OS user group",
			ResourceType: "unifidrive_group",
			Secrets:      d.secrets,
		}, err)
		return
	}

	m := modelFromIdentityGroup(ctx, g, &r.Diagnostics)
	if r.Diagnostics.HasError() {
		return
	}
	r.Diagnostics.Append(r.State.Set(ctx, &m)...)
}
