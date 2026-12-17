package provider

import (
	"context"
	"sort"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

type sharedDriveAccessPolicyModel struct {
	ID                      types.String `tfsdk:"id"`
	SharedDriveID           types.String `tfsdk:"shared_drive_id"`
	Members                 types.Set    `tfsdk:"members"`
	Groups                  types.Set    `tfsdk:"groups"`
	RequireExclusivityProof types.Bool   `tfsdk:"require_exclusivity_proof"`
	ImplicitAdminIDs        types.List   `tfsdk:"implicit_admin_ids"`
	NFSExportClients        types.List   `tfsdk:"nfs_export_clients"`
	PublicLinkCount         types.Int64  `tfsdk:"public_link_count"`
	SMBEnabled              types.Bool   `tfsdk:"smb_enabled"`
	TimeMachineEnabled      types.Bool   `tfsdk:"time_machine_enabled"`
	ExclusivityVerifiable   types.Bool   `tfsdk:"exclusivity_verifiable"`
	UnverifiableChannels    types.List   `tfsdk:"unverifiable_channels"`
}

func extractKnownAccessPolicySets(ctx context.Context, membersSet, groupsSet types.Set, diags *diag.Diagnostics) ([]client.DriveMember, []client.DriveGroup, bool) {
	if membersSet.IsNull() || membersSet.IsUnknown() || groupsSet.IsNull() || groupsSet.IsUnknown() {
		return nil, nil, false
	}
	for _, elem := range membersSet.Elements() {
		if elem.IsNull() || elem.IsUnknown() {
			return nil, nil, false
		}
	}
	for _, elem := range groupsSet.Elements() {
		if elem.IsNull() || elem.IsUnknown() {
			return nil, nil, false
		}
	}
	var rawMembers []sharedDriveMemberModel
	diags.Append(membersSet.ElementsAs(ctx, &rawMembers, false)...)
	if diags.HasError() {
		return nil, nil, false
	}
	members := make([]client.DriveMember, 0, len(rawMembers))
	for _, m := range rawMembers {
		if m.UserID.IsUnknown() || m.Role.IsUnknown() {
			return nil, nil, false
		}
		members = append(members, client.DriveMember{
			ID:   m.UserID.ValueString(),
			Role: m.Role.ValueString(),
		})
	}

	var rawGroups []sharedDriveGroupModel
	diags.Append(groupsSet.ElementsAs(ctx, &rawGroups, false)...)
	if diags.HasError() {
		return nil, nil, false
	}
	groups := make([]client.DriveGroup, 0, len(rawGroups))
	for _, g := range rawGroups {
		if g.GroupID.IsUnknown() || g.Role.IsUnknown() {
			return nil, nil, false
		}
		groups = append(groups, client.DriveGroup{
			ID:   g.GroupID.ValueString(),
			Role: g.Role.ValueString(),
		})
	}
	return members, groups, true
}

// extractKnownProposedGroups extracts every known group_id from groupsSet even
// if other elements, roles, or members are unknown at plan time, so known
// unresolvable groups are still caught during ModifyPlan exclusivity checks.
func extractKnownProposedGroups(groupsSet types.Set) []client.DriveGroup {
	if groupsSet.IsNull() || groupsSet.IsUnknown() {
		return nil
	}
	elems := groupsSet.Elements()
	groups := make([]client.DriveGroup, 0, len(elems))
	for _, elem := range elems {
		if elem.IsNull() || elem.IsUnknown() {
			continue
		}
		obj, ok := elem.(types.Object)
		if !ok {
			continue
		}
		attrs := obj.Attributes()
		gidVal, ok := attrs["group_id"].(types.String)
		if !ok || gidVal.IsNull() || gidVal.IsUnknown() || gidVal.ValueString() == "" {
			continue
		}
		role := ""
		if roleVal, ok := attrs["role"].(types.String); ok && !roleVal.IsNull() && !roleVal.IsUnknown() {
			role = roleVal.ValueString()
		}
		groups = append(groups, client.DriveGroup{
			ID:   gidVal.ValueString(),
			Role: role,
		})
	}
	return groups
}

func extractAccessPolicySets(ctx context.Context, membersSet, groupsSet types.Set, diags *diag.Diagnostics) ([]client.DriveMember, []client.DriveGroup) {
	var rawMembers []sharedDriveMemberModel
	diags.Append(membersSet.ElementsAs(ctx, &rawMembers, false)...)
	members := make([]client.DriveMember, 0, len(rawMembers))
	for _, m := range rawMembers {
		members = append(members, client.DriveMember{
			ID:   m.UserID.ValueString(),
			Role: m.Role.ValueString(),
		})
	}

	var rawGroups []sharedDriveGroupModel
	diags.Append(groupsSet.ElementsAs(ctx, &rawGroups, false)...)
	groups := make([]client.DriveGroup, 0, len(rawGroups))
	for _, g := range rawGroups {
		groups = append(groups, client.DriveGroup{
			ID:   g.GroupID.ValueString(),
			Role: g.Role.ValueString(),
		})
	}
	return members, groups
}

func accessPolicyModelFromAnalysis(
	ctx context.Context,
	a client.SharedDriveAccessAnalysis,
	reqProof types.Bool,
	diags *diag.Diagnostics,
) sharedDriveAccessPolicyModel {
	memberObjs := make([]attr.Value, 0, len(a.DirectUsers))
	for _, m := range a.DirectUsers {
		obj, d := types.ObjectValue(sharedDriveMemberAttrTypes, map[string]attr.Value{
			"user_id": types.StringValue(m.ID),
			"role":    types.StringValue(m.Role),
		})
		diags.Append(d...)
		memberObjs = append(memberObjs, obj)
	}
	membersSet, d := types.SetValue(types.ObjectType{AttrTypes: sharedDriveMemberAttrTypes}, memberObjs)
	diags.Append(d...)

	groupObjs := make([]attr.Value, 0, len(a.DirectGroups))
	for _, g := range a.DirectGroups {
		obj, d := types.ObjectValue(sharedDriveGroupAttrTypes, map[string]attr.Value{
			"group_id": types.StringValue(g.ID),
			"role":     types.StringValue(g.Role),
		})
		diags.Append(d...)
		groupObjs = append(groupObjs, obj)
	}
	groupsSet, d := types.SetValue(types.ObjectType{AttrTypes: sharedDriveGroupAttrTypes}, groupObjs)
	diags.Append(d...)

	adminList, d := types.ListValueFrom(ctx, types.StringType, nonNilStringSlice(a.ImplicitAdminIDs))
	diags.Append(d...)

	nfsClientSet := make(map[string]bool, len(a.NFSExports))
	for _, e := range a.NFSExports {
		nfsClientSet[e.Client] = true
	}
	nfsClients := make([]string, 0, len(nfsClientSet))
	for c := range nfsClientSet {
		nfsClients = append(nfsClients, c)
	}
	sort.Strings(nfsClients)
	nfsClientsList, d := types.ListValueFrom(ctx, types.StringType, nfsClients)
	diags.Append(d...)

	unverifiableList, d := types.ListValueFrom(ctx, types.StringType, nonNilStringSlice(a.UnverifiableChannels))
	diags.Append(d...)

	return sharedDriveAccessPolicyModel{
		ID:                      types.StringValue(a.DriveID),
		SharedDriveID:           types.StringValue(a.DriveID),
		Members:                 membersSet,
		Groups:                  groupsSet,
		RequireExclusivityProof: reqProof,
		ImplicitAdminIDs:        adminList,
		NFSExportClients:        nfsClientsList,
		PublicLinkCount:         types.Int64Value(int64(len(a.PublicLinks))),
		SMBEnabled:              types.BoolValue(a.SMBEnabled),
		TimeMachineEnabled:      types.BoolValue(a.TimeMachineEnabled),
		ExclusivityVerifiable:   types.BoolValue(a.ExclusivityVerifiable),
		UnverifiableChannels:    unverifiableList,
	}
}

func nonNilStringSlice(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}
