package provider

import (
	"context"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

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
