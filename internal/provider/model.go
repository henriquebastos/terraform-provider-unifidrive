package provider

import (
	"context"
	"sort"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

func decodeOptionalObject[T any](ctx context.Context, obj types.Object, diags *diag.Diagnostics) (*T, bool) {
	if obj.IsNull() {
		return nil, true
	}
	if obj.IsUnknown() {
		return nil, false
	}
	var m T
	diags.Append(obj.As(ctx, &m, basetypes.ObjectAsOptions{})...)
	if diags.HasError() {
		return nil, false
	}
	return &m, true
}

func observeQuota(raw int64) (quotaBytes types.Int64, quotaUnlimited types.Bool, quotaKnown types.Bool) {
	switch {
	case raw > 0:
		return types.Int64Value(raw), types.BoolValue(false), types.BoolValue(true)
	case raw == -1:
		return types.Int64Null(), types.BoolValue(true), types.BoolValue(true)
	default:
		return types.Int64Null(), types.BoolNull(), types.BoolValue(false)
	}
}

func stringValueOrNull(s string) types.String {
	if s == "" {
		return types.StringNull()
	}
	return types.StringValue(s)
}

func boolPtrValueOrNull(p *bool) types.Bool {
	if p == nil {
		return types.BoolNull()
	}
	return types.BoolValue(*p)
}

func sortDrives(ds []client.Drive) {
	sort.Slice(ds, func(i, j int) bool { return ds[i].Name < ds[j].Name })
}
