package provider

import (
	"sort"

	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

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
