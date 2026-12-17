package provider

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

var _ datasource.DataSourceWithConfigure = (*storagePoolsDataSource)(nil)

// storagePoolsDataSource: data "unifidrive_storage_pools". Read-only storage
// pool, RAID group, and physical bay inventory from GET /proxy/drive/api/v2/storage.
// Works with both api_key and local session authentication.
type storagePoolsDataSource struct {
	c       *client.Client
	secrets []string
}

type raidGroupModel struct {
	ID                       types.String  `tfsdk:"id"`
	Number                   types.Int64   `tfsdk:"number"`
	ConfigLevel              types.String  `tfsdk:"config_level"`
	CurrentLevel             types.String  `tfsdk:"current_level"`
	CurrentProtection        types.Int64   `tfsdk:"current_protection"`
	ExpectedProtection       types.Int64   `tfsdk:"expected_protection"`
	Progress                 types.Float64 `tfsdk:"progress"`
	IsSSDCache               types.Bool    `tfsdk:"is_ssd_cache"`
	RecommendedDiskSizeBytes types.Int64   `tfsdk:"recommended_disk_size_bytes"`
	RemnantReason            types.String  `tfsdk:"remnant_reason"`
}

type storagePoolModel struct {
	ID                   types.String     `tfsdk:"id"`
	Number               types.Int64      `tfsdk:"number"`
	Status               types.String     `tfsdk:"status"`
	DataStatus           types.String     `tfsdk:"data_status"`
	InitializingStatus   types.String     `tfsdk:"initializing_status"`
	Type                 types.String     `tfsdk:"type"`
	TotalBytes           types.Int64      `tfsdk:"total_bytes"`
	UsedBytes            types.Int64      `tfsdk:"used_bytes"`
	AvailableBytes       types.Int64      `tfsdk:"available_bytes"`
	PreferredRAIDLevel   types.String     `tfsdk:"preferred_raid_level"`
	ConfiguredRAIDLevel  types.String     `tfsdk:"configured_raid_level"`
	ActiveRAIDLevel      types.String     `tfsdk:"active_raid_level"`
	CurrentProtection    types.Int64      `tfsdk:"current_protection"`
	ExpectedProtection   types.Int64      `tfsdk:"expected_protection"`
	IsDegraded           types.Bool       `tfsdk:"is_degraded"`
	IsOperational        types.Bool       `tfsdk:"is_operational"`
	ActiveRAIDGroupID    types.String     `tfsdk:"active_raid_group_id"`
	DataScrubbingStatus  types.String     `tfsdk:"data_scrubbing_status"`
	DataScrubbingEnabled types.Bool       `tfsdk:"data_scrubbing_enabled"`
	RAIDGroups           []raidGroupModel `tfsdk:"raid_groups"`
}

type storageDiskModel struct {
	SlotID                   types.String `tfsdk:"slot_id"`
	State                    types.String `tfsdk:"state"`
	Type                     types.String `tfsdk:"type"`
	Model                    types.String `tfsdk:"model"`
	Firmware                 types.String `tfsdk:"firmware"`
	CapacityBytes            types.Int64  `tfsdk:"capacity_bytes"`
	PoolID                   types.String `tfsdk:"pool_id"`
	RAIDGroupID              types.String `tfsdk:"raid_group_id"`
	Location                 types.String `tfsdk:"location"`
	HealthScore              types.Int64  `tfsdk:"health_score"`
	TemperatureC             types.Int64  `tfsdk:"temperature_c"`
	RPM                      types.Int64  `tfsdk:"rpm"`
	PowerOnHours             types.Int64  `tfsdk:"power_on_hours"`
	BadSectorCount           types.Int64  `tfsdk:"bad_sector_count"`
	UncorrectableSectorCount types.Int64  `tfsdk:"uncorrectable_sector_count"`
	SMARTReadErrorCount      types.Int64  `tfsdk:"smart_read_error_count"`
	SMARTTestSupported       types.Bool   `tfsdk:"smart_test_supported"`
	IsGlobalHotSpare         types.Bool   `tfsdk:"is_global_hot_spare"`
	IsLocalHotSpare          types.Bool   `tfsdk:"is_local_hot_spare"`
	IncompatibleReasons      types.List   `tfsdk:"incompatible_reasons"`
	RiskReasons              types.List   `tfsdk:"risk_reasons"`
}

type storagePoolsDataSourceModel struct {
	Pools []storagePoolModel `tfsdk:"pools"`
	Disks []storageDiskModel `tfsdk:"disks"`
}

func newStoragePoolsDataSource() datasource.DataSource { return &storagePoolsDataSource{} }

func (d *storagePoolsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, r *datasource.MetadataResponse) {
	r.TypeName = req.ProviderTypeName + "_storage_pools"
}

func (d *storagePoolsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, r *datasource.SchemaResponse) {
	descDS := fmt.Sprintf("Lists UniFi Drive storage pools, RAID groups, and physical drive bays from `GET %s`. Works with both `api_key` and local session authentication. Read-only.",
		client.EndpointPath(client.EndpointStorage))
	const (
		descPools          = "Storage pools reported by the NAS, sorted by `number` then `id`."
		descPoolID         = "Storage pool identifier."
		descPoolNumber     = "Pool ordinal number."
		descPoolStatus     = "Overall pool status (for example `fullyOperational` or `degraded`)."
		descPoolDataStatus = "Pool data status reported by the NAS."
		descPoolInitStatus = "Pool initialization status."
		descPoolType       = "Pool type string reported by the NAS."
		descTotalBytes     = "Total usable pool capacity in bytes."
		descUsedBytes      = "Used pool space in bytes."
		descAvailBytes     = "Available pool space in bytes (`max(total_bytes - used_bytes, 0)`)."
		descPreferredRAID  = "Pool-level preferred RAID level (`preferLevel`); null when absent."
		descConfiguredRAID = "Target/configured RAID level (`configLevel` on the active RAID group, falling back to `preferLevel`). Never conflated with `active_raid_level`; null when absent."
		descActiveRAID     = "Actual running RAID level (`currentLevel` on the active RAID group, for example `raid1` on a 2-disk pool configured for `raid5`). Null when unknown or absent; never falls back to configured/preferred RAID level."
		descCurProt        = "Current disk fault tolerance count of the active RAID group; null when no active RAID group is present."
		descExpProt        = "Expected disk fault tolerance count of the active RAID group; null when no active RAID group is present."
		descDegraded       = "Whether the pool or active RAID group is degraded or below expected fault protection."
		descOperational    = "Whether the pool is healthy/operational and eligible for new shared drive placement."
		descActiveRGID     = "Identifier of the pool's active RAID group; null when absent."
		descScrubStatus    = "Data scrubbing status (for example `idle`); null when unreported."
		descScrubEnabled   = "Whether scheduled data scrubbing is enabled; null when unreported."
		descRAIDGroups     = "RAID groups belonging to the pool, sorted by `number` then `id`."
		descRGID           = "RAID group identifier."
		descRGNumber       = "RAID group ordinal number."
		descRGConfigLevel  = "Configured/target RAID level (`configLevel`); null when absent."
		descRGCurrentLevel = "Active/running RAID level (`currentLevel`); null when absent."
		descRGCurProt      = "Current disk fault tolerance count."
		descRGExpProt      = "Expected disk fault tolerance count."
		descRGProgress     = "Rebuild/resync progress fraction."
		descRGSSDCache     = "Whether this RAID group serves as SSD cache."
		descRGRecSize      = "Recommended disk size in bytes for expanding this RAID group."
		descRGRemnant      = "Remnant reason reported by the NAS, if any."
		descDisks          = "Physical drive bays reported by the NAS (including empty bays), sorted numerically by `slot_id` when parseable, then lexically."
		descSlotID         = "Drive bay slot identifier (for example `1` through `7`)."
		descDiskState      = "Drive bay state (for example `optimal` or `empty`)."
		descDiskType       = "Drive media type (for example `HDD`, `SSD`, or empty for unoccupied bays)."
		descDiskModel      = "Drive model string (empty for unoccupied bays)."
		descDiskFirmware   = "Drive firmware revision (empty for unoccupied bays)."
		descDiskCap        = "Drive capacity in bytes (`0` for unoccupied bays)."
		descDiskPoolID     = "Identifier of the storage pool using this disk; null when unassigned."
		descDiskRGID       = "Identifier of the RAID group using this disk; null when unassigned."
		descDiskLocation   = "Drive chassis/enclosure location reported by the NAS."
		descDiskHealth     = "Drive health score reported by the NAS."
		descDiskTemp       = "Drive temperature in degrees Celsius."
		descDiskRPM        = "Drive spindle speed in RPM (`0` for SSDs or empty bays)."
		descDiskPOH        = "Cumulative power-on hours."
		descDiskBadSec     = "Reported bad sector count."
		descDiskUncorrSec  = "Reported uncorrectable sector count."
		descDiskSMARTRead  = "Reported SMART read error count."
		descDiskSMARTTest  = "Whether SMART self-tests are supported on this drive."
		descDiskGlobalHS   = "Whether this drive is assigned as a global hot spare."
		descDiskLocalHS    = "Whether this drive is assigned as a local hot spare."
		descDiskIncompat   = "Incompatibility reasons reported for this drive."
		descDiskRisk       = "Risk warnings reported for this drive."
	)
	str := func(desc string) schema.StringAttribute {
		return schema.StringAttribute{Computed: true, Description: desc, MarkdownDescription: desc}
	}
	boolAttr := func(desc string) schema.BoolAttribute {
		return schema.BoolAttribute{Computed: true, Description: desc, MarkdownDescription: desc}
	}
	intAttr := func(desc string) schema.Int64Attribute {
		return schema.Int64Attribute{Computed: true, Description: desc, MarkdownDescription: desc}
	}
	strList := func(desc string) schema.ListAttribute {
		return schema.ListAttribute{Computed: true, ElementType: types.StringType, Description: desc, MarkdownDescription: desc}
	}

	r.Schema = schema.Schema{
		Description:         descDS,
		MarkdownDescription: descDS,
		Attributes: map[string]schema.Attribute{
			"pools": schema.ListNestedAttribute{
				Computed:            true,
				Description:         descPools,
				MarkdownDescription: descPools,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"id":                     str(descPoolID),
						"number":                 intAttr(descPoolNumber),
						"status":                 str(descPoolStatus),
						"data_status":            str(descPoolDataStatus),
						"initializing_status":    str(descPoolInitStatus),
						"type":                   str(descPoolType),
						"total_bytes":            intAttr(descTotalBytes),
						"used_bytes":             intAttr(descUsedBytes),
						"available_bytes":        intAttr(descAvailBytes),
						"preferred_raid_level":   str(descPreferredRAID),
						"configured_raid_level":  str(descConfiguredRAID),
						"active_raid_level":      str(descActiveRAID),
						"current_protection":     intAttr(descCurProt),
						"expected_protection":    intAttr(descExpProt),
						"is_degraded":            boolAttr(descDegraded),
						"is_operational":         boolAttr(descOperational),
						"active_raid_group_id":   str(descActiveRGID),
						"data_scrubbing_status":  str(descScrubStatus),
						"data_scrubbing_enabled": boolAttr(descScrubEnabled),
						"raid_groups": schema.ListNestedAttribute{
							Computed:            true,
							Description:         descRAIDGroups,
							MarkdownDescription: descRAIDGroups,
							NestedObject: schema.NestedAttributeObject{
								Attributes: map[string]schema.Attribute{
									"id":                          str(descRGID),
									"number":                      intAttr(descRGNumber),
									"config_level":                str(descRGConfigLevel),
									"current_level":               str(descRGCurrentLevel),
									"current_protection":          intAttr(descRGCurProt),
									"expected_protection":         intAttr(descRGExpProt),
									"progress":                    schema.Float64Attribute{Computed: true, Description: descRGProgress, MarkdownDescription: descRGProgress},
									"is_ssd_cache":                boolAttr(descRGSSDCache),
									"recommended_disk_size_bytes": intAttr(descRGRecSize),
									"remnant_reason":              str(descRGRemnant),
								},
							},
						},
					},
				},
			},
			"disks": schema.ListNestedAttribute{
				Computed:            true,
				Description:         descDisks,
				MarkdownDescription: descDisks,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"slot_id":                    str(descSlotID),
						"state":                      str(descDiskState),
						"type":                       str(descDiskType),
						"model":                      str(descDiskModel),
						"firmware":                   str(descDiskFirmware),
						"capacity_bytes":             intAttr(descDiskCap),
						"pool_id":                    str(descDiskPoolID),
						"raid_group_id":              str(descDiskRGID),
						"location":                   str(descDiskLocation),
						"health_score":               intAttr(descDiskHealth),
						"temperature_c":              intAttr(descDiskTemp),
						"rpm":                        intAttr(descDiskRPM),
						"power_on_hours":             intAttr(descDiskPOH),
						"bad_sector_count":           intAttr(descDiskBadSec),
						"uncorrectable_sector_count": intAttr(descDiskUncorrSec),
						"smart_read_error_count":     intAttr(descDiskSMARTRead),
						"smart_test_supported":       boolAttr(descDiskSMARTTest),
						"is_global_hot_spare":        boolAttr(descDiskGlobalHS),
						"is_local_hot_spare":         boolAttr(descDiskLocalHS),
						"incompatible_reasons":       strList(descDiskIncompat),
						"risk_reasons":               strList(descDiskRisk),
					},
				},
			},
		},
	}
}

func (d *storagePoolsDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, r *datasource.ConfigureResponse) {
	d.c, d.secrets = clientFrom(req.ProviderData, &r.Diagnostics)
}

func (d *storagePoolsDataSource) Read(ctx context.Context, _ datasource.ReadRequest, r *datasource.ReadResponse) {
	if d.c == nil {
		r.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}

	inv, err := d.c.GetStorage(ctx)
	if err != nil {
		appendClientError(&r.Diagnostics, diagContext{
			Action:       "read storage pools",
			ResourceType: "unifidrive_storage_pools",
			Secrets:      d.secrets,
		}, err)
		return
	}

	pools := append([]client.StoragePool(nil), inv.Pools...)
	sort.Slice(pools, func(i, j int) bool {
		if pools[i].Number != pools[j].Number {
			return pools[i].Number < pools[j].Number
		}
		return pools[i].ID < pools[j].ID
	})

	poolModels := make([]storagePoolModel, 0, len(pools))
	for _, p := range pools {
		rgs := append([]client.RAIDGroup(nil), p.RAIDGroups...)
		sort.Slice(rgs, func(i, j int) bool {
			if rgs[i].Number != rgs[j].Number {
				return rgs[i].Number < rgs[j].Number
			}
			return rgs[i].ID < rgs[j].ID
		})
		rgModels := make([]raidGroupModel, 0, len(rgs))
		for _, rg := range rgs {
			rgModels = append(rgModels, raidGroupModel{
				ID:                       types.StringValue(rg.ID),
				Number:                   types.Int64Value(int64(rg.Number)),
				ConfigLevel:              raidLevelOrNull(rg.ConfigLevel),
				CurrentLevel:             raidLevelOrNull(rg.CurrentLevel),
				CurrentProtection:        types.Int64Value(int64(rg.CurrentProtection)),
				ExpectedProtection:       types.Int64Value(int64(rg.ExpectedProtection)),
				Progress:                 types.Float64Value(rg.Progress),
				IsSSDCache:               types.BoolValue(rg.IsSSDCache),
				RecommendedDiskSizeBytes: types.Int64Value(rg.RecommendedDiskSize),
				RemnantReason:            types.StringValue(rg.RemnantReason),
			})
		}

		curProt := types.Int64Null()
		expProt := types.Int64Null()
		if activeRG, ok := p.ActiveRAIDGroup(); ok {
			curProt = types.Int64Value(int64(activeRG.CurrentProtection))
			expProt = types.Int64Value(int64(activeRG.ExpectedProtection))
		}

		scrubStatus := types.StringNull()
		scrubEnabled := types.BoolNull()
		if p.DataScrubbing != nil {
			scrubStatus = stringValueOrNull(p.DataScrubbing.Status)
			if p.DataScrubbing.Schedule != nil {
				scrubEnabled = boolPtrValueOrNull(p.DataScrubbing.Schedule.Enabled)
			}
		}

		poolModels = append(poolModels, storagePoolModel{
			ID:                   types.StringValue(p.ID),
			Number:               types.Int64Value(int64(p.Number)),
			Status:               types.StringValue(p.Status),
			DataStatus:           types.StringValue(p.DataStatus),
			InitializingStatus:   types.StringValue(p.InitializingStatus),
			Type:                 types.StringValue(p.Type),
			TotalBytes:           types.Int64Value(p.Capacity),
			UsedBytes:            types.Int64Value(p.Usage),
			AvailableBytes:       types.Int64Value(p.AvailableBytes()),
			PreferredRAIDLevel:   raidLevelOrNull(p.PreferLevel),
			ConfiguredRAIDLevel:  raidLevelOrNull(p.ConfiguredRAIDLevel()),
			ActiveRAIDLevel:      raidLevelOrNull(p.ActiveRAIDLevel()),
			CurrentProtection:    curProt,
			ExpectedProtection:   expProt,
			IsDegraded:           types.BoolValue(p.IsDegraded()),
			IsOperational:        types.BoolValue(p.IsOperational()),
			ActiveRAIDGroupID:    stringValueOrNull(p.ActiveRAIDGroupID),
			DataScrubbingStatus:  scrubStatus,
			DataScrubbingEnabled: scrubEnabled,
			RAIDGroups:           rgModels,
		})
	}

	disks := append([]client.StorageDisk(nil), inv.Disks...)
	sort.Slice(disks, func(i, j int) bool {
		return compareSlotIDs(disks[i].SlotID, disks[j].SlotID)
	})

	diskModels := make([]storageDiskModel, 0, len(disks))
	for _, disk := range disks {
		incompat := stringSliceToListValue(ctx, disk.IncompatibleReasons, &r.Diagnostics)
		risks := stringSliceToListValue(ctx, disk.RiskReasons, &r.Diagnostics)
		if r.Diagnostics.HasError() {
			return
		}
		diskModels = append(diskModels, storageDiskModel{
			SlotID:                   types.StringValue(disk.SlotID),
			State:                    types.StringValue(disk.State),
			Type:                     types.StringValue(disk.Type),
			Model:                    types.StringValue(disk.Model),
			Firmware:                 types.StringValue(disk.Firmware),
			CapacityBytes:            types.Int64Value(disk.Size),
			PoolID:                   stringValueOrNull(disk.PoolID),
			RAIDGroupID:              stringValueOrNull(disk.RAIDGroupID),
			Location:                 types.StringValue(disk.Location),
			HealthScore:              types.Int64Value(int64(disk.HealthScore)),
			TemperatureC:             types.Int64Value(int64(disk.Temperature)),
			RPM:                      types.Int64Value(int64(disk.RPM)),
			PowerOnHours:             types.Int64Value(disk.PowerOnHours),
			BadSectorCount:           types.Int64Value(disk.BadSectorCount),
			UncorrectableSectorCount: types.Int64Value(disk.UncorrectableSectorCount),
			SMARTReadErrorCount:      types.Int64Value(disk.SMARTReadErrorCount),
			SMARTTestSupported:       types.BoolValue(disk.SMARTTestSupported),
			IsGlobalHotSpare:         types.BoolValue(disk.IsGlobalHotSpare),
			IsLocalHotSpare:          types.BoolValue(disk.IsLocalHotSpare),
			IncompatibleReasons:      incompat,
			RiskReasons:              risks,
		})
	}

	m := storagePoolsDataSourceModel{
		Pools: poolModels,
		Disks: diskModels,
	}
	r.Diagnostics.Append(r.State.Set(ctx, &m)...)
}

func raidLevelOrNull(s string) types.String {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || strings.EqualFold(trimmed, "unknown") {
		return types.StringNull()
	}
	return types.StringValue(trimmed)
}

func compareSlotIDs(a, b string) bool {
	ai, aErr := strconv.Atoi(strings.TrimSpace(a))
	bi, bErr := strconv.Atoi(strings.TrimSpace(b))
	switch {
	case aErr == nil && bErr == nil:
		if ai != bi {
			return ai < bi
		}
		return a < b
	case aErr == nil:
		return true
	case bErr == nil:
		return false
	default:
		return a < b
	}
}

func stringSliceToListValue(ctx context.Context, items []string, diags *diag.Diagnostics) types.List {
	out := make([]string, len(items))
	copy(out, items)
	sort.Strings(out)
	v, d := types.ListValueFrom(ctx, types.StringType, out)
	diags.Append(d...)
	return v
}
