package provider

import (
	"context"
	"fmt"
	"sort"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

var _ datasource.DataSourceWithConfigure = (*systemDataSource)(nil)

// systemDataSource: data "unifidrive_system". Read-only system metadata,
// telemetry, and capability classification. Works with both api_key and local
// session authentication.
type systemDataSource struct {
	c       *client.Client
	secrets []string
}

type systemNetworkInterfaceModel struct {
	Interface     types.String `tfsdk:"interface"`
	InterfaceName types.String `tfsdk:"interface_name"`
	Connected     types.Bool   `tfsdk:"connected"`
	LinkSpeed     types.String `tfsdk:"link_speed"`
	MaxSpeed      types.String `tfsdk:"max_speed"`
	Address       types.String `tfsdk:"address"`
	MAC           types.String `tfsdk:"mac"`
}

type systemCapabilityModel struct {
	Status            types.String `tfsdk:"status"`
	Observable        types.Bool   `tfsdk:"observable"`
	Manageable        types.Bool   `tfsdk:"manageable"`
	VerificationBasis types.String `tfsdk:"verification_basis"`
	Reason            types.String `tfsdk:"reason"`
}

type systemDataSourceModel struct {
	Model              types.String                     `tfsdk:"model"`
	Name               types.String                     `tfsdk:"name"`
	UniFiOSVersion     types.String                     `tfsdk:"unifi_os_version"`
	DriveVersion       types.String                     `tfsdk:"drive_version"`
	Status             types.String                     `tfsdk:"status"`
	StartupTime        types.String                     `tfsdk:"startup_time"`
	SFPAggregation     types.Bool                       `tfsdk:"sfp_aggregation"`
	CPULoadPercent     types.Float64                    `tfsdk:"cpu_load_percent"`
	CPUTemperatureC    types.Int64                      `tfsdk:"cpu_temperature_c"`
	MemoryTotalKiB     types.Int64                      `tfsdk:"memory_total_kib"`
	MemoryFreeKiB      types.Int64                      `tfsdk:"memory_free_kib"`
	MemoryAvailableKiB types.Int64                      `tfsdk:"memory_available_kib"`
	NetworkInterfaces  []systemNetworkInterfaceModel    `tfsdk:"network_interfaces"`
	AuthMode           types.String                     `tfsdk:"auth_mode"`
	OSDeviceState      types.String                     `tfsdk:"os_device_state"`
	Capabilities       map[string]systemCapabilityModel `tfsdk:"capabilities"`
}

func newSystemDataSource() datasource.DataSource { return &systemDataSource{} }

func (d *systemDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, r *datasource.MetadataResponse) {
	r.TypeName = req.ProviderTypeName + "_system"
}

func (d *systemDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, r *datasource.SchemaResponse) {
	const (
		descDS            = "Reads UniFi NAS hardware, firmware, telemetry, and per-domain capability support. Works with both `api_key` and local session authentication. Read-only."
		descModel         = "Hardware model identifier reported by UniFi Drive (for example `UNASPRO`)."
		descName          = "Configured console display name."
		descOSVersion     = "UniFi OS firmware version reported by the NAS."
		descDriveVersion  = "UniFi Drive application version reported by the NAS."
		descStatus        = "Drive service runtime status (for example `STATE_RUNNING`)."
		descStartupTime   = "RFC 3339 startup timestamp reported by UniFi Drive."
		descSFP           = "Whether SFP link aggregation is enabled."
		descCPULoad       = "Current CPU load percentage reported by the NAS."
		descCPUTemp       = "Current CPU temperature in degrees Celsius."
		descMemTotal      = "Total system memory in KiB."
		descMemFree       = "Free system memory in KiB."
		descMemAvail      = "Available system memory in KiB."
		descNetIfs        = "Network interfaces reported by the NAS, sorted by `interface_name` then `interface`."
		descNetIf         = "Physical port class (for example `ethernet` or `sfp+`)."
		descNetIfName     = "OS network interface name (for example `enp0s1`)."
		descNetConnected  = "Whether the network interface currently has link."
		descNetLinkSpeed  = "Negotiated link speed (empty when disconnected)."
		descNetMaxSpeed   = "Maximum supported port speed."
		descNetAddress    = "IP address assigned to the interface; null when omitted."
		descNetMAC        = "MAC address of the interface; null when omitted."
		descAuthMode      = "Active provider authentication mode (`api_key` or `session`)."
		descOSDeviceState = "UniFi OS console `deviceState` from `GET /api/system`; null when unavailable."
		descCapabilities  = "Per-domain capability classification under the active authentication mode."
		descCapStatus     = "Capability status (`observable`, `manageable`, `requires_session_auth`, or `unverified`)."
		descCapObservable = "Whether this domain can be read under the active authentication mode."
		descCapManageable = "Whether this domain supports managed Terraform resources under the active authentication mode."
		descCapBasis      = "Verification basis for this domain under the active auth mode (`hardware_verified`, `inferred`, `simulated`, or `unverified`)."
		descCapReason     = "Factual explanation for the reported capability status."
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

	r.Schema = schema.Schema{
		Description:         descDS,
		MarkdownDescription: descDS,
		Attributes: map[string]schema.Attribute{
			"model":                str(descModel),
			"name":                 str(descName),
			"unifi_os_version":     str(descOSVersion),
			"drive_version":        str(descDriveVersion),
			"status":               str(descStatus),
			"startup_time":         str(descStartupTime),
			"sfp_aggregation":      boolAttr(descSFP),
			"cpu_load_percent":     schema.Float64Attribute{Computed: true, Description: descCPULoad, MarkdownDescription: descCPULoad},
			"cpu_temperature_c":    intAttr(descCPUTemp),
			"memory_total_kib":     intAttr(descMemTotal),
			"memory_free_kib":      intAttr(descMemFree),
			"memory_available_kib": intAttr(descMemAvail),
			"network_interfaces": schema.ListNestedAttribute{
				Computed:            true,
				Description:         descNetIfs,
				MarkdownDescription: descNetIfs,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"interface":      str(descNetIf),
						"interface_name": str(descNetIfName),
						"connected":      boolAttr(descNetConnected),
						"link_speed":     str(descNetLinkSpeed),
						"max_speed":      str(descNetMaxSpeed),
						"address":        str(descNetAddress),
						"mac":            str(descNetMAC),
					},
				},
			},
			"auth_mode":       str(descAuthMode),
			"os_device_state": str(descOSDeviceState),
			"capabilities": schema.MapNestedAttribute{
				Computed:            true,
				Description:         descCapabilities,
				MarkdownDescription: descCapabilities,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"status":             str(descCapStatus),
						"observable":         boolAttr(descCapObservable),
						"manageable":         boolAttr(descCapManageable),
						"verification_basis": str(descCapBasis),
						"reason":             str(descCapReason),
					},
				},
			},
		},
	}
}

func (d *systemDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, r *datasource.ConfigureResponse) {
	d.c, d.secrets = clientFrom(req.ProviderData, &r.Diagnostics)
}

func (d *systemDataSource) Read(ctx context.Context, _ datasource.ReadRequest, r *datasource.ReadResponse) {
	if d.c == nil {
		r.Diagnostics.AddError(errNotConfigured, errNotConfiguredDetail)
		return
	}

	caps, err := d.c.ProbeCapabilities(ctx)
	if err != nil {
		appendClientError(&r.Diagnostics, diagContext{
			Action:       "probe system capabilities",
			ResourceType: "unifidrive_system",
			Secrets:      d.secrets,
		}, err)
		return
	}

	info, err := d.c.GetDeviceInfo(ctx)
	if err != nil {
		appendClientError(&r.Diagnostics, diagContext{
			Action:       "read system device info",
			ResourceType: "unifidrive_system",
			Secrets:      d.secrets,
		}, err)
		return
	}

	osDeviceState := types.StringNull()
	if osSys, osErr := d.c.GetOSSystem(ctx); osErr == nil {
		osDeviceState = stringValueOrNull(osSys.DeviceState)
	} else if ctx.Err() != nil {
		appendClientError(&r.Diagnostics, diagContext{
			Action:       "read UniFi OS system metadata",
			ResourceType: "unifidrive_system",
			Secrets:      d.secrets,
		}, osErr)
		return
	}

	nis := append([]client.NetworkInterface(nil), info.NetworkInterfaces...)
	sort.Slice(nis, func(i, j int) bool {
		if nis[i].InterfaceName != nis[j].InterfaceName {
			return nis[i].InterfaceName < nis[j].InterfaceName
		}
		return nis[i].Interface < nis[j].Interface
	})
	netModels := make([]systemNetworkInterfaceModel, 0, len(nis))
	for _, ni := range nis {
		netModels = append(netModels, systemNetworkInterfaceModel{
			Interface:     types.StringValue(ni.Interface),
			InterfaceName: types.StringValue(ni.InterfaceName),
			Connected:     types.BoolValue(ni.Connected),
			LinkSpeed:     types.StringValue(ni.LinkSpeed),
			MaxSpeed:      types.StringValue(ni.MaxSpeed),
			Address:       stringValueOrNull(ni.Address),
			MAC:           stringValueOrNull(ni.MAC),
		})
	}

	capModels := make(map[string]systemCapabilityModel, len(caps.Domains))
	for domainName, dom := range caps.Domains {
		capModels[domainName] = capabilityModelFromDomain(caps.AuthMode, domainName, dom)
	}

	m := systemDataSourceModel{
		Model:              types.StringValue(info.Model),
		Name:               types.StringValue(info.Name),
		UniFiOSVersion:     types.StringValue(info.FirmwareVersion),
		DriveVersion:       types.StringValue(info.Version),
		Status:             types.StringValue(info.Status),
		StartupTime:        types.StringValue(info.StartupTime),
		SFPAggregation:     types.BoolValue(info.SFPAggregation),
		CPULoadPercent:     types.Float64Value(info.CPU.CurrentLoad),
		CPUTemperatureC:    types.Int64Value(int64(info.CPU.Temperature)),
		MemoryTotalKiB:     types.Int64Value(info.Memory.Total),
		MemoryFreeKiB:      types.Int64Value(info.Memory.Free),
		MemoryAvailableKiB: types.Int64Value(info.Memory.Available),
		NetworkInterfaces:  netModels,
		AuthMode:           types.StringValue(string(caps.AuthMode)),
		OSDeviceState:      osDeviceState,
		Capabilities:       capModels,
	}
	r.Diagnostics.Append(r.State.Set(ctx, &m)...)
}

func capabilityModelFromDomain(mode client.AuthMode, name string, dom client.DomainCapability) systemCapabilityModel {
	observable := dom.Status == client.CapabilityObservable || dom.Status == client.CapabilityManageable
	manageable := dom.Status == client.CapabilityManageable
	return systemCapabilityModel{
		Status:            types.StringValue(string(dom.Status)),
		Observable:        types.BoolValue(observable),
		Manageable:        types.BoolValue(manageable),
		VerificationBasis: types.StringValue(verificationBasisForDomain(mode, name, dom.Status)),
		Reason:            types.StringValue(capabilityReasonForDomain(dom)),
	}
}

func capabilityReasonForDomain(dom client.DomainCapability) string {
	switch dom.ReasonCode {
	case client.CapabilityReasonSMBSession:
		return "Global SMB, Time Machine, NFS, file-sharing, and Advanced ACL settings are observable via Drive 4.6.4 session endpoints (data.unifidrive_smb_settings); per-share recycle bin is managed on unifidrive_shared_drive."
	case client.CapabilityReasonSnapshotsSession:
		return fmt.Sprintf("Shared drive snapshot policies are manageable via PUT %s (unifidrive_shared_drive_snapshot_policy); destructive DELETE is intentionally never called.", client.EndpointPath(client.EndpointSnapshotSettings))
	case client.CapabilityReasonAccessControlSession:
		return "Shared drive RBAC member/group policies and surgical grants are manageable via Drive v2 session routes (unifidrive_shared_drive_access_policy, unifidrive_shared_drive_access_grant) and effective access is observable via data.unifidrive_shared_drive_access."
	default:
		return dom.Note
	}
}

func verificationBasisForDomain(mode client.AuthMode, name string, status client.CapabilityStatus) string {
	if mode == client.AuthModeAPIKey {
		switch name {
		case "system_info", "storage_pools", "identities", "blacklist":
			return "hardware_verified"
		case "drives", "nfs", "smb", "snapshots", "access_control":
			if status == client.CapabilityRequiresSessionAuth {
				return "hardware_verified"
			}
			return "inferred"
		case "shared_drives":
			return "inferred"
		default:
			return "unverified"
		}
	}
	switch name {
	case "system_info", "storage_pools", "identities", "blacklist", "drives", "smb":
		return "hardware_verified"
	case "shared_drives", "nfs", "snapshots", "access_control":
		return "simulated"
	default:
		return "unverified"
	}
}
