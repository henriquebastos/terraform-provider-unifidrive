package client

import (
	"context"
	"maps"
	"net/http"
	"strings"
)

const (
	deviceInfoPath      = "/systems/device-info"
	driveSystemInfoPath = "/systems/info"
)

// FeatureSupport mirrors one feature flag entry returned by
// GET /proxy/drive/api/v1/systems/info.
type FeatureSupport struct {
	Supported       bool   `json:"supported"`
	UnsupportedCode string `json:"unsupportedCode,omitempty"`
}

// DriveAdvancedACLFeatures mirrors features.advancedACL in GET /v1/systems/info.
type DriveAdvancedACLFeatures struct {
	Management FeatureSupport `json:"management"`
}

// DriveStorageOptionFeatures mirrors features.drive in GET /v1/systems/info.
type DriveStorageOptionFeatures struct {
	CompressionLevel FeatureSupport `json:"compressionLevel"`
	DataSync         FeatureSupport `json:"dataSync"`
	Deduplication    FeatureSupport `json:"deduplication"`
	RecordSize       FeatureSupport `json:"recordSize"`
	WORM             FeatureSupport `json:"worm"`
}

// DriveFileSharingFeatures mirrors features.fileSharing in GET /v1/systems/info.
type DriveFileSharingFeatures struct {
	GuestUpload      FeatureSupport `json:"guestUpload"`
	UserNotification FeatureSupport `json:"userNotification"`
}

// DriveStorageEncryptionFeatures mirrors features.storageEncryption in GET /v1/systems/info.
type DriveStorageEncryptionFeatures struct {
	Firmware FeatureSupport `json:"firmware"`
}

// DriveISCSIFeatures mirrors features.iscsi in GET /v1/systems/info.
type DriveISCSIFeatures struct {
	LUNAndHostGroupManagement FeatureSupport `json:"lunAndHostGroupManagement"`
}

// DriveFeatures mirrors the features object in GET /v1/systems/info.
type DriveFeatures struct {
	AdvancedACL       DriveAdvancedACLFeatures       `json:"advancedACL"`
	Drive             DriveStorageOptionFeatures     `json:"drive"`
	FileSharing       DriveFileSharingFeatures       `json:"fileSharing"`
	ISCSI             DriveISCSIFeatures             `json:"iscsi"`
	StorageEncryption DriveStorageEncryptionFeatures `json:"storageEncryption"`
}

// DriveModelStorageSpecs mirrors modelSpecs.storage in GET /v1/systems/info.
type DriveModelStorageSpecs struct {
	FileSystem            string   `json:"fileSystem"`
	DisplayableRAIDLevels []string `json:"displayableRaidLevels,omitempty"`
	PreferRAIDLevels      []string `json:"preferRaidLevels,omitempty"`
	GlobalHotSpare        bool     `json:"globalHotSpare"`
	MultiplePools         bool     `json:"multiplePools"`
	SlotCount             int      `json:"slotCount"`
	SSDCache              bool     `json:"ssdCache"`
	SSDDisk               bool     `json:"ssdDisk"`
}

// DriveModelSpecs mirrors modelSpecs in GET /v1/systems/info.
type DriveModelSpecs struct {
	Encryption bool                   `json:"encryption"`
	Storage    DriveModelStorageSpecs `json:"storage"`
}

// DriveConsoleInfo mirrors console metadata in GET /v1/systems/info.
type DriveConsoleInfo struct {
	Model    string `json:"model"`
	Name     string `json:"name"`
	Timezone string `json:"timezone,omitempty"`
}

// DriveSystemInfo mirrors the enveloped single payload returned by
// GET /proxy/drive/api/v1/systems/info on UNAS Pro (UniFi OS 6.0.20 / Drive 4.6.4).
type DriveSystemInfo struct {
	Console             DriveConsoleInfo `json:"console"`
	FirmwareVersion     string           `json:"firmwareVersion"`
	Version             string           `json:"version"`
	HasInternet         bool             `json:"hasInternet"`
	RemoteAccessEnabled bool             `json:"remoteAccessEnabled"`
	SSHEnabled          bool             `json:"sshEnabled"`
	Features            DriveFeatures    `json:"features"`
	ModelSpecs          DriveModelSpecs  `json:"modelSpecs"`
	// FileSystem is populated from ModelSpecs.Storage.FileSystem (e.g. "Btrfs").
	FileSystem string `json:"-"`
}

// CPUInfo mirrors the cpu object returned by GET /proxy/drive/api/v2/systems/device-info.
type CPUInfo struct {
	CurrentLoad float64 `json:"currentload"`
	Temperature int     `json:"temperature"`
}

// MemoryInfo mirrors the memory object returned by GET /proxy/drive/api/v2/systems/device-info.
// Values are reported in KiB by UniFi Drive on UNAS Pro (UniFi OS 6.0.20 / Drive 4.6.4).
type MemoryInfo struct {
	Available int64 `json:"available"`
	Free      int64 `json:"free"`
	Total     int64 `json:"total"`
}

// NetworkInterface mirrors one entry in networkInterfaces from
// GET /proxy/drive/api/v2/systems/device-info.
type NetworkInterface struct {
	Interface     string `json:"interface"`
	InterfaceName string `json:"interfaceName"`
	Connected     bool   `json:"connected"`
	LinkSpeed     string `json:"linkSpeed"`
	MaxSpeed      string `json:"maxSpeed"`
	Address       string `json:"address,omitempty"`
	MAC           string `json:"mac,omitempty"`
}

// DeviceInfo mirrors the unwrapped JSON returned by
// GET /proxy/drive/api/v2/systems/device-info on UNAS Pro (UniFi OS 6.0.20 / Drive 4.6.4).
type DeviceInfo struct {
	Model             string             `json:"model"`
	Name              string             `json:"name"`
	FirmwareVersion   string             `json:"firmwareVersion"`
	Version           string             `json:"version"`
	Status            string             `json:"status"`
	StartupTime       string             `json:"startupTime"`
	FabricID          string             `json:"fabricId"`
	FabricName        string             `json:"fabricName"`
	SFPAggregation    bool               `json:"sfpAggregation"`
	CPU               CPUInfo            `json:"cpu"`
	Memory            MemoryInfo         `json:"memory"`
	NetworkInterfaces []NetworkInterface `json:"networkInterfaces"`
}

// OSSystemHardware mirrors the hardware sub-object of UniFi OS GET /api/system.
type OSSystemHardware struct {
	Shortname string `json:"shortname,omitempty"`
	Name      string `json:"name,omitempty"`
	SerialNo  string `json:"serialno,omitempty"`
	UUID      string `json:"uuid,omitempty"`
}

// OSSystemInfo mirrors the unwrapped JSON returned by UniFi OS GET /api/system.
type OSSystemInfo struct {
	Name                string           `json:"name,omitempty"`
	DeviceState         string           `json:"deviceState,omitempty"`
	MAC                 string           `json:"mac,omitempty"`
	Hardware            OSSystemHardware `json:"hardware,omitempty"`
	CloudConnected      bool             `json:"cloudConnected"`
	IsSingleUser        bool             `json:"isSingleUser"`
	IsSSOEnabled        bool             `json:"isSsoEnabled"`
	RemoteAccessEnabled bool             `json:"remoteAccessEnabled"`
}

// CapabilityStatus describes the observed support level of a UniFi Drive domain
// under the active authentication mode.
type CapabilityStatus string

const (
	CapabilityObservable          CapabilityStatus = "observable"
	CapabilityManageable          CapabilityStatus = "manageable"
	CapabilityRequiresSessionAuth CapabilityStatus = "requires_session_auth"
	CapabilityUnverified          CapabilityStatus = "unverified"
)

// CapabilityReasonCode identifies the factual capability basis of a domain
// without embedding caller-specific resource or data source names.
type CapabilityReasonCode string

const (
	CapabilityReasonV2SystemInfo             CapabilityReasonCode = "v2_system_info"
	CapabilityReasonV2StoragePools           CapabilityReasonCode = "v2_storage_pools"
	CapabilityReasonV2Identities             CapabilityReasonCode = "v2_identities"
	CapabilityReasonV1Blacklist              CapabilityReasonCode = "v1_blacklist"
	CapabilityReasonDrivesRequiresSession    CapabilityReasonCode = "drives_requires_session"
	CapabilityReasonSharedRequiresSession    CapabilityReasonCode = "shared_requires_session"
	CapabilityReasonNFSRequiresSession       CapabilityReasonCode = "nfs_requires_session"
	CapabilityReasonSMBRequiresSession       CapabilityReasonCode = "smb_requires_session"
	CapabilityReasonSnapshotsRequiresSession CapabilityReasonCode = "snapshots_requires_session"
	CapabilityReasonAccessRequiresSession    CapabilityReasonCode = "access_requires_session"
	CapabilityReasonDrivesSession            CapabilityReasonCode = "drives_session"
	CapabilityReasonSharedDrivesSession      CapabilityReasonCode = "shared_drives_session"
	CapabilityReasonNFSSession               CapabilityReasonCode = "nfs_session"
	CapabilityReasonSMBSession               CapabilityReasonCode = "smb_session"
	CapabilityReasonSnapshotsSession         CapabilityReasonCode = "snapshots_session"
	CapabilityReasonAccessControlSession     CapabilityReasonCode = "access_control_session"
)

// DomainCapability records the support classification and factual rationale for
// one UniFi Drive capability domain.
type DomainCapability struct {
	Status     CapabilityStatus     `json:"status"`
	ReasonCode CapabilityReasonCode `json:"reason_code,omitempty"`
	Note       string               `json:"note,omitempty"`
}

// Capabilities summarizes device metadata, authentication mode, and per-domain
// capability support without firing speculative 403/500 probe storms.
type Capabilities struct {
	AuthMode        AuthMode                    `json:"auth_mode"`
	Model           string                      `json:"model"`
	Name            string                      `json:"name"`
	FirmwareVersion string                      `json:"firmware_version"`
	DriveVersion    string                      `json:"drive_version"`
	Domains         map[string]DomainCapability `json:"domains"`
}

type capCall struct {
	done chan struct{}
	val  Capabilities
	err  error
}

// GetDeviceInfo fetches hardware and firmware metadata from
// GET /proxy/drive/api/v2/systems/device-info. Works under both API key and
// local session authentication.
func (c *Client) GetDeviceInfo(ctx context.Context) (DeviceInfo, error) {
	var info DeviceInfo
	if err := c.callV2(ctx, http.MethodGet, deviceInfoPath, nil, &info); err != nil {
		return DeviceInfo{}, err
	}
	if strings.TrimSpace(info.Model) == "" ||
		strings.TrimSpace(info.FirmwareVersion) == "" ||
		strings.TrimSpace(info.Version) == "" {
		return DeviceInfo{}, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_device_info",
			Message: "device-info response missing required model, firmwareVersion, or version: read rejected",
			Path:    deviceInfoPath,
		}
	}
	return info, nil
}

// GetDriveSystemInfo fetches Drive 4.6.4 feature flags and model storage specs
// from GET /proxy/drive/api/v1/systems/info (enveloped single; requires local
// session authentication). Fails closed with KindContractDrift if required
// version or filesystem metadata is missing.
func (c *Client) GetDriveSystemInfo(ctx context.Context) (DriveSystemInfo, error) {
	var info DriveSystemInfo
	if err := c.callV1(ctx, http.MethodGet, driveSystemInfoPath, nil, &info); err != nil {
		return DriveSystemInfo{}, err
	}
	if strings.TrimSpace(info.Version) == "" ||
		strings.TrimSpace(info.ModelSpecs.Storage.FileSystem) == "" {
		return DriveSystemInfo{}, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_drive_system_info",
			Message: "drive system info response missing required version or modelSpecs.storage.fileSystem: read rejected",
			Path:    driveSystemInfoPath,
		}
	}
	info.FileSystem = info.ModelSpecs.Storage.FileSystem
	return info, nil
}

// GetOSSystem fetches UniFi OS console metadata from GET /api/system.
// Works under both API key and local session authentication.
func (c *Client) GetOSSystem(ctx context.Context) (OSSystemInfo, error) {
	var info OSSystemInfo
	if err := c.callRaw(ctx, http.MethodGet, systemInfoPath, nil, &info); err != nil {
		return OSSystemInfo{}, err
	}
	hasIdentity := strings.TrimSpace(info.Name) != "" ||
		strings.TrimSpace(info.Hardware.Shortname) != "" ||
		strings.TrimSpace(info.Hardware.Name) != ""
	hasOSMetadata := strings.TrimSpace(info.DeviceState) != "" ||
		(strings.TrimSpace(info.Hardware.Shortname) != "" && strings.TrimSpace(info.Hardware.Name) != "")
	if !hasIdentity || !hasOSMetadata {
		return OSSystemInfo{}, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_os_system",
			Message: "OS system response missing verified UniFi OS metadata (deviceState or hardware identity): read rejected",
			Path:    systemInfoPath,
		}
	}
	return info, nil
}

// ProbeCapabilities returns an evidence-based capability map combining
// GetDeviceInfo and c.AuthMode(). Results are lazily computed once per Client
// instance using single-flight deduplication so concurrent callers share one
// GET /proxy/drive/api/v2/systems/device-info call without firing speculative
// 403/500 probes against Drive v1 routes.
//
// The shared in-flight probe runs under its own bounded context (matching the
// client's configured timeout) so canceling one caller's context never aborts
// the flight for concurrent waiters, and transport/timeout failures are shared
// across concurrent waiters instead of triggering sequential retry storms.
func (c *Client) ProbeCapabilities(ctx context.Context) (Capabilities, error) {
	c.capMu.Lock()
	if c.capCached {
		out := cloneCapabilities(c.capValue)
		c.capMu.Unlock()
		return out, nil
	}
	call := c.capInFlight
	if call == nil {
		if err := ctx.Err(); err != nil {
			c.capMu.Unlock()
			return Capabilities{}, err
		}
		call = &capCall{done: make(chan struct{})}
		c.capInFlight = call
		go c.runCapabilitiesProbe(call) //nolint:gosec // G118: single-flight probe intentionally uses a bounded detached context so canceling one caller never aborts concurrent waiters
	}
	c.capMu.Unlock()

	select {
	case <-call.done:
		if call.err != nil {
			return Capabilities{}, call.err
		}
		return cloneCapabilities(call.val), nil
	case <-ctx.Done():
		return Capabilities{}, ctx.Err()
	}
}

func (c *Client) runCapabilitiesProbe(call *capCall) {
	timeout := c.http.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	probeCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	info, err := c.GetDeviceInfo(probeCtx)
	if err == nil {
		call.val = buildCapabilities(c.authMode, info)
	} else {
		call.err = err
	}

	c.capMu.Lock()
	if err == nil {
		c.capValue = cloneCapabilities(call.val)
		c.capCached = true
	}
	if c.capInFlight == call {
		c.capInFlight = nil
	}
	close(call.done)
	c.capMu.Unlock()
}

func buildCapabilities(mode AuthMode, info DeviceInfo) Capabilities {
	domains := map[string]DomainCapability{
		"system_info": {
			Status:     CapabilityObservable,
			ReasonCode: CapabilityReasonV2SystemInfo,
			Note:       "Verified via GET /proxy/drive/api/v2/systems/device-info (and GET /api/system).",
		},
		"storage_pools": {
			Status:     CapabilityObservable,
			ReasonCode: CapabilityReasonV2StoragePools,
			Note:       "Verified via GET /proxy/drive/api/v2/storage.",
		},
		"identities": {
			Status:     CapabilityObservable,
			ReasonCode: CapabilityReasonV2Identities,
			Note:       "Verified via GET /proxy/users/api/v2/users and /proxy/users/api/v2/user_groups.",
		},
		"blacklist": {
			Status:     CapabilityObservable,
			ReasonCode: CapabilityReasonV1Blacklist,
			Note:       "Verified via GET /proxy/drive/api/v1/blacklist under both API key and session auth.",
		},
	}

	if mode == AuthModeAPIKey {
		domains["drives"] = DomainCapability{
			Status:     CapabilityRequiresSessionAuth,
			ReasonCode: CapabilityReasonDrivesRequiresSession,
			Note:       "Drive v1/v2 drives routes require a local MFA-less session account (API key returns HTTP 500).",
		}
		domains["shared_drives"] = DomainCapability{
			Status:     CapabilityRequiresSessionAuth,
			ReasonCode: CapabilityReasonSharedRequiresSession,
			Note:       "Shared drive create/read/update/rename routes require a local MFA-less session account.",
		}
		domains["nfs"] = DomainCapability{
			Status:     CapabilityRequiresSessionAuth,
			ReasonCode: CapabilityReasonNFSRequiresSession,
			Note:       "NFS advanced settings routes require a local MFA-less session account (API key returns HTTP 403 invalid auth user ID).",
		}
		domains["smb"] = DomainCapability{
			Status:     CapabilityRequiresSessionAuth,
			ReasonCode: CapabilityReasonSMBRequiresSession,
			Note:       "Global SMB, Time Machine, file-sharing, and Advanced ACL observation routes require a local MFA-less session account (API key returns HTTP 403 invalid auth user ID).",
		}
		domains["snapshots"] = DomainCapability{
			Status:     CapabilityRequiresSessionAuth,
			ReasonCode: CapabilityReasonSnapshotsRequiresSession,
			Note:       "Snapshot policy routes require a local MFA-less session account (API key returns HTTP 403 invalid auth user ID).",
		}
		domains["access_control"] = DomainCapability{
			Status:     CapabilityRequiresSessionAuth,
			ReasonCode: CapabilityReasonAccessRequiresSession,
			Note:       "Drive ACL/member management routes require a local MFA-less session account (API key returns HTTP 403 invalid auth user ID).",
		}
	} else {
		domains["drives"] = DomainCapability{
			Status:     CapabilityObservable,
			ReasonCode: CapabilityReasonDrivesSession,
			Note:       "Verified via GET /proxy/drive/api/v1/drives and GET /proxy/drive/api/v1/shared under local session auth.",
		}
		domains["shared_drives"] = DomainCapability{
			Status:     CapabilityManageable,
			ReasonCode: CapabilityReasonSharedDrivesSession,
			Note:       "Create, read, quota, recycle bin, creation-only encryption/initial access, and guarded rename supported via Drive v1 routes; delete is intentionally detach-only.",
		}
		domains["nfs"] = DomainCapability{
			Status:     CapabilityManageable,
			ReasonCode: CapabilityReasonNFSSession,
			Note:       "Read and guarded PATCH supported via /proxy/drive/api/v1/services/nfs/advanced-settings.",
		}
		domains["smb"] = DomainCapability{
			Status:     CapabilityObservable,
			ReasonCode: CapabilityReasonSMBSession,
			Note:       "Global SMB, Time Machine, NFS, file-sharing, and Advanced ACL settings are observable via Drive 4.6.4 session endpoints; per-share recycle bin is managed via shared drive routes.",
		}
		domains["snapshots"] = DomainCapability{
			Status:     CapabilityManageable,
			ReasonCode: CapabilityReasonSnapshotsSession,
			Note:       "Shared drive snapshot policies are manageable via PUT /proxy/drive/api/v1/snapshot-settings/shared/:name; destructive DELETE is intentionally never called.",
		}
		domains["access_control"] = DomainCapability{
			Status:     CapabilityManageable,
			ReasonCode: CapabilityReasonAccessControlSession,
			Note:       "Shared drive RBAC member/group policies and surgical grants are manageable via Drive v2 session routes and effective access is observable via Drive session routes.",
		}
	}

	return Capabilities{
		AuthMode:        mode,
		Model:           info.Model,
		Name:            info.Name,
		FirmwareVersion: info.FirmwareVersion,
		DriveVersion:    info.Version,
		Domains:         domains,
	}
}

func cloneCapabilities(in Capabilities) Capabilities {
	out := in
	if in.Domains != nil {
		out.Domains = make(map[string]DomainCapability, len(in.Domains))
		maps.Copy(out.Domains, in.Domains)
	}
	return out
}
