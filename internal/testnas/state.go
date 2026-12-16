// Package testnas provides a self-contained, stateful HTTPS UniFi Drive mock
// server for offline unit, integration, and acceptance tests.
//
// It intentionally depends only on the Go standard library so it can be imported
// by internal/client, internal/provider, and cmd/unifidrive-probe without
// circular dependencies.
package testnas

import (
	"slices"
)

const (
	// DefaultUsername is the default local session username accepted by Server.
	DefaultUsername = "terraform"
	// DefaultPassword is the default local session password accepted by Server.
	DefaultPassword = "test-secret"
	// DefaultAPIKey is the default X-API-KEY accepted on v2 read-only endpoints.
	DefaultAPIKey = "test-api-key-valid"
)

// Drive mirrors the wire format returned by GET /proxy/drive/api/v1/drives.
type Drive struct {
	ID               string      `json:"id"`
	Name             string      `json:"name"`
	Type             string      `json:"type,omitempty"`
	Status           string      `json:"status,omitempty"`
	Quota            int64       `json:"quota,omitempty"`
	NFSIsolated      *bool       `json:"nfsIsolated,omitempty"`
	Protections      Protections `json:"protections"`
	StoragePoolID    string      `json:"storagePoolId,omitempty"`
	DataSync         string      `json:"dataSync,omitempty"`
	RecordSize       string      `json:"recordSize,omitempty"`
	CompressionLevel string      `json:"compressionLevel,omitempty"`
	Deduplication    string      `json:"deduplication,omitempty"`
}

// Protections mirrors the drive protections object in GET /drives.
type Protections struct {
	EncryptionStatus    string `json:"encryptionStatus,omitempty"`
	SnapshotEnabled     *bool  `json:"snapshotEnabled,omitempty"`
	RemoteBackupEnabled *bool  `json:"remoteBackupEnabled,omitempty"`
}

// NFSSharedDrive mirrors one exported drive inside an NFS connection.
type NFSSharedDrive struct {
	ID           string `json:"id"`
	Permission   string `json:"permission"`
	NoRootSquash bool   `json:"noRootSquash"`
}

// NFSConnection mirrors one client entry in PATCH /services/nfs/advanced-settings.
type NFSConnection struct {
	Client       string           `json:"client"`
	Async        bool             `json:"async"`
	SharedDrives []NFSSharedDrive `json:"sharedDrives"`
}

// NFSSettings mirrors the root payload of PATCH /services/nfs/advanced-settings.
type NFSSettings struct {
	Connections []NFSConnection `json:"connections"`
}

// DeviceInfo is a simulated baseline payload for GET /proxy/drive/api/v2/systems/device-info.
//
// NOTE: This is a simulated baseline representing UNAS Pro (UniFi OS 6.0.20 /
// Drive 4.6.4) until confirmed by golden fixtures from cmd/unifidrive-probe.
type DeviceInfo struct {
	Simulated       bool   `json:"simulated"`
	Model           string `json:"model"`
	ShortName       string `json:"shortName"`
	Hostname        string `json:"hostname"`
	FirmwareVersion string `json:"firmwareVersion"`
	UniFiOSVersion  string `json:"unifiOsVersion"`
	DriveVersion    string `json:"driveVersion"`
	UptimeSeconds   int64  `json:"uptimeSeconds"`
}

// StorageDisk is a simulated baseline disk entry for GET /proxy/drive/api/v2/storage.
type StorageDisk struct {
	Bay           int    `json:"bay"`
	Model         string `json:"model"`
	CapacityBytes int64  `json:"capacityBytes"`
	Health        string `json:"health"`
	Status        string `json:"status"`
}

// StoragePool is a simulated baseline pool entry for GET /proxy/drive/api/v2/storage.
type StoragePool struct {
	ID                  string        `json:"id"`
	Name                string        `json:"name"`
	Status              string        `json:"status"`
	ConfiguredRAIDLevel string        `json:"configuredRaidLevel"`
	ActiveRAIDLevel     string        `json:"activeRaidLevel"`
	TotalBytes          int64         `json:"totalBytes"`
	UsedBytes           int64         `json:"usedBytes"`
	AvailableBytes      int64         `json:"availableBytes"`
	Disks               []StorageDisk `json:"disks"`
}

// StorageOverview is a simulated baseline payload for GET /proxy/drive/api/v2/storage.
//
// NOTE: This is a simulated baseline representing a 2x8TB RAID 1 pool on UNAS
// Pro (UniFi OS 6.0.20 / Drive 4.6.4) until confirmed by cmd/unifidrive-probe.
type StorageOverview struct {
	Simulated bool          `json:"simulated"`
	Pools     []StoragePool `json:"pools"`
}

// RecordedRequest captures metadata about each HTTP request handled by Server.
type RecordedRequest struct {
	Method   string
	Path     string
	RawQuery string
	AuthMode string // "none", "session", "api_key"
}

// BoolPtr allocates a bool pointer for Drive.NFSIsolated fixtures.
func BoolPtr(b bool) *bool { return &b }

// DefaultDrives returns the baseline drive inventory matching upstream client tests.
func DefaultDrives() []Drive {
	return []Drive{
		{
			ID:          "d-personal",
			Name:        "jdoe",
			Type:        "personal",
			Status:      "active",
			Protections: Protections{EncryptionStatus: ""},
		},
		{
			ID:          "d-docs",
			Name:        "My Docs",
			Type:        "shared",
			Status:      "active",
			NFSIsolated: BoolPtr(false),
			Protections: Protections{EncryptionStatus: "unencrypted"},
		},
		{
			ID:          "d-backups",
			Name:        "backups",
			Type:        "shared",
			Status:      "active",
			Quota:       500,
			NFSIsolated: BoolPtr(false),
			Protections: Protections{EncryptionStatus: "unencrypted"},
		},
		{
			ID:               "d-media",
			Name:             "Media",
			Type:             "shared",
			Status:           "active",
			NFSIsolated:      BoolPtr(false),
			StoragePoolID:    "pool-1",
			DataSync:         "standard",
			RecordSize:       "128K",
			CompressionLevel: "lz4",
			Deduplication:    "off",
			Protections:      Protections{EncryptionStatus: "unencrypted"},
		},
		{
			ID:          "d-isolated",
			Name:        "Isolated",
			Type:        "shared",
			Status:      "active",
			NFSIsolated: BoolPtr(true),
			Protections: Protections{EncryptionStatus: "unencrypted"},
		},
	}
}

// DefaultNFSSettings returns the baseline NFS client exports matching upstream client tests.
func DefaultNFSSettings() NFSSettings {
	return NFSSettings{
		Connections: []NFSConnection{
			{
				Client:       "192.0.2.20",
				SharedDrives: []NFSSharedDrive{{ID: "d-backups", Permission: "rw"}},
			},
			{
				Client: "192.0.2.10",
				SharedDrives: []NFSSharedDrive{
					{ID: "d-media", Permission: "rw"},
					{ID: "d-isolated", Permission: "rw", NoRootSquash: true},
				},
			},
		},
	}
}

// DefaultDeviceInfo returns the simulated UNAS Pro 6.0.20 / Drive 4.6.4 metadata.
func DefaultDeviceInfo() DeviceInfo {
	return DeviceInfo{
		Simulated:       true,
		Model:           "UNAS Pro",
		ShortName:       "UNASPRO",
		Hostname:        "unas-pro-sim",
		FirmwareVersion: "6.0.20",
		UniFiOSVersion:  "6.0.20",
		DriveVersion:    "4.6.4",
		UptimeSeconds:   86400,
	}
}

// DefaultStorageOverview returns the simulated RAID 1 2x8TB pool metadata.
func DefaultStorageOverview() StorageOverview {
	const eightTB int64 = 8_000_000_000_000
	const usedBytes int64 = 1_200_000_000_000
	return StorageOverview{
		Simulated: true,
		Pools: []StoragePool{
			{
				ID:                  "pool-1",
				Name:                "Storage Pool 1",
				Status:              "healthy",
				ConfiguredRAIDLevel: "raid1",
				ActiveRAIDLevel:     "raid1",
				TotalBytes:          eightTB,
				UsedBytes:           usedBytes,
				AvailableBytes:      eightTB - usedBytes,
				Disks: []StorageDisk{
					{Bay: 1, Model: "SIM-HDD-8TB", CapacityBytes: eightTB, Health: "healthy", Status: "active"},
					{Bay: 2, Model: "SIM-HDD-8TB", CapacityBytes: eightTB, Health: "healthy", Status: "active"},
				},
			},
		},
	}
}

func cloneDrive(d Drive) Drive {
	if d.NFSIsolated != nil {
		v := *d.NFSIsolated
		d.NFSIsolated = &v
	}
	if d.Protections.SnapshotEnabled != nil {
		v := *d.Protections.SnapshotEnabled
		d.Protections.SnapshotEnabled = &v
	}
	if d.Protections.RemoteBackupEnabled != nil {
		v := *d.Protections.RemoteBackupEnabled
		d.Protections.RemoteBackupEnabled = &v
	}
	return d
}

func cloneDrives(in []Drive) []Drive {
	out := make([]Drive, len(in))
	for i, d := range in {
		out[i] = cloneDrive(d)
	}
	return out
}

func cloneNFS(in NFSSettings) NFSSettings {
	if in.Connections == nil {
		return NFSSettings{}
	}
	out := NFSSettings{Connections: make([]NFSConnection, len(in.Connections))}
	for i, c := range in.Connections {
		conn := NFSConnection{
			Client:       c.Client,
			Async:        c.Async,
			SharedDrives: slices.Clone(c.SharedDrives),
		}
		if conn.SharedDrives == nil {
			conn.SharedDrives = []NFSSharedDrive{}
		}
		out.Connections[i] = conn
	}
	return out
}

func cloneStorageOverview(in StorageOverview) StorageOverview {
	out := StorageOverview{
		Simulated: in.Simulated,
		Pools:     make([]StoragePool, len(in.Pools)),
	}
	for i, p := range in.Pools {
		p.Disks = slices.Clone(p.Disks)
		out.Pools[i] = p
	}
	return out
}

func cloneMapAny(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		switch typed := v.(type) {
		case map[string]any:
			out[k] = cloneMapAny(typed)
		case []any:
			out[k] = cloneSliceAny(typed)
		default:
			out[k] = v
		}
	}
	return out
}

func cloneSliceAny(in []any) []any {
	out := make([]any, len(in))
	for i, v := range in {
		switch typed := v.(type) {
		case map[string]any:
			out[i] = cloneMapAny(typed)
		case []any:
			out[i] = cloneSliceAny(typed)
		default:
			out[i] = v
		}
	}
	return out
}

func cloneCreatePayloads(in []map[string]any) []map[string]any {
	out := make([]map[string]any, len(in))
	for i, m := range in {
		out[i] = cloneMapAny(m)
	}
	return out
}
