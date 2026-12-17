// Package testnas provides a self-contained, stateful HTTPS UniFi Drive mock
// server for offline unit, integration, and acceptance tests.
//
// It intentionally depends only on the Go standard library so it can be imported
// by internal/client, internal/provider, and cmd/unifidrive-probe without
// circular dependencies.
package testnas

import (
	"encoding/json"
	"slices"
)

const (
	// DefaultUsername is the default local session username accepted by Server.
	DefaultUsername = "terraform"
	// DefaultPassword is the default local session password accepted by Server.
	DefaultPassword = "test-secret"
	// DefaultAPIKey is the default X-API-KEY accepted on supported read-only endpoints.
	DefaultAPIKey = "test-api-key-valid" //nolint:gosec // G101: mock test server default fixture
)

// DriveMember mirrors one direct user RBAC entry on a shared drive.
type DriveMember struct {
	ID   string `json:"id"`
	Role string `json:"role"`
}

// DriveGroup mirrors one direct group RBAC entry on a shared drive.
type DriveGroup struct {
	ID   string `json:"id"`
	Role string `json:"role"`
}

// DriveACLInfo mirrors acl metadata on GET /v1/drives and GET /v2/drives/:id.
type DriveACLInfo struct {
	State  string `json:"state,omitempty"`
	Status string `json:"status,omitempty"`
}

// SnapshotSchedule mirrors schedule in GET /v1/shared, GET /v1/systems/snapshot,
// and PUT /v1/snapshot-settings/shared/:name.
type SnapshotSchedule struct {
	Enable       bool   `json:"enable"`
	Weekdays     string `json:"weekdays"`
	Monthdays    string `json:"monthdays"`
	FirstRunTime string `json:"firstRunTime"`
	LastRunTime  string `json:"lastRunTime"`
	Interval     int    `json:"interval"`
}

// SnapshotRecord mirrors one snapshot entry in GET /v1/snapshots/shared/:name.
type SnapshotRecord struct {
	ID          string `json:"id,omitempty"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	Locked      bool   `json:"locked"`
	CreatedAt   string `json:"createdAt,omitempty"`
	Timestamp   int64  `json:"timestamp,omitempty"`
}

// DriveSnapshotConfig holds simulated snapshot policy and existing snapshots
// for one shared drive inside testnas.
type DriveSnapshotConfig struct {
	SettingID        string
	Enabled          bool
	MaxCount         int
	Paused           bool
	CoverageSize     int64
	LastSnapshotTime string
	NextSnapshotTime string
	Schedule         SnapshotSchedule
	Records          []SnapshotRecord
}

// Drive mirrors the wire format returned by GET /proxy/drive/api/v1/drives
// and backs GET /proxy/drive/api/v1/shared and GET /proxy/drive/api/v2/drives*.
type Drive struct {
	ID                  string               `json:"id"`
	Name                string               `json:"name"`
	Type                string               `json:"type,omitempty"`
	Status              string               `json:"status,omitempty"`
	Quota               int64                `json:"quota,omitempty"`
	Usage               int64                `json:"usage"`
	NFSIsolated         *bool                `json:"nfsIsolated,omitempty"`
	Protections         Protections          `json:"protections"`
	StoragePoolID       string               `json:"storagePoolId,omitempty"`
	DataSync            string               `json:"dataSync,omitempty"`
	RecordSize          string               `json:"recordSize,omitempty"`
	CompressionLevel    string               `json:"compressionLevel,omitempty"`
	Deduplication       string               `json:"deduplication,omitempty"`
	Members             []DriveMember        `json:"-"`
	Groups              []DriveGroup         `json:"-"`
	MemberCount         int                  `json:"memberCount,omitempty"`
	Role                string               `json:"role,omitempty"`
	SambaRecycleEnabled *bool                `json:"sambaRecycleEnabled,omitempty"`
	SambaRecycleStatus  string               `json:"sambaRecycleStatus,omitempty"`
	Security            string               `json:"-"`
	EncryptionMigrating *bool                `json:"-"`
	ACL                 *DriveACLInfo        `json:"acl,omitempty"`
	Snapshot            *DriveSnapshotConfig `json:"-"`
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

// CPUInfo mirrors cpu in GET /proxy/drive/api/v2/systems/device-info.
type CPUInfo struct {
	CurrentLoad float64 `json:"currentload"`
	Temperature int     `json:"temperature"`
}

// MemoryInfo mirrors memory (in KiB) in GET /proxy/drive/api/v2/systems/device-info.
type MemoryInfo struct {
	Available int64 `json:"available"`
	Free      int64 `json:"free"`
	Total     int64 `json:"total"`
}

// NetworkInterface mirrors one networkInterfaces entry in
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

// DeviceInfo mirrors the real UNAS Pro (UniFi OS 6.0.20 / Drive 4.6.4) payload
// for GET /proxy/drive/api/v2/systems/device-info.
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
	USBs              any                `json:"usbs"`
}

// OSSystemHardware mirrors the hardware sub-object of GET /api/system.
type OSSystemHardware struct {
	Shortname string `json:"shortname,omitempty"`
	Name      string `json:"name,omitempty"`
	SerialNo  string `json:"serialno,omitempty"`
	UUID      string `json:"uuid,omitempty"`
}

// OSSystemInfo mirrors the unwrapped JSON returned by GET /api/system.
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

// RAIDGroup mirrors one raidGroups entry in GET /proxy/drive/api/v2/storage.
type RAIDGroup struct {
	ID                  string  `json:"id"`
	Number              int     `json:"number"`
	ConfigLevel         string  `json:"configLevel"`
	CurrentLevel        string  `json:"currentLevel"`
	CurrentProtection   int     `json:"currentProtection"`
	ExpectedProtection  int     `json:"expectedProtection"`
	Estimate            int64   `json:"estimate"`
	Progress            float64 `json:"progress"`
	IsSSDCache          bool    `json:"isSSDCache"`
	RecommendedDiskSize int64   `json:"recommendedDiskSize"`
	RemnantReason       string  `json:"remnantReason"`
}

// DataScrubbingSchedule mirrors dataScrubbing.schedule in GET /proxy/drive/api/v2/storage.
type DataScrubbingSchedule struct {
	Enabled bool `json:"enabled"`
}

// DataScrubbing mirrors dataScrubbing in GET /proxy/drive/api/v2/storage.
type DataScrubbing struct {
	Status      string                `json:"status"`
	Estimate    any                   `json:"estimate"`
	LastTaskRun any                   `json:"lastTaskRun"`
	NextRun     any                   `json:"nextRun"`
	Schedule    DataScrubbingSchedule `json:"schedule"`
}

// StoragePool mirrors one pool entry in GET /proxy/drive/api/v2/storage.
type StoragePool struct {
	ID                 string         `json:"id"`
	Number             int            `json:"number"`
	Status             string         `json:"status"`
	DataStatus         string         `json:"dataStatus"`
	InitializingStatus string         `json:"initializingStatus"`
	Type               string         `json:"type"`
	Capacity           int64          `json:"capacity"`
	Usage              int64          `json:"usage"`
	PreferLevel        string         `json:"preferLevel"`
	ActiveRAIDGroupID  string         `json:"activeRaidGroupId"`
	RAIDGroups         []RAIDGroup    `json:"raidGroups"`
	DataScrubbing      *DataScrubbing `json:"dataScrubbing,omitempty"`
}

// StorageDisk mirrors one bay entry in GET /proxy/drive/api/v2/storage.
type StorageDisk struct {
	SlotID                   string   `json:"slotId"`
	State                    string   `json:"state"`
	Type                     string   `json:"type"`
	Model                    string   `json:"model"`
	Serial                   string   `json:"serial"`
	Firmware                 string   `json:"firmware"`
	Size                     int64    `json:"size"`
	PoolID                   string   `json:"poolId"`
	RAIDGroupID              string   `json:"raidGroupId"`
	MetadataGroupID          string   `json:"metadataGroupId"`
	Location                 string   `json:"location"`
	HealthScore              int      `json:"healthScore"`
	Temperature              int      `json:"temperature"`
	RPM                      int      `json:"rpm"`
	PowerOnHours             int64    `json:"powerOnHours"`
	ATA                      string   `json:"ata"`
	SATA                     string   `json:"sata"`
	NVMeVersion              string   `json:"nvmeVersion"`
	SectorFormat             string   `json:"sectorFormat"`
	BadSectorCount           int64    `json:"badSectorCount"`
	UncorrectableSectorCount int64    `json:"uncorrectableSectorCount"`
	SMARTReadErrorCount      int64    `json:"smartReadErrorCount"`
	SMARTTestSupported       bool     `json:"smartTestSupported"`
	ReadErrorRate            int64    `json:"readErrorRate"`
	ReadKBPS                 float64  `json:"readKBPS"`
	WriteKBPS                float64  `json:"writeKBPS"`
	IsGlobalHotSpare         bool     `json:"isGlobalHotSpare"`
	IsLocalHotSpare          bool     `json:"isLocalHotSpare"`
	IncompatibleReasons      []string `json:"incompatibleReasons"`
	RiskReasons              []string `json:"riskReasons"`
}

// StorageOverview mirrors the real UNAS Pro (UniFi OS 6.0.20 / Drive 4.6.4)
// payload for GET /proxy/drive/api/v2/storage.
type StorageOverview struct {
	CacheSlots []any         `json:"cacheSlots"`
	Expansions any           `json:"expansions"`
	Pools      []StoragePool `json:"pools"`
	Disks      []StorageDisk `json:"disks"`
}

// IdentityRole mirrors one entry in a UniFi OS user's roles array.
type IdentityRole struct {
	UniqueID   string `json:"unique_id"`
	Name       string `json:"name"`
	SystemRole bool   `json:"system_role"`
	Level      int    `json:"level"`
	CreateTime string `json:"create_time,omitempty"`
	UpdateTime string `json:"update_time,omitempty"`
}

// IdentityUser mirrors one user in GET /proxy/users/api/v2/users.
type IdentityUser struct {
	UniqueID          string              `json:"unique_id"`
	SSOUUID           string              `json:"sso_uuid,omitempty"`
	Username          string              `json:"username,omitempty"`
	FirstName         string              `json:"first_name,omitempty"`
	LastName          string              `json:"last_name,omitempty"`
	FullName          string              `json:"full_name,omitempty"`
	Email             string              `json:"email,omitempty"`
	Status            string              `json:"status,omitempty"`
	UserStatus        string              `json:"user_status,omitempty"`
	OnlyLocalAccount  bool                `json:"only_local_account"`
	LocalAccountExist bool                `json:"local_account_exist"`
	Roles             []IdentityRole      `json:"roles,omitempty"`
	Permissions       map[string][]string `json:"permissions,omitempty"`
	Groups            []string            `json:"groups"`
}

// IdentityGroup mirrors one group in GET /proxy/users/api/v2/user_groups.
type IdentityGroup struct {
	UniqueID      string   `json:"unique_id"`
	Name          string   `json:"name"`
	MemberUserIDs []string `json:"member_user_ids,omitempty"`
}

// DriveGroupInventory mirrors one entry in GET /proxy/drive/api/v1/groups.
type DriveGroupInventory struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Type    string   `json:"type,omitempty"`
	UserIDs []string `json:"userIds"`
}

// FileSharingLink mirrors one entry in GET /proxy/drive/api/v1/file-sharing/links.
type FileSharingLink struct {
	ID            string `json:"id"`
	Type          string `json:"type,omitempty"`
	Path          string `json:"path,omitempty"`
	DriveID       string `json:"driveId,omitempty"`
	SharedDriveID string `json:"sharedDriveId,omitempty"`
	DriveName     string `json:"driveName,omitempty"`
	ExpiresAt     string `json:"expiresAt,omitempty"`
	AccessLimit   *int   `json:"accessLimit,omitempty"`
	UploadEnabled bool   `json:"uploadEnabled,omitempty"`
	HasPassword   bool   `json:"hasPassword,omitempty"`
	Status        string `json:"status,omitempty"`
}

// ServicesState holds simulated Drive 4.6.4 global service settings.
type ServicesState struct {
	SMBEnabled                      bool
	SMBPersonalRecycleEnabled       bool
	SMBPersonalRecycleStatus        string
	TimeMachineEnabled              bool
	NFSEnabled                      bool
	FileSharingInfoEnabled          bool
	FileSharingEnabled              bool
	FileSharingNonAdminGuestUploads bool
	FileSharingLinks                []FileSharingLink
	ACLEnabled                      bool
	ACLDefaultOn                    bool
}

// FeatureSupport mirrors one feature support flag in GET /v1/systems/info.
type FeatureSupport struct {
	Supported       bool   `json:"supported"`
	UnsupportedCode string `json:"unsupportedCode,omitempty"`
}

// DriveSystemInfo mirrors the data payload of GET /proxy/drive/api/v1/systems/info.
type DriveSystemInfo struct {
	Console struct {
		Model    string `json:"model"`
		Name     string `json:"name"`
		Timezone string `json:"timezone,omitempty"`
	} `json:"console"`
	FirmwareVersion     string `json:"firmwareVersion"`
	Version             string `json:"version"`
	HasInternet         bool   `json:"hasInternet"`
	RemoteAccessEnabled bool   `json:"remoteAccessEnabled"`
	SSHEnabled          bool   `json:"sshEnabled"`
	Features            struct {
		AdvancedACL struct {
			Management FeatureSupport `json:"management"`
		} `json:"advancedACL"`
		Drive struct {
			CompressionLevel FeatureSupport `json:"compressionLevel"`
			DataSync         FeatureSupport `json:"dataSync"`
			Deduplication    FeatureSupport `json:"deduplication"`
			RecordSize       FeatureSupport `json:"recordSize"`
			WORM             FeatureSupport `json:"worm"`
		} `json:"drive"`
		FileSharing struct {
			GuestUpload      FeatureSupport `json:"guestUpload"`
			UserNotification FeatureSupport `json:"userNotification"`
		} `json:"fileSharing"`
		ISCSI struct {
			LUNAndHostGroupManagement FeatureSupport `json:"lunAndHostGroupManagement"`
		} `json:"iscsi"`
		StorageEncryption struct {
			Firmware FeatureSupport `json:"firmware"`
		} `json:"storageEncryption"`
	} `json:"features"`
	ModelSpecs struct {
		Encryption bool `json:"encryption"`
		Storage    struct {
			FileSystem            string   `json:"fileSystem"`
			DisplayableRAIDLevels []string `json:"displayableRaidLevels,omitempty"`
			PreferRAIDLevels      []string `json:"preferRaidLevels,omitempty"`
			GlobalHotSpare        bool     `json:"globalHotSpare"`
			MultiplePools         bool     `json:"multiplePools"`
			SlotCount             int      `json:"slotCount"`
			SSDCache              bool     `json:"ssdCache"`
			SSDDisk               bool     `json:"ssdDisk"`
		} `json:"storage"`
	} `json:"modelSpecs"`
}

// DefaultPoolEncryptionPassword is the default pool encryption password
// accepted by POST /v1/encryption/storage/pools/pool-1/auth.
const DefaultPoolEncryptionPassword = "pool-enc-secret" //nolint:gosec // G101: mock test server default fixture

// RecordedRequest captures metadata about each HTTP request handled by Server.
type RecordedRequest struct {
	Method        string
	Path          string
	RawQuery      string
	AuthMode      string // "none", "session", "api_key"
	HasBearerAuth bool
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
			ID:                  "d-docs",
			Name:                "My Docs",
			Type:                "shared",
			Status:              "active",
			Usage:               65536,
			NFSIsolated:         BoolPtr(false),
			Protections:         Protections{EncryptionStatus: "unencrypted"},
			SambaRecycleEnabled: BoolPtr(false),
			Security:            "none",
			ACL:                 &DriveACLInfo{State: "rbac", Status: "idle"},
		},
		{
			ID:                  "d-backups",
			Name:                "backups",
			Type:                "shared",
			Status:              "active",
			Quota:               500,
			Usage:               100 * 1_000_000_000,
			NFSIsolated:         BoolPtr(false),
			Protections:         Protections{EncryptionStatus: "unencrypted"},
			SambaRecycleEnabled: BoolPtr(false),
			Security:            "none",
			ACL:                 &DriveACLInfo{State: "rbac", Status: "idle"},
		},
		{
			ID:                  "d-media",
			Name:                "Media",
			Type:                "shared",
			Status:              "active",
			Usage:               65536,
			NFSIsolated:         BoolPtr(false),
			StoragePoolID:       "pool-1",
			DataSync:            "standard",
			RecordSize:          "128K",
			CompressionLevel:    "lz4",
			Deduplication:       "off",
			Protections:         Protections{EncryptionStatus: "unencrypted"},
			SambaRecycleEnabled: BoolPtr(false),
			Security:            "none",
			ACL:                 &DriveACLInfo{State: "rbac", Status: "idle"},
		},
		{
			ID:                  "d-isolated",
			Name:                "Isolated",
			Type:                "shared",
			Status:              "active",
			Usage:               65536,
			NFSIsolated:         BoolPtr(true),
			Protections:         Protections{EncryptionStatus: "unencrypted"},
			SambaRecycleEnabled: BoolPtr(false),
			Security:            "none",
			ACL:                 &DriveACLInfo{State: "rbac", Status: "idle"},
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

// DefaultDeviceInfo returns the real-shape UNAS Pro 6.0.20 / Drive 4.6.4 metadata.
func DefaultDeviceInfo() DeviceInfo {
	return DeviceInfo{
		Model:           "UNASPRO",
		Name:            "UNAS Pro",
		FirmwareVersion: "6.0.20",
		Version:         "4.6.4",
		Status:          "STATE_RUNNING",
		StartupTime:     "2026-12-13T03:31:40Z",
		FabricID:        "",
		FabricName:      "",
		SFPAggregation:  false,
		CPU: CPUInfo{
			CurrentLoad: 0.02,
			Temperature: 54,
		},
		Memory: MemoryInfo{
			Available: 6663680,
			Free:      3270976,
			Total:     8265408,
		},
		NetworkInterfaces: []NetworkInterface{
			{
				Interface:     "ethernet",
				InterfaceName: "enp0s1",
				Connected:     false,
				LinkSpeed:     "",
				MaxSpeed:      "GbE",
			},
			{
				Interface:     "sfp+",
				InterfaceName: "enp0s2",
				Connected:     true,
				LinkSpeed:     "10 GbE",
				MaxSpeed:      "10 GbE",
				Address:       "192.0.2.10",
				MAC:           "02:00:00:00:00:01",
			},
		},
		USBs: nil,
	}
}

// DefaultOSSystemInfo returns the real-shape UniFi OS GET /api/system payload.
func DefaultOSSystemInfo() OSSystemInfo {
	return OSSystemInfo{
		Name:        "UNAS Pro",
		DeviceState: "setup",
		MAC:         "02:00:00:00:00:01",
		Hardware: OSSystemHardware{
			Shortname: "UNASPRO",
			Name:      "UNAS Pro",
			SerialNo:  "SIM-UNAS-0001",
			UUID:      "55555555-5555-4555-8555-555555555555",
		},
		CloudConnected:      true,
		IsSingleUser:        false,
		IsSSOEnabled:        true,
		RemoteAccessEnabled: false,
	}
}

// DefaultStorageOverview returns the real-shape UNAS Pro 6.0.20 / Drive 4.6.4
// storage inventory: 1 pool ("pool-1", configured raid5 / active raid1 across
// 2 populated 8TB HDD bays and 5 empty bays).
func DefaultStorageOverview() StorageOverview {
	const (
		raidGroupID = "10000001:20000002:30000003:40000004"
		diskSize    = int64(8001563222016)
		poolCap     = int64(7992834523136)
		poolUsage   = int64(2164391936)
	)
	emptyBay := func(slot string) StorageDisk {
		return StorageDisk{
			SlotID:              slot,
			State:               "empty",
			IncompatibleReasons: []string{},
			RiskReasons:         []string{},
		}
	}
	return StorageOverview{
		CacheSlots: []any{},
		Expansions: nil,
		Pools: []StoragePool{
			{
				ID:                 "pool-1",
				Number:             1,
				Status:             "fullyOperational",
				DataStatus:         "fullyOperational",
				InitializingStatus: "successful",
				Type:               "none",
				Capacity:           poolCap,
				Usage:              poolUsage,
				PreferLevel:        "raid5",
				ActiveRAIDGroupID:  raidGroupID,
				RAIDGroups: []RAIDGroup{
					{
						ID:                  raidGroupID,
						Number:              1,
						ConfigLevel:         "raid5",
						CurrentLevel:        "raid1",
						CurrentProtection:   1,
						ExpectedProtection:  1,
						Estimate:            0,
						Progress:            0,
						IsSSDCache:          false,
						RecommendedDiskSize: diskSize,
						RemnantReason:       "",
					},
				},
				DataScrubbing: &DataScrubbing{
					Status:      "idle",
					Estimate:    nil,
					LastTaskRun: nil,
					NextRun:     nil,
					Schedule:    DataScrubbingSchedule{Enabled: false},
				},
			},
		},
		Disks: []StorageDisk{
			{
				SlotID:              "1",
				State:               "optimal",
				Type:                "HDD",
				Model:               "ST8000VN004-3CP101",
				Serial:              "SIM-HDD-SERIAL-0001",
				Firmware:            "SC60",
				Size:                diskSize,
				PoolID:              "pool-1",
				RAIDGroupID:         raidGroupID,
				HealthScore:         5,
				Temperature:         47,
				RPM:                 7200,
				PowerOnHours:        130,
				ATA:                 "ACS-4",
				SATA:                "SATA 3.3",
				SectorFormat:        "512E",
				SMARTTestSupported:  true,
				ReadErrorRate:       216398975,
				IncompatibleReasons: []string{},
				RiskReasons:         []string{},
			},
			{
				SlotID:              "2",
				State:               "optimal",
				Type:                "HDD",
				Model:               "ST8000VN004-3CP101",
				Serial:              "SIM-HDD-SERIAL-0002",
				Firmware:            "SC60",
				Size:                diskSize,
				PoolID:              "pool-1",
				RAIDGroupID:         raidGroupID,
				HealthScore:         5,
				Temperature:         46,
				RPM:                 7200,
				PowerOnHours:        130,
				ATA:                 "ACS-4",
				SATA:                "SATA 3.3",
				SectorFormat:        "512E",
				SMARTTestSupported:  true,
				ReadErrorRate:       216145984,
				IncompatibleReasons: []string{},
				RiskReasons:         []string{},
			},
			emptyBay("3"),
			emptyBay("4"),
			emptyBay("5"),
			emptyBay("6"),
			emptyBay("7"),
		},
	}
}

// DefaultUsers returns baseline synthetic UniFi OS users matching the real
// /proxy/users/api/v2/users payload shape.
func DefaultUsers() []IdentityUser {
	return []IdentityUser{
		{
			UniqueID:          "44444444-4444-4444-8444-444444444444",
			SSOUUID:           "33333333-3333-4333-8333-333333333333",
			Username:          "owner",
			FirstName:         "Console",
			LastName:          "Owner",
			FullName:          "Console Owner",
			Email:             "owner@example.invalid",
			Status:            "ACTIVE",
			UserStatus:        "ACTIVE",
			OnlyLocalAccount:  false,
			LocalAccountExist: true,
			Roles: []IdentityRole{
				{
					UniqueID:   "22222222-2222-4222-8222-222222222222",
					Name:       "Owner",
					SystemRole: true,
					Level:      1,
					CreateTime: "2025-05-17T00:00:00Z",
					UpdateTime: "2025-05-17T00:00:00Z",
				},
			},
			Permissions: map[string][]string{
				"drive.management":       {"admin"},
				"system.management.user": {"admin"},
			},
			Groups: []string{},
		},
		{
			UniqueID:          "66666666-6666-4666-8666-666666666666",
			Username:          "alice",
			FirstName:         "Alice",
			LastName:          "Example",
			FullName:          "Alice Example",
			Email:             "alice@example.invalid",
			Status:            "ACTIVE",
			UserStatus:        "ACTIVE",
			OnlyLocalAccount:  true,
			LocalAccountExist: true,
			Roles: []IdentityRole{
				{
					UniqueID:   "88888888-8888-4888-8888-888888888888",
					Name:       "Member",
					SystemRole: false,
					Level:      10,
				},
			},
			Permissions: map[string][]string{
				"drive.management": {"viewer"},
			},
			Groups: []string{"77777777-7777-4777-8777-777777777777"},
		},
	}
}

// DefaultGroups returns baseline synthetic UniFi OS user groups matching
// /proxy/users/api/v2/user_groups.
func DefaultGroups() []IdentityGroup {
	return []IdentityGroup{
		{
			UniqueID:      "77777777-7777-4777-8777-777777777777",
			Name:          "engineering",
			MemberUserIDs: []string{"66666666-6666-4666-8666-666666666666"},
		},
	}
}

// DefaultBlacklist returns a representative baseline of reserved share names
// returned by GET /proxy/drive/api/v1/blacklist on UNAS Pro.
func DefaultBlacklist() []string {
	return []string{
		"adm",
		"backup",
		"home",
		"homes",
		"nobody",
		"personal-drive",
		"root",
		"sambashare",
		"unifi-drive",
		"users",
	}
}

// DefaultDriveGroups returns baseline synthetic Drive-scoped groups matching
// GET /proxy/drive/api/v1/groups.
func DefaultDriveGroups() []DriveGroupInventory {
	return []DriveGroupInventory{
		{
			ID:      "99999999-9999-4999-8999-999999999999",
			Name:    "Drive Manager",
			Type:    "default",
			UserIDs: []string{"44444444-4444-4444-8444-444444444444"},
		},
	}
}

// DefaultServicesState returns the real-shape Drive 4.6.4 global service flags
// observed on UNAS Pro (UniFi OS 6.0.20 / Drive 4.6.4).
func DefaultServicesState() ServicesState {
	return ServicesState{
		SMBEnabled:                      true,
		SMBPersonalRecycleEnabled:       true,
		SMBPersonalRecycleStatus:        "optimal",
		TimeMachineEnabled:              true,
		NFSEnabled:                      false,
		FileSharingInfoEnabled:          true,
		FileSharingEnabled:              true,
		FileSharingNonAdminGuestUploads: false,
		FileSharingLinks:                []FileSharingLink{},
		ACLEnabled:                      false,
		ACLDefaultOn:                    false,
	}
}

// DefaultDriveSystemInfo returns the real-shape UNAS Pro 6.0.20 / Drive 4.6.4
// payload for GET /proxy/drive/api/v1/systems/info.
func DefaultDriveSystemInfo() DriveSystemInfo {
	var info DriveSystemInfo
	info.Console.Model = "UNASPRO"
	info.Console.Name = "UNAS Pro"
	info.Console.Timezone = "UTC"
	info.FirmwareVersion = "6.0.20"
	info.Version = "4.6.4"
	info.HasInternet = true
	info.RemoteAccessEnabled = true
	info.SSHEnabled = false
	info.Features.AdvancedACL.Management = FeatureSupport{Supported: true}
	info.Features.Drive.CompressionLevel = FeatureSupport{Supported: false}
	info.Features.Drive.DataSync = FeatureSupport{Supported: false}
	info.Features.Drive.Deduplication = FeatureSupport{Supported: false}
	info.Features.Drive.RecordSize = FeatureSupport{Supported: false}
	info.Features.Drive.WORM = FeatureSupport{Supported: false}
	info.Features.FileSharing.GuestUpload = FeatureSupport{Supported: true}
	info.Features.FileSharing.UserNotification = FeatureSupport{Supported: true}
	info.Features.ISCSI.LUNAndHostGroupManagement = FeatureSupport{Supported: false, UnsupportedCode: "E_UNIFI_OS_OUTDATED"}
	info.Features.StorageEncryption.Firmware = FeatureSupport{Supported: true}
	info.ModelSpecs.Encryption = true
	info.ModelSpecs.Storage.FileSystem = "Btrfs"
	info.ModelSpecs.Storage.DisplayableRAIDLevels = []string{"raid1", "raid5", "raid6", "raid10"}
	info.ModelSpecs.Storage.PreferRAIDLevels = []string{"raid5", "raid6", "raid10"}
	info.ModelSpecs.Storage.GlobalHotSpare = true
	info.ModelSpecs.Storage.MultiplePools = true
	info.ModelSpecs.Storage.SlotCount = 7
	info.ModelSpecs.Storage.SSDCache = false
	info.ModelSpecs.Storage.SSDDisk = true
	return info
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
	if d.SambaRecycleEnabled != nil {
		v := *d.SambaRecycleEnabled
		d.SambaRecycleEnabled = &v
	}
	if d.EncryptionMigrating != nil {
		v := *d.EncryptionMigrating
		d.EncryptionMigrating = &v
	}
	if d.ACL != nil {
		a := *d.ACL
		d.ACL = &a
	}
	d.Members = slices.Clone(d.Members)
	d.Groups = slices.Clone(d.Groups)
	if d.Snapshot != nil {
		sc := *d.Snapshot
		sc.Records = slices.Clone(d.Snapshot.Records)
		d.Snapshot = &sc
	}
	return d
}

func cloneDriveGroups(in []DriveGroupInventory) []DriveGroupInventory {
	out := make([]DriveGroupInventory, len(in))
	for i, g := range in {
		g.UserIDs = slices.Clone(g.UserIDs)
		out[i] = g
	}
	return out
}

func cloneServicesState(in ServicesState) ServicesState {
	out := in
	out.FileSharingLinks = make([]FileSharingLink, len(in.FileSharingLinks))
	for i, l := range in.FileSharingLinks {
		if l.AccessLimit != nil {
			v := *l.AccessLimit
			l.AccessLimit = &v
		}
		out.FileSharingLinks[i] = l
	}
	return out
}

func cloneDriveSystemInfo(in DriveSystemInfo) DriveSystemInfo {
	out := in
	out.ModelSpecs.Storage.DisplayableRAIDLevels = slices.Clone(in.ModelSpecs.Storage.DisplayableRAIDLevels)
	out.ModelSpecs.Storage.PreferRAIDLevels = slices.Clone(in.ModelSpecs.Storage.PreferRAIDLevels)
	return out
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

func cloneDeviceInfo(in DeviceInfo) DeviceInfo {
	out := in
	out.NetworkInterfaces = slices.Clone(in.NetworkInterfaces)
	out.USBs = cloneAny(in.USBs)
	return out
}

func cloneStorageOverview(in StorageOverview) StorageOverview {
	out := StorageOverview{
		CacheSlots: cloneSliceAny(in.CacheSlots),
		Expansions: cloneAny(in.Expansions),
		Pools:      make([]StoragePool, len(in.Pools)),
		Disks:      make([]StorageDisk, len(in.Disks)),
	}
	if in.CacheSlots == nil {
		out.CacheSlots = []any{}
	}
	for i, p := range in.Pools {
		p.RAIDGroups = slices.Clone(p.RAIDGroups)
		if p.DataScrubbing != nil {
			ds := *p.DataScrubbing
			ds.Estimate = cloneAny(ds.Estimate)
			ds.LastTaskRun = cloneAny(ds.LastTaskRun)
			ds.NextRun = cloneAny(ds.NextRun)
			p.DataScrubbing = &ds
		}
		out.Pools[i] = p
	}
	for i, d := range in.Disks {
		d.IncompatibleReasons = slices.Clone(d.IncompatibleReasons)
		d.RiskReasons = slices.Clone(d.RiskReasons)
		out.Disks[i] = d
	}
	return out
}

func cloneUsers(in []IdentityUser) []IdentityUser {
	out := make([]IdentityUser, len(in))
	for i, u := range in {
		u.Roles = slices.Clone(u.Roles)
		u.Groups = slices.Clone(u.Groups)
		if u.Permissions != nil {
			perms := make(map[string][]string, len(u.Permissions))
			for k, vals := range u.Permissions {
				perms[k] = slices.Clone(vals)
			}
			u.Permissions = perms
		}
		out[i] = u
	}
	return out
}

func cloneGroups(in []IdentityGroup) []IdentityGroup {
	out := make([]IdentityGroup, len(in))
	for i, g := range in {
		g.MemberUserIDs = slices.Clone(g.MemberUserIDs)
		out[i] = g
	}
	return out
}

func cloneAny(v any) any {
	if v == nil {
		return nil
	}
	switch typed := v.(type) {
	case bool, string,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64,
		float32, float64:
		return typed
	case map[string]any:
		return cloneMapAny(typed)
	case []any:
		return cloneSliceAny(typed)
	case []string:
		return slices.Clone(typed)
	default:
		// Deep-copy arbitrary JSON-encodable maps, slices, structs, or pointers
		// so post-construction caller mutation cannot race with HTTP encoding.
		b, err := json.Marshal(v)
		if err != nil {
			return v
		}
		var out any
		if err := json.Unmarshal(b, &out); err != nil {
			return v
		}
		return out
	}
}

func cloneMapAny(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = cloneAny(v)
	}
	return out
}

func cloneSliceAny(in []any) []any {
	if in == nil {
		return nil
	}
	out := make([]any, len(in))
	for i, v := range in {
		out[i] = cloneAny(v)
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
