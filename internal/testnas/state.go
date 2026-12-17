// Package testnas provides a self-contained, stateful HTTPS UniFi Drive mock
// server for offline unit, integration, and acceptance tests.
//
// It intentionally depends only on the Go standard library so it can be imported
// by internal/client, internal/provider, and cmd/unifidrive-probe without
// circular dependencies.
package testnas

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
