package client

import "strings"

const (
	siBytesPerGB int64 = 1_000_000_000

	SecurityNone       = "none"
	SecurityEncryption = "encryption"

	batchOperationPath = "/systems/storage/shared/batch-operation"
)

// DriveMember represents a direct user RBAC entry on a shared drive.
type DriveMember struct {
	ID   string `json:"id"`
	Role string `json:"role"`
}

// DriveGroup represents a direct group RBAC entry on a shared drive.
type DriveGroup struct {
	ID   string `json:"id"`
	Role string `json:"role"`
}

// DriveACLInfo mirrors the acl metadata returned on GET /v1/drives and
// GET /v2/drives/:driveId.
type DriveACLInfo struct {
	State  string `json:"state,omitempty"`  // e.g. "rbac" or "acl"
	Status string `json:"status,omitempty"` // e.g. "idle"
}

// SnapshotSchedule mirrors the schedule object returned in GET /v1/shared and
// GET /v1/systems/snapshot, and sent in PUT /v1/snapshot-settings/shared/:name.
type SnapshotSchedule struct {
	Enable       bool   `json:"enable"`
	Weekdays     string `json:"weekdays"`
	Monthdays    string `json:"monthdays"`
	FirstRunTime string `json:"firstRunTime"`
	LastRunTime  string `json:"lastRunTime"`
	Interval     int    `json:"interval"`
}

// DriveSnapshotSummary mirrors the snapshot summary object returned on
// GET /v1/shared and GET /v1/systems/snapshot.
type DriveSnapshotSummary struct {
	SettingID              *string          `json:"settingId,omitempty"`
	TotalCount             int              `json:"totalCount"`
	LockedCount            int              `json:"lockedCount,omitempty"`
	MaxCount               int              `json:"maxCount"`
	DeletionCount          int              `json:"deletionCount,omitempty"`
	CoverageSize           int64            `json:"coverageSize,omitempty"`
	LastSnapshotTime       *string          `json:"lastSnapshotTime,omitempty"`
	NextSnapshotTime       *string          `json:"nextSnapshotTime,omitempty"`
	Paused                 bool             `json:"paused"`
	RestoreTriggerDisabled bool             `json:"restoreTriggerDisabled,omitempty"`
	RestoringDrive         bool             `json:"restoringDrive,omitempty"`
	Schedule               SnapshotSchedule `json:"schedule"`
}

// Drive is a UniFi Drive shared or personal drive.
//
// Fields combine the hardware-verified GET /v1/drives and GET /v1/shared
// schemas on UNAS Pro (UniFi OS 6.0.20 / Drive 4.6.4).
type Drive struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Type       string `json:"type,omitempty"`   // "shared" or "personal"
	Status     string `json:"status,omitempty"` // "active"...
	Quota      int64  `json:"quota,omitempty"`  // integer SI GB or -1 (unlimited)
	Usage      int64  `json:"usage,omitempty"`  // current usage in bytes
	UsageKnown bool   `json:"-"`                // true when wire payload explicitly carried non-null usage
	// NFSIsolated: NFS "Isolated" mode. PERMANENT on the NAS: it cannot be
	// turned off again. This client never writes it. Absent (nil) on a
	// personal drive: such a drive is never offered to NFS.
	NFSIsolated *bool       `json:"nfsIsolated,omitempty"`
	Protections Protections `json:"protections"`
	// Storage pool settings, copied from an existing shared drive on legacy
	// creation fallback (string values as returned by a real NAS).
	StoragePoolID       string                `json:"storagePoolId,omitempty"`
	DataSync            string                `json:"dataSync,omitempty"`
	RecordSize          string                `json:"recordSize,omitempty"`
	CompressionLevel    string                `json:"compressionLevel,omitempty"`
	Deduplication       string                `json:"deduplication,omitempty"`
	Members             []DriveMember         `json:"members,omitempty"`
	MembersKnown        bool                  `json:"-"`
	Groups              []DriveGroup          `json:"groups,omitempty"`
	GroupsKnown         bool                  `json:"-"`
	MemberCount         int                   `json:"memberCount,omitempty"`
	MemberCountKnown    bool                  `json:"-"`
	Role                string                `json:"role,omitempty"`
	SambaRecycleEnabled *bool                 `json:"sambaRecycleEnabled,omitempty"`
	SambaRecycleStatus  string                `json:"sambaRecycleStatus,omitempty"`
	Security            string                `json:"security,omitempty"`
	EncryptionStatus    string                `json:"encryptionStatus,omitempty"`
	EncryptionMigrating *bool                 `json:"encryptionMigrating,omitempty"`
	ACL                 *DriveACLInfo         `json:"acl,omitempty"`
	Snapshot            *DriveSnapshotSummary `json:"snapshot,omitempty"`
}

// EffectiveEncryptionStatus returns the normalized encryption status across
// both GET /v1/drives (protections.encryptionStatus) and GET /v1/shared
// (top-level encryptionStatus).
func (d Drive) EffectiveEncryptionStatus() string {
	if s := strings.TrimSpace(d.Protections.EncryptionStatus); s != "" {
		return s
	}
	return strings.TrimSpace(d.EncryptionStatus)
}

// EffectiveSecurity returns the canonical security mode ("none" or
// "encryption") consistently across GET /v1/drives (which omits security) and
// GET /v1/shared (which includes security).
func (d Drive) EffectiveSecurity() string {
	if s := strings.TrimSpace(d.Security); s != "" {
		return s
	}
	if strings.EqualFold(d.EffectiveEncryptionStatus(), "encrypted") {
		return SecurityEncryption
	}
	return SecurityNone
}

// Protections: encryption, snapshots, remote backup.
type Protections struct {
	EncryptionStatus    string `json:"encryptionStatus,omitempty"`
	SnapshotEnabled     *bool  `json:"snapshotEnabled,omitempty"`
	RemoteBackupEnabled *bool  `json:"remoteBackupEnabled,omitempty"`
}

// CreateSharedDriveOptions configures atomic Drive 4.6.4 shared drive creation
// via POST /proxy/drive/api/v1/shared.
type CreateSharedDriveOptions struct {
	Name          string
	StoragePoolID string
	// QuotaGB is an explicit SI gigabyte limit (> 0) or -1 for unlimited.
	QuotaGB int64
	// Members and Groups are applied atomically on POST /v1/shared.
	Members []DriveMember
	Groups  []DriveGroup
	// Security must be "", "none", or "encryption".
	Security string
	// EncryptionPoolPassword is required when Security == "encryption". It is
	// exchanged in-memory for a short-lived pool Bearer token and never logged,
	// stored, or returned.
	EncryptionPoolPassword string
	SambaRecycleEnabled    bool
}

// UpdateSharedDriveOptions configures guarded Drive 4.6.4 shared drive updates
// via PATCH /proxy/drive/api/v1/shared/<current.Name>. Only non-nil changed
// fields are sent. Implicit encryption transitions are not supported.
type UpdateSharedDriveOptions struct {
	Name                *string
	QuotaGB             *int64
	AllowBelowUsage     bool
	SambaRecycleEnabled *bool
	ExpectedDigest      string
}
