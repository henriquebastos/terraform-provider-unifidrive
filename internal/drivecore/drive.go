package drivecore

import (
	"encoding/json"
	"strings"
)

const (
	SecurityNone       = "none"
	SecurityEncryption = "encryption"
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

// DriveACLInfo mirrors the acl metadata returned for a shared drive.
type DriveACLInfo struct {
	State  string `json:"state,omitempty"`  // e.g. "rbac" or "acl"
	Status string `json:"status,omitempty"` // e.g. "idle"
}

// SnapshotSchedule mirrors the schedule configuration of a shared drive's
// snapshot policy.
type SnapshotSchedule struct {
	Enable       bool   `json:"enable"`
	Weekdays     string `json:"weekdays"`
	Monthdays    string `json:"monthdays"`
	FirstRunTime string `json:"firstRunTime"`
	LastRunTime  string `json:"lastRunTime"`
	Interval     int    `json:"interval"`
}

// DriveSnapshotSummary mirrors the snapshot summary metadata attached to a
// shared drive.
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

// Protections holds encryption, snapshot, and remote-backup flags on a drive.
type Protections struct {
	EncryptionStatus    string `json:"encryptionStatus,omitempty"`
	SnapshotEnabled     *bool  `json:"snapshotEnabled,omitempty"`
	RemoteBackupEnabled *bool  `json:"remoteBackupEnabled,omitempty"`
}

// Drive is the normalized domain model for a UniFi Drive shared or personal
// drive, preserving explicit *Known flags to distinguish omitted/null fields
// from explicit zero values or empty arrays.
type Drive struct {
	ID                  string                `json:"id"`
	Name                string                `json:"name"`
	Type                string                `json:"type,omitempty"`
	Status              string                `json:"status,omitempty"`
	Quota               int64                 `json:"quota,omitempty"`
	Usage               int64                 `json:"usage,omitempty"`
	UsageKnown          bool                  `json:"-"`
	NFSIsolated         *bool                 `json:"nfsIsolated,omitempty"`
	Protections         Protections           `json:"protections"`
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

// UnmarshalJSON decodes Drive while distinguishing explicit numeric usage,
// explicit memberCount, and explicit members/groups arrays from omitted or
// null fields.
func (d *Drive) UnmarshalJSON(data []byte) error {
	type driveAlias Drive
	var raw struct {
		driveAlias
		Usage       *int64        `json:"usage"`
		MemberCount *int          `json:"memberCount"`
		Members     []DriveMember `json:"members"`
		Groups      []DriveGroup  `json:"groups"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*d = Drive(raw.driveAlias)
	if raw.Usage != nil {
		d.Usage = *raw.Usage
		d.UsageKnown = true
	} else {
		d.Usage = 0
		d.UsageKnown = false
	}
	if raw.MemberCount != nil {
		d.MemberCount = *raw.MemberCount
		d.MemberCountKnown = true
	} else {
		d.MemberCount = 0
		d.MemberCountKnown = false
	}
	if raw.Members != nil {
		d.Members = raw.Members
		d.MembersKnown = true
	} else {
		d.Members = nil
		d.MembersKnown = false
	}
	if raw.Groups != nil {
		d.Groups = raw.Groups
		d.GroupsKnown = true
	} else {
		d.Groups = nil
		d.GroupsKnown = false
	}
	return nil
}

// EffectiveEncryptionStatus returns the normalized encryption status across
// both protections.encryptionStatus and top-level encryptionStatus.
func (d Drive) EffectiveEncryptionStatus() string {
	if s := strings.TrimSpace(d.Protections.EncryptionStatus); s != "" {
		return s
	}
	return strings.TrimSpace(d.EncryptionStatus)
}

// EffectiveSecurity returns the canonical security mode ("none" or
// "encryption") consistently across drive payloads that omit security.
func (d Drive) EffectiveSecurity() string {
	if s := strings.TrimSpace(d.Security); s != "" {
		return s
	}
	if strings.EqualFold(d.EffectiveEncryptionStatus(), "encrypted") {
		return SecurityEncryption
	}
	return SecurityNone
}

// IsEncrypted reports whether the drive is encrypted according to either
// EffectiveEncryptionStatus or EffectiveSecurity.
func (d Drive) IsEncrypted() bool {
	return strings.EqualFold(d.EffectiveEncryptionStatus(), "encrypted") || d.EffectiveSecurity() == SecurityEncryption
}

// NormalizeDriveEncryptionFields mirrors encryption status between top-level
// EncryptionStatus and Protections.EncryptionStatus when only one is populated.
func NormalizeDriveEncryptionFields(d *Drive) {
	if d == nil {
		return
	}
	if d.Protections.EncryptionStatus == "" && d.EncryptionStatus != "" {
		d.Protections.EncryptionStatus = d.EncryptionStatus
	} else if d.EncryptionStatus == "" && d.Protections.EncryptionStatus != "" {
		d.EncryptionStatus = d.Protections.EncryptionStatus
	}
}
