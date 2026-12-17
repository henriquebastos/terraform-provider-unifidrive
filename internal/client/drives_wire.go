package client

import (
	"encoding/json"
	"fmt"
	"net/http"
)

// UnmarshalJSON decodes Drive while distinguishing explicit numeric usage,
// explicit memberCount, and explicit groups arrays from omitted or null fields.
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

type drivesResponse struct {
	Drives []Drive `json:"drives"`
}

type sharedDriveWire struct {
	Drive      Drive
	RawMembers []*DriveMember
	RawGroups  []*DriveGroup
}

func (w *sharedDriveWire) UnmarshalJSON(data []byte) error {
	if err := json.Unmarshal(data, &w.Drive); err != nil {
		return err
	}
	var acl struct {
		Members []*DriveMember `json:"members"`
		Groups  []*DriveGroup  `json:"groups"`
	}
	if err := json.Unmarshal(data, &acl); err != nil {
		return err
	}
	w.RawMembers = acl.Members
	w.RawGroups = acl.Groups
	return nil
}

func normalizeDriveEncryptionFields(d *Drive) {
	if d.Protections.EncryptionStatus == "" && d.EncryptionStatus != "" {
		d.Protections.EncryptionStatus = d.EncryptionStatus
	} else if d.EncryptionStatus == "" && d.Protections.EncryptionStatus != "" {
		d.EncryptionStatus = d.Protections.EncryptionStatus
	}
}

func mergeDriveWithShared(base, shared Drive) (Drive, error) {
	if base.Type != "shared" {
		return Drive{}, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "shared_inventory_conflict",
			Path:    "/shared",
			Message: fmt.Sprintf("drive %q reported as type %q in /drives but present in /shared: read rejected", base.ID, base.Type),
		}
	}
	if shared.Type != "" && shared.Type != "shared" {
		return Drive{}, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "shared_inventory_conflict",
			Path:    "/shared",
			Message: fmt.Sprintf("drive %q reported as non-shared type %q in /shared: read rejected", shared.ID, shared.Type),
		}
	}
	if base.Name != shared.Name {
		return Drive{}, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "shared_inventory_conflict",
			Path:    "/shared",
			Message: fmt.Sprintf("drive %q has conflicting names between /drives (%q) and /shared (%q): read rejected", base.ID, base.Name, shared.Name),
		}
	}
	if base.StoragePoolID != shared.StoragePoolID {
		return Drive{}, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "shared_inventory_conflict",
			Path:    "/shared",
			Message: fmt.Sprintf("drive %q has conflicting storagePoolId between /drives (%q) and /shared (%q): read rejected", base.ID, sanitizeDiagIdent(base.StoragePoolID), sanitizeDiagIdent(shared.StoragePoolID)),
		}
	}
	out := base
	if shared.Status != "" {
		out.Status = shared.Status
	}
	if shared.Quota != 0 {
		out.Quota = shared.Quota
	}
	if shared.UsageKnown {
		out.Usage = shared.Usage
		out.UsageKnown = true
	} else if base.UsageKnown {
		out.Usage = base.Usage
		out.UsageKnown = true
	} else {
		out.Usage = 0
		out.UsageKnown = false
	}
	if shared.NFSIsolated != nil {
		v := *shared.NFSIsolated
		out.NFSIsolated = &v
	}
	if shared.SambaRecycleEnabled != nil {
		v := *shared.SambaRecycleEnabled
		out.SambaRecycleEnabled = &v
	}
	if shared.SambaRecycleStatus != "" {
		out.SambaRecycleStatus = shared.SambaRecycleStatus
	}
	if shared.Security != "" {
		out.Security = shared.Security
	}
	if shared.EncryptionStatus != "" {
		out.EncryptionStatus = shared.EncryptionStatus
		out.Protections.EncryptionStatus = shared.EncryptionStatus
	}
	if shared.EncryptionMigrating != nil {
		v := *shared.EncryptionMigrating
		out.EncryptionMigrating = &v
	}
	if shared.Snapshot != nil {
		snapCopy := *shared.Snapshot
		out.Snapshot = &snapCopy
	}
	out.Members = append([]DriveMember{}, shared.Members...)
	out.MembersKnown = true
	out.Groups = append([]DriveGroup{}, shared.Groups...)
	out.GroupsKnown = true
	normalizeDriveEncryptionFields(&out)
	return out, nil
}

// createBody: ALLOW LIST of the POST /shared body verified against Drive 4.6.4.
type createBody struct {
	Name                string        `json:"name"`
	StoragePoolID       string        `json:"storagePoolId"`
	Quota               int64         `json:"quota"`
	Members             []DriveMember `json:"members"`
	Groups              []DriveGroup  `json:"groups"`
	Security            string        `json:"security"`
	DataSync            string        `json:"dataSync,omitempty"`
	RecordSize          string        `json:"recordSize,omitempty"`
	CompressionLevel    string        `json:"compressionLevel,omitempty"`
	Deduplication       string        `json:"deduplication,omitempty"`
	SambaRecycleEnabled bool          `json:"sambaRecycleEnabled"`
	IsDuplicate         bool          `json:"isDuplicate"`
}
