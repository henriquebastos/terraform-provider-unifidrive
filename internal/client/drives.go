package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"
)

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

type drivesResponse struct {
	Drives []Drive `json:"drives"`
}

// ListDrives returns every drive, including those in NFS isolated mode.
// Same request as the web UI: GET /drives?expand=...&includeNFSIsolated=true.
// A real NAS answers {"drives":[...]} WITHOUT the {err,type,data} envelope.
func (c *Client) ListDrives(ctx context.Context) ([]Drive, error) {
	q := url.Values{}
	q.Set("expand", "*,groups")
	q.Set("includeNFSIsolated", "true")
	var r drivesResponse
	if err := c.call(ctx, http.MethodGet, "/drives?"+q.Encode(), nil, &r); err != nil {
		return nil, err
	}
	// Missing or null: a failed read, never "no drives at all".
	if r.Drives == nil {
		return nil, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "read",
			Message: "response without drives: read rejected",
			Path:    "/drives",
		}
	}
	seenIDs := make(map[string]bool, len(r.Drives))
	for i := range r.Drives {
		d := &r.Drives[i]
		if strings.TrimSpace(d.ID) == "" || strings.TrimSpace(d.ID) != d.ID {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_inventory",
				Message: "drive inventory entry has empty or whitespace-padded id: read rejected",
				Path:    "/drives",
			}
		}
		if seenIDs[d.ID] {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_inventory",
				Message: fmt.Sprintf("duplicate drive id %q in inventory: read rejected", d.ID),
				Path:    "/drives",
			}
		}
		if d.Usage < 0 {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_inventory",
				Message: fmt.Sprintf("drive %q reported negative usage %d: read rejected", d.ID, d.Usage),
				Path:    "/drives",
			}
		}
		seenIDs[d.ID] = true
		normalizeDriveEncryptionFields(d)
	}
	return r.Drives, nil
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

// ListSharedDrives returns all shared drives from GET /proxy/drive/api/v1/shared
// (enveloped collection {data:[...]}), carrying Drive 4.6.4 rich fields
// (members, groups, quota, usage, sambaRecycleEnabled, security, snapshot,
// encryptionStatus, encryptionMigrating, nfsIsolated, storagePoolId).
//
// Authoritative /shared reads fail closed with KindContractDrift if members or
// groups arrays are missing/null, contain null entries, duplicate principal IDs,
// or invalid RBAC roles.
func (c *Client) ListSharedDrives(ctx context.Context) ([]Drive, error) {
	var raw []*sharedDriveWire
	if err := c.callV1(ctx, http.MethodGet, "/shared", nil, &raw); err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_shared_inventory",
			Message: "response without shared drives: read rejected",
			Path:    "/shared",
		}
	}
	out := make([]Drive, 0, len(raw))
	seenIDs := make(map[string]bool, len(raw))
	for _, wp := range raw {
		if wp == nil {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_shared_inventory",
				Message: "shared drive inventory contains null entry: read rejected",
				Path:    "/shared",
			}
		}
		d := wp.Drive
		if strings.TrimSpace(d.ID) == "" || strings.TrimSpace(d.ID) != d.ID {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_shared_inventory",
				Message: "shared drive entry has empty or whitespace-padded id: read rejected",
				Path:    "/shared",
			}
		}
		if seenIDs[d.ID] {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_shared_inventory",
				Message: fmt.Sprintf("duplicate shared drive id %q in inventory: read rejected", d.ID),
				Path:    "/shared",
			}
		}
		if d.UsageKnown && d.Usage < 0 {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_shared_inventory",
				Message: fmt.Sprintf("shared drive %q reported negative usage %d: read rejected", d.ID, d.Usage),
				Path:    "/shared",
			}
		}
		if wp.RawMembers == nil {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_shared_inventory",
				Message: fmt.Sprintf("shared drive %q missing explicit members array: read rejected", d.ID),
				Path:    "/shared",
			}
		}
		if wp.RawGroups == nil {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_shared_inventory",
				Message: fmt.Sprintf("shared drive %q missing explicit groups array: read rejected", d.ID),
				Path:    "/shared",
			}
		}
		members := make([]DriveMember, 0, len(wp.RawMembers))
		seenMembers := make(map[string]bool, len(wp.RawMembers))
		for _, mp := range wp.RawMembers {
			if mp == nil || strings.TrimSpace(mp.ID) == "" || strings.TrimSpace(mp.ID) != mp.ID {
				return nil, &Error{
					Kind:    KindContractDrift,
					Status:  http.StatusOK,
					Code:    "invalid_shared_inventory",
					Message: fmt.Sprintf("shared drive %q contains null, empty, or whitespace-padded member entry: read rejected", d.ID),
					Path:    "/shared",
				}
			}
			if seenMembers[mp.ID] {
				return nil, &Error{
					Kind:    KindContractDrift,
					Status:  http.StatusOK,
					Code:    "invalid_shared_inventory",
					Message: fmt.Sprintf("shared drive %q contains duplicate member id %q: read rejected", d.ID, sanitizeDiagIdent(mp.ID)),
					Path:    "/shared",
				}
			}
			if err := ValidateDriveRole(mp.Role); err != nil {
				return nil, &Error{
					Kind:    KindContractDrift,
					Status:  http.StatusOK,
					Code:    "invalid_shared_inventory",
					Message: fmt.Sprintf("shared drive %q contains member with invalid role %q: read rejected", d.ID, sanitizeDiagIdent(mp.Role)),
					Path:    "/shared",
				}
			}
			seenMembers[mp.ID] = true
			members = append(members, *mp)
		}
		groups := make([]DriveGroup, 0, len(wp.RawGroups))
		seenGroups := make(map[string]bool, len(wp.RawGroups))
		for _, gp := range wp.RawGroups {
			if gp == nil || strings.TrimSpace(gp.ID) == "" || strings.TrimSpace(gp.ID) != gp.ID {
				return nil, &Error{
					Kind:    KindContractDrift,
					Status:  http.StatusOK,
					Code:    "invalid_shared_inventory",
					Message: fmt.Sprintf("shared drive %q contains null, empty, or whitespace-padded group entry: read rejected", d.ID),
					Path:    "/shared",
				}
			}
			if seenGroups[gp.ID] {
				return nil, &Error{
					Kind:    KindContractDrift,
					Status:  http.StatusOK,
					Code:    "invalid_shared_inventory",
					Message: fmt.Sprintf("shared drive %q contains duplicate group id %q: read rejected", d.ID, sanitizeDiagIdent(gp.ID)),
					Path:    "/shared",
				}
			}
			if err := ValidateDriveRole(gp.Role); err != nil {
				return nil, &Error{
					Kind:    KindContractDrift,
					Status:  http.StatusOK,
					Code:    "invalid_shared_inventory",
					Message: fmt.Sprintf("shared drive %q contains group with invalid role %q: read rejected", d.ID, sanitizeDiagIdent(gp.Role)),
					Path:    "/shared",
				}
			}
			seenGroups[gp.ID] = true
			groups = append(groups, *gp)
		}
		if d.Type == "" {
			d.Type = "shared"
		} else if d.Type != "shared" {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_shared_inventory",
				Message: fmt.Sprintf("drive %q in /shared reported non-shared type %q: read rejected", d.ID, d.Type),
				Path:    "/shared",
			}
		}
		d.Members = members
		d.MembersKnown = true
		d.Groups = groups
		d.GroupsKnown = true
		normalizeDriveEncryptionFields(&d)
		if d.Protections.SnapshotEnabled == nil && d.Snapshot != nil {
			enabled := d.Snapshot.SettingID != nil || d.Snapshot.MaxCount > 0 || d.Snapshot.Schedule.Enable
			d.Protections.SnapshotEnabled = &enabled
		}
		seenIDs[d.ID] = true
		out = append(out, d)
	}
	return out, nil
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

// ListEnrichedDrives combines GET /v1/drives with GET /v1/shared while
// enforcing bidirectional inventory consistency (type, name, storagePoolId,
// and exact shared drive ID set) whenever /v1/shared is available.
//
// Only a confirmed route-absent response (HTTP 404/405) on /v1/shared falls
// back to returning the /v1/drives inventory alone with sharedAvailable=false.
// Any other error or inventory discrepancy fails closed.
func (c *Client) ListEnrichedDrives(ctx context.Context) ([]Drive, bool, error) {
	allDrives, err := c.ListDrives(ctx)
	if err != nil {
		return nil, false, err
	}
	sharedDrives, sharedErr := c.ListSharedDrives(ctx)
	if sharedErr != nil {
		if IsMissingRouteError(sharedErr, "/shared", apiV1Prefix+"/shared") {
			return allDrives, false, nil
		}
		return nil, false, sharedErr
	}

	sharedByID := make(map[string]Drive, len(sharedDrives))
	for _, sd := range sharedDrives {
		sharedByID[sd.ID] = sd
	}

	out := make([]Drive, 0, len(allDrives))
	seenShared := make(map[string]bool, len(sharedDrives))
	for _, d := range allDrives {
		sd, inShared := sharedByID[d.ID]
		if inShared {
			merged, mergeErr := mergeDriveWithShared(d, sd)
			if mergeErr != nil {
				return nil, false, mergeErr
			}
			seenShared[d.ID] = true
			out = append(out, merged)
			continue
		}
		if d.Type == "shared" {
			return nil, false, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "shared_inventory_mismatch",
				Path:    "/shared",
				Message: fmt.Sprintf("shared drive %q present in /drives but missing from /shared inventory", d.ID),
			}
		}
		out = append(out, d)
	}
	for _, sd := range sharedDrives {
		if !seenShared[sd.ID] {
			return nil, false, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "shared_inventory_mismatch",
				Path:    "/shared",
				Message: fmt.Sprintf("shared drive %q present in /shared but missing from /drives inventory", sd.ID),
			}
		}
	}
	return out, true, nil
}

// SharedDriveByID returns the enriched shared drive matching id by combining
// GET /v1/drives and GET /v1/shared.
func (c *Client) SharedDriveByID(ctx context.Context, id string) (Drive, error) {
	return c.LookupSharedDriveByID(ctx, id, "")
}

// LookupSharedDriveByID combines GET /v1/drives and GET /v1/shared for a
// single shared drive ID. If absent and expectedName matches another drive
// case-insensitively, returns KindIdentityMismatch with ConflictingID.
func (c *Client) LookupSharedDriveByID(ctx context.Context, id, expectedName string) (Drive, error) {
	d, _, err := c.lookupSharedDriveWithInventory(ctx, id, expectedName)
	return d, err
}

func (c *Client) lookupSharedDriveWithInventory(ctx context.Context, id, expectedName string) (Drive, []Drive, error) {
	allDrives, err := c.ListDrives(ctx)
	if err != nil {
		return Drive{}, nil, err
	}
	sharedDrives, err := c.ListSharedDrives(ctx)
	if err != nil {
		return Drive{}, nil, err
	}

	var fromAll *Drive
	for i := range allDrives {
		if allDrives[i].ID == id {
			fromAll = &allDrives[i]
			break
		}
	}
	var fromShared *Drive
	for i := range sharedDrives {
		if sharedDrives[i].ID == id {
			fromShared = &sharedDrives[i]
			break
		}
	}

	if fromAll != nil && fromAll.Type != "shared" && fromShared == nil {
		return Drive{}, allDrives, &Error{
			Kind:    KindUnsupported,
			Code:    "not_shared",
			Path:    "/shared",
			Message: fmt.Sprintf("%s is not a shared drive (type %q)", id, fromAll.Type),
		}
	}
	if fromAll != nil && fromShared != nil {
		merged, mergeErr := mergeDriveWithShared(*fromAll, *fromShared)
		if mergeErr != nil {
			return Drive{}, allDrives, mergeErr
		}
		return merged, allDrives, nil
	}
	if fromShared != nil {
		return Drive{}, allDrives, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "shared_inventory_mismatch",
			Path:    "/shared",
			Message: fmt.Sprintf("shared drive %q present in /shared but missing from /drives inventory", id),
		}
	}
	if fromAll != nil {
		return Drive{}, allDrives, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "shared_inventory_mismatch",
			Path:    "/shared",
			Message: fmt.Sprintf("shared drive %q present in /drives but missing from /shared inventory", id),
		}
	}

	if expectedName != "" {
		for _, other := range allDrives {
			if strings.EqualFold(other.Name, expectedName) {
				return Drive{}, allDrives, &Error{
					Kind:          KindIdentityMismatch,
					Code:          "identity_mismatch",
					Path:          "/shared",
					ConflictingID: other.ID,
					Message:       fmt.Sprintf("drive id %q not found, but another drive named %q exists with id %q", id, other.Name, other.ID),
					Detail:        fmt.Sprintf("Remove the stale state entry (`tofu state rm` or a `removed` block) or import drive %q.", other.ID),
				}
			}
		}
		for _, other := range sharedDrives {
			if strings.EqualFold(other.Name, expectedName) {
				return Drive{}, allDrives, &Error{
					Kind:          KindIdentityMismatch,
					Code:          "identity_mismatch",
					Path:          "/shared",
					ConflictingID: other.ID,
					Message:       fmt.Sprintf("drive id %q not found, but another drive named %q exists with id %q", id, other.Name, other.ID),
					Detail:        fmt.Sprintf("Remove the stale state entry (`tofu state rm` or a `removed` block) or import drive %q.", other.ID),
				}
			}
		}
	}

	return Drive{}, allDrives, &Error{
		Kind:    KindNotFound,
		Code:    "not_found",
		Path:    "/shared",
		Message: fmt.Sprintf("shared drive id %q not found", id),
		Cause:   ErrDriveNotFound,
	}
}

// GetBlacklist fetches the list of OS/service-reserved share names from
// GET /proxy/drive/api/v1/blacklist. Hardware verification on UNAS Pro
// (UniFi OS 6.0.20 / Drive 4.6.4) confirmed this route succeeds under both
// API key and local session authentication. Rejects missing/null data or any
// null/blank entry with KindContractDrift.
func (c *Client) GetBlacklist(ctx context.Context) ([]string, error) {
	var rawNames []*string
	if err := c.callV1AllowAPIKey(ctx, http.MethodGet, "/blacklist", nil, &rawNames); err != nil {
		return nil, err
	}
	if rawNames == nil {
		return nil, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_blacklist",
			Message: "response without blacklist entries: read rejected",
			Path:    "/blacklist",
		}
	}
	names := make([]string, 0, len(rawNames))
	for _, entry := range rawNames {
		if entry == nil || strings.TrimSpace(*entry) == "" {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_blacklist",
				Message: "blacklist contains null or blank entry: read rejected",
				Path:    "/blacklist",
			}
		}
		names = append(names, *entry)
	}
	return names, nil
}

// DriveByName returns the drive with this name, or an error if there is
// none or more than one.
func (c *Client) DriveByName(ctx context.Context, name string) (Drive, error) {
	ds, err := c.ListDrives(ctx)
	if err != nil {
		return Drive{}, err
	}
	var found []Drive
	for _, d := range ds {
		if d.Name == name {
			found = append(found, d)
		}
	}
	switch len(found) {
	case 0:
		return Drive{}, &Error{
			Kind:    KindNotFound,
			Code:    "not_found",
			Message: fmt.Sprintf("no drive named %q", name),
			Path:    "/drives",
			Cause:   ErrDriveNotFound,
		}
	case 1:
		return found[0], nil
	default:
		return Drive{}, &Error{
			Kind:    KindConflict,
			Code:    "ambiguous_name",
			Message: fmt.Sprintf("%d drives named %q", len(found), name),
			Path:    "/drives",
		}
	}
}

// DriveByID returns the drive with this id, or a *Error with KindNotFound
// (matching ErrDriveNotFound via errors.Is).
func (c *Client) DriveByID(ctx context.Context, id string) (Drive, error) {
	return c.LookupDriveByID(ctx, id, "")
}

// LookupDriveByID looks up a drive by ID in a fresh NAS inventory. If id is
// absent and expectedName is non-empty and matches another drive
// case-insensitively, it returns *Error{Kind: KindIdentityMismatch,
// ConflictingID: other.ID} so callers can distinguish replacement from simple
// disappearance. Otherwise it returns *Error{Kind: KindNotFound} wrapping
// ErrDriveNotFound.
func (c *Client) LookupDriveByID(ctx context.Context, id, expectedName string) (Drive, error) {
	ds, err := c.ListDrives(ctx)
	if err != nil {
		return Drive{}, err
	}
	for _, d := range ds {
		if d.ID == id {
			return d, nil
		}
	}
	if expectedName != "" {
		for _, other := range ds {
			if strings.EqualFold(other.Name, expectedName) {
				return Drive{}, &Error{
					Kind:          KindIdentityMismatch,
					Code:          "identity_mismatch",
					Path:          "/drives",
					ConflictingID: other.ID,
					Message:       fmt.Sprintf("drive id %q not found, but another drive named %q exists with id %q", id, other.Name, other.ID),
					Detail:        fmt.Sprintf("Remove the stale state entry (`tofu state rm` or a `removed` block) or import drive %q.", other.ID),
				}
			}
		}
	}
	return Drive{}, &Error{
		Kind:    KindNotFound,
		Code:    "not_found",
		Path:    "/drives",
		Message: fmt.Sprintf("drive id %q not found", id),
		Cause:   ErrDriveNotFound,
	}
}

// Name rules of the Drive web UI (the NAS itself answers HTTP 400 to a name
// with a hyphen; the UI forbids it up front):
//   - forbidden characters: PTN_INVALID_CHARS = [`~!@#$%^&*()\-=+[{\]}\\|;:'",<>\/?\s]
//   - no leading dot, no "..", at most 63 bytes (MAX_LEN);
//   - not a reserved name (GET /api/v1/blacklist, compared in lower case).
const (
	forbiddenChars = "`~!@#$%^&*()-=+[{]}\\|;:'\",<>/?"
	maxNameLen     = 63
)

// reservedNames: system user and group names returned by GET /api/v1/blacklist.
var reservedNames = map[string]bool{
	"_apt":                    true,
	"_chrony":                 true,
	"_dnscrypt-proxy":         true,
	"_lldpd":                  true,
	"_rpc":                    true,
	"_ssh":                    true,
	"adm":                     true,
	"apollo":                  true,
	"audio":                   true,
	"audit":                   true,
	"audit-shipper":           true,
	"avahi":                   true,
	"backup":                  true,
	"bin":                     true,
	"bluetooth":               true,
	"cdrom":                   true,
	"clock":                   true,
	"crontab":                 true,
	"daemon":                  true,
	"debian-inadyn":           true,
	"debian-snmp":             true,
	"dialout":                 true,
	"dip":                     true,
	"disk":                    true,
	"dnsmasq":                 true,
	"ds":                      true,
	"epmd":                    true,
	"fabric-agent":            true,
	"fax":                     true,
	"floppy":                  true,
	"freerad":                 true,
	"freeswitch":              true,
	"frr":                     true,
	"frrvty":                  true,
	"games":                   true,
	"global":                  true,
	"home":                    true,
	"homes":                   true,
	"i2c":                     true,
	"input":                   true,
	"iperf3":                  true,
	"irc":                     true,
	"kmem":                    true,
	"kvm":                     true,
	"list":                    true,
	"lp":                      true,
	"mail":                    true,
	"man":                     true,
	"messagebus":              true,
	"mongodb":                 true,
	"mosquitto":               true, //nolint:misspell // System user name of the MQTT broker.
	"ms":                      true,
	"netdev":                  true,
	"news":                    true,
	"nginx":                   true,
	"nobody":                  true,
	"nogroup":                 true,
	"ntp":                     true,
	"openvpn":                 true,
	"operator":                true,
	"personal-drive":          true,
	"plugdev":                 true,
	"postgres":                true,
	"printers":                true,
	"proxy":                   true,
	"rabbitmq":                true,
	"rdma":                    true,
	"render":                  true,
	"root":                    true,
	"sambashare":              true,
	"sasl":                    true,
	"sgx":                     true,
	"shadow":                  true,
	"src":                     true,
	"ssh":                     true,
	"sshd":                    true,
	"ssl-cert":                true,
	"staff":                   true,
	"statd":                   true,
	"strongswan":              true,
	"stunnel4":                true,
	"sudo":                    true,
	"sync":                    true,
	"sys":                     true,
	"systemd-bus-proxy":       true,
	"systemd-coredump":        true,
	"systemd-journal":         true,
	"systemd-network":         true,
	"systemd-oom":             true,
	"systemd-resolve":         true,
	"systemd-timesync":        true,
	"tape":                    true,
	"tcpdump":                 true,
	"tty":                     true,
	"ucs-agent":               true,
	"ucs-update":              true,
	"ui":                      true,
	"uid":                     true,
	"ulog":                    true,
	"ulp-go":                  true,
	"unifi":                   true,
	"unifi-access":            true,
	"unifi-base":              true,
	"unifi-connect":           true,
	"unifi-core":              true,
	"unifi-credential-server": true,
	"unifi-directory":         true,
	"unifi-drive":             true,
	"unifi-drive-admin":       true,
	"unifi-drive-backup":      true,
	"unifi-drive-nfs":         true,
	"unifi-drive-no-policy":   true,
	"unifi-drive-no-samba":    true,
	"unifi-drive-rsync":       true,
	"unifi-drive-samba-admin": true,
	"unifi-drive-ssh":         true,
	"unifi-homekit":           true,
	"unifi-innerspace":        true,
	"unifi-protect":           true,
	"unifi-protect-ai":        true,
	"unifi-streaming":         true,
	"unifi-talk":              true,
	"unifi-user-assets":       true,
	"uos-go":                  true,
	"users":                   true,
	"utmp":                    true,
	"uucp":                    true,
	"uuidd":                   true,
	"video":                   true,
	"voice":                   true,
	"winbindd_priv":           true,
	"www-data":                true,
}

// ValidateSharedDriveName applies the name rules of the Drive web UI, plus:
// no control character (the name ends up in a URL path,
// PATCH /shared/<name>, and in the NFS export path).
func ValidateSharedDriveName(name string) error {
	invalid := func(why string) error {
		return fmt.Errorf("unifidrive: invalid shared drive name %q: %s", name, why)
	}
	switch {
	case strings.TrimSpace(name) == "":
		return invalid("empty")
	case strings.HasPrefix(name, "."):
		return invalid("starts with a dot")
	case strings.Contains(name, ".."):
		return invalid(`contains ".."`)
	case len(name) > maxNameLen:
		return invalid(fmt.Sprintf("longer than %d bytes", maxNameLen))
	case strings.IndexFunc(name, unicode.IsSpace) >= 0:
		return invalid("contains a space")
	case strings.IndexFunc(name, unicode.IsControl) >= 0:
		return invalid("contains a control character")
	case strings.ContainsAny(name, forbiddenChars):
		i := strings.IndexAny(name, forbiddenChars)
		return invalid(fmt.Sprintf("character %q forbidden by Drive (letters, digits, _ and . only are recommended)", name[i]))
	case reservedNames[strings.ToLower(name)]:
		return invalid("name reserved by the NAS operating system")
	}
	return nil
}

// isSafeRenamePathSegment verifies that a drive's current name can safely be
// addressed as a single path segment in PATCH /shared/<current.Name>. Spaces
// are preserved (pre-existing NAS drives may contain spaces such as "My Docs").
func isSafeRenamePathSegment(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, `/\`) {
		return false
	}
	if strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return false
	}
	return true
}

// RenameSharedDrive renames a shared drive without a digest precondition.
//
// Route used by the web UI: PATCH /api/v1/shared/<current name>
// {"name":"<new name>"}. The drive is addressed by its NAME, so it is read
// again by id right before, and the rename is rejected if it is not a shared
// drive or if the new name already exists.
//
// Warning: the NFS export path (/var/nfs/shared/<Name>) changes with the name.
func (c *Client) RenameSharedDrive(ctx context.Context, id, newName string) error {
	return c.RenameSharedDriveWithOptions(ctx, id, newName, "")
}

// RenameSharedDriveWithOptions renames a shared drive under a per-drive lock.
// When expectedDigest is non-empty, it verifies DriveDigest(current) before
// sending the PATCH and aborts with KindPreconditionFailed if the drive drifted
// on the NAS. If the PATCH fails with a confirmed pre-execution auth rejection
// (401 or 403 ErrCSRF), it refreshes the session and re-runs the full guarded
// read + digest/safety check + write under the drive lock. After PATCH
// succeeds, it re-reads the NAS inventory to confirm the rename converged.
func (c *Client) RenameSharedDriveWithOptions(ctx context.Context, id, newName, expectedDigest string) error {
	if err := ValidateSharedDriveName(newName); err != nil {
		return err
	}
	mu := c.driveMu(id)
	mu.Lock()
	defer mu.Unlock()

	const maxGuardedAuthAttempts = 4
	for attempt := 0; attempt < maxGuardedAuthAttempts; attempt++ {
		ds, err := c.ListDrives(ctx)
		if err != nil {
			return err
		}
		var current *Drive
		for i := range ds {
			if ds[i].ID == id {
				current = &ds[i]
				break
			}
		}
		if current == nil {
			return &Error{
				Kind:    KindNotFound,
				Code:    "not_found",
				Path:    "/drives",
				Message: fmt.Sprintf("drive id %q not found", id),
				Cause:   ErrDriveNotFound,
			}
		}
		if expectedDigest != "" {
			actual := DriveDigest(*current)
			if actual != expectedDigest {
				return &Error{
					Kind:    KindPreconditionFailed,
					Code:    "precondition_failed",
					Path:    "/shared/" + url.PathEscape(current.Name),
					Message: fmt.Sprintf("drive %q (%s) changed on the NAS since plan (expected digest %s, got %s)", current.Name, id, expectedDigest, actual),
					Detail:  "Re-run plan to refresh state before applying.",
				}
			}
		}
		if current.Type != "shared" {
			return &Error{
				Kind:    KindUnsupported,
				Code:    "not_shared",
				Path:    "/shared",
				Message: fmt.Sprintf("%s is not a shared drive (type %q): rename rejected", id, current.Type),
			}
		}
		if current.Name == newName {
			return nil
		}
		if !isSafeRenamePathSegment(current.Name) {
			return &Error{
				Kind:    KindContractDrift,
				Code:    "unsafe_drive_name",
				Path:    "/shared",
				Message: fmt.Sprintf("drive %s has unsafe current name %q for path-addressed rename", id, current.Name),
			}
		}
		for _, d := range ds {
			if d.ID != id && d.Type == "shared" && strings.EqualFold(d.Name, current.Name) {
				return &Error{
					Kind:          KindConflict,
					Code:          "ambiguous_current_name",
					Path:          "/shared",
					ConflictingID: d.ID,
					Message:       fmt.Sprintf("cannot safely rename drive %s: another shared drive (%s) also has name %q", id, d.ID, d.Name),
				}
			}
			if d.ID != id && strings.EqualFold(d.Name, newName) {
				return &Error{
					Kind:          KindConflict,
					Code:          "already_exists",
					Path:          "/shared",
					ConflictingID: d.ID,
					Message:       fmt.Sprintf("a drive named %q already exists", d.Name),
				}
			}
		}

		seenGen := c.currentSessionGen()
		if blErr := c.checkLiveBlacklist(ctx, newName, "/shared"); blErr != nil {
			if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(blErr) {
				if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
					return loginErr
				}
				continue
			}
			return blErr
		}

		patchPath := "/shared/" + url.PathEscape(current.Name)
		if err := c.call(ctx, http.MethodPatch, patchPath, map[string]string{"name": newName}, nil); err != nil {
			if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(err) {
				if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
					return loginErr
				}
				continue
			}
			return err
		}

		// Confirm the rename converged on the NAS.
		after, err := c.ListDrives(ctx)
		if err != nil {
			return &Error{
				Kind:    KindAmbiguousWrite,
				Code:    "rename_readback_failed",
				Path:    patchPath,
				Message: fmt.Sprintf("rename of drive %s to %q sent, but confirming the new name failed", id, newName),
				Cause:   err,
			}
		}
		for _, d := range after {
			if d.ID == id {
				if d.Name == newName {
					return nil
				}
				return &Error{
					Kind:    KindContractDrift,
					Code:    "rename_not_converged",
					Path:    patchPath,
					Message: fmt.Sprintf("rename of drive %s to %q did not converge (observed name %q)", id, newName, d.Name),
				}
			}
		}
		return &Error{
			Kind:    KindContractDrift,
			Code:    "rename_not_converged",
			Path:    patchPath,
			Message: fmt.Sprintf("drive %s disappeared after rename to %q", id, newName),
		}
	}
	return nil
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

// PlanCreateSharedDrive checks that a shared drive can be created, without
// writing anything, using existing shared drives to discover storage pools.
// Prefer PlanCreateSharedDriveWithPools when storage inventory from
// GET /proxy/drive/api/v2/storage is available.
func PlanCreateSharedDrive(ds []Drive, name, pool string) (string, Drive, error) {
	return PlanCreateSharedDriveWithPools(ds, nil, name, pool)
}

// PlanCreateSharedDriveWithPools checks that a shared drive can be created,
// without writing anything, and returns the chosen storage pool and an optional
// legacy template drive.
//
// When pools is non-nil (an authoritative storage inventory from
// GET /proxy/drive/api/v2/storage, even if empty), pool resolution uses that
// inventory directly (supporting creation of the first shared drive on a NAS
// with zero existing shared drives), requires the chosen pool to be
// operational, and returns an empty template Drive so POST /shared omits
// template-copied storage options unless explicitly provided.
//
// When pools is nil (legacy mocks or older firmware where GET /v2/storage is
// absent), it falls back to discovering pools from existing shared drives in ds.
func PlanCreateSharedDriveWithPools(ds []Drive, pools []StoragePool, name, pool string) (string, Drive, error) {
	if err := ValidateSharedDriveName(name); err != nil {
		return "", Drive{}, err
	}
	drivePools := map[string]Drive{}
	var order []string
	for _, d := range ds {
		if strings.EqualFold(d.Name, name) {
			return "", Drive{}, &Error{
				Kind:          KindConflict,
				Code:          "already_exists",
				Path:          "/shared",
				ConflictingID: d.ID,
				Message:       fmt.Sprintf("a drive named %q already exists (id %s): import it instead of creating it", d.Name, d.ID),
			}
		}
		if d.Type == "shared" && d.StoragePoolID != "" {
			if _, seen := drivePools[d.StoragePoolID]; !seen {
				drivePools[d.StoragePoolID] = d
				order = append(order, d.StoragePoolID)
			}
		}
	}

	if pools != nil {
		if len(pools) == 0 {
			if pool == "" {
				return "", Drive{}, fmt.Errorf("unifidrive: no storage pools found in storage inventory")
			}
			return "", Drive{}, fmt.Errorf("unifidrive: storage pool %q not found in storage inventory: unknown pool", sanitizeDiagIdent(pool))
		}
		byID := make(map[string]StoragePool, len(pools))
		var operationalIDs []string
		var allIDs []string
		for _, p := range pools {
			if strings.TrimSpace(p.ID) == "" {
				continue
			}
			if _, seen := byID[p.ID]; seen {
				continue
			}
			byID[p.ID] = p
			allIDs = append(allIDs, sanitizeDiagIdent(p.ID))
			if p.IsOperational() {
				operationalIDs = append(operationalIDs, p.ID)
			}
		}
		if pool == "" {
			switch len(operationalIDs) {
			case 1:
				return operationalIDs[0], Drive{}, nil
			case 0:
				return "", Drive{}, fmt.Errorf("unifidrive: no operational storage pool found among [%s]: check pool health", strings.Join(allIDs, ", "))
			default:
				sanitizedOp := make([]string, len(operationalIDs))
				for i, id := range operationalIDs {
					sanitizedOp[i] = sanitizeDiagIdent(id)
				}
				return "", Drive{}, fmt.Errorf("unifidrive: %d operational storage pools found (%s): set storage_pool_id", len(operationalIDs), strings.Join(sanitizedOp, ", "))
			}
		}
		selected, ok := byID[pool]
		if !ok {
			return "", Drive{}, fmt.Errorf("unifidrive: storage pool %q not found in storage inventory: unknown pool", sanitizeDiagIdent(pool))
		}
		if !selected.IsOperational() {
			return "", Drive{}, &Error{
				Kind:    KindPreconditionFailed,
				Code:    "pool_not_operational",
				Path:    "/shared",
				Message: fmt.Sprintf("storage pool %q is not operational (status %q): cannot create shared drive on a non-operational pool", sanitizeDiagIdent(pool), sanitizeDiagIdent(selected.Status)),
			}
		}
		return pool, Drive{}, nil
	}

	if pool == "" {
		if len(order) != 1 {
			sanitizedOrder := make([]string, len(order))
			for i, id := range order {
				sanitizedOrder[i] = sanitizeDiagIdent(id)
			}
			return "", Drive{}, fmt.Errorf("unifidrive: %d storage pools found (%s): set storage_pool_id", len(order), strings.Join(sanitizedOrder, ", "))
		}
		pool = order[0]
	}
	template, ok := drivePools[pool]
	if !ok {
		return "", Drive{}, fmt.Errorf("unifidrive: no shared drive on pool %q: unknown pool", sanitizeDiagIdent(pool))
	}
	return pool, template, nil
}

// IsMissingRouteError reports whether err is a confirmed route-absent response
// (HTTP 404 with KindNotFound or HTTP 405 with KindUnsupported) originating
// specifically from one of allowedPaths. Mid-body read errors (KindUnavailable),
// oversized/malformed responses (KindContractDrift), 5xx, auth failures, and
// errors from other paths (such as /api/auth/login) always return false.
func IsMissingRouteError(err error, allowedPaths ...string) bool {
	if err == nil {
		return false
	}
	var ce *Error
	if !errors.As(err, &ce) {
		return false
	}
	validMissing := (ce.Status == http.StatusNotFound && ce.Kind == KindNotFound) ||
		(ce.Status == http.StatusMethodNotAllowed && ce.Kind == KindUnsupported)
	if !validMissing {
		return false
	}
	for _, p := range allowedPaths {
		if ce.Path == p {
			return true
		}
	}
	return false
}

// isMissingStorageRouteError reports whether err is a confirmed route-absent
// response (HTTP 404 or 405) originating specifically from the v2/storage
// endpoint. Login errors, mid-body read failures, oversized responses, 5xx
// errors (including 501), auth failures, and contract drift never trigger
// legacy fallback.
func isMissingStorageRouteError(err error) bool {
	return IsMissingRouteError(err, storagePath, apiV2Prefix+storagePath)
}

func (c *Client) checkLiveBlacklist(ctx context.Context, name, actionPath string) error {
	blacklist, err := c.GetBlacklist(ctx)
	if err != nil {
		if IsMissingRouteError(err, "/blacklist", apiV1Prefix+"/blacklist") {
			return nil
		}
		return err
	}
	for _, reserved := range blacklist {
		if strings.EqualFold(reserved, name) {
			return &Error{
				Kind:    KindConflict,
				Code:    "blacklisted_name",
				Path:    actionPath,
				Message: "proposed shared drive name is reserved by the NAS blacklist (GET /proxy/drive/api/v1/blacklist)",
			}
		}
	}
	return nil
}

// CreateSharedDrive creates an empty unencrypted shared drive with unlimited
// quota under createDriveMu. It is a backward-compatible wrapper around
// CreateSharedDriveWithOptions.
func (c *Client) CreateSharedDrive(ctx context.Context, name, pool string) (Drive, error) {
	return c.CreateSharedDriveWithOptions(ctx, CreateSharedDriveOptions{
		Name:          name,
		StoragePoolID: pool,
		QuotaGB:       -1,
		Security:      SecurityNone,
	})
}

func validateQuotaGB(quotaGB int64, path string) error {
	if quotaGB == -1 {
		return nil
	}
	if quotaGB <= 0 {
		return &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_quota",
			Path:    path,
			Message: fmt.Sprintf("quota_gb must be -1 (unlimited) or a positive SI GB integer, got %d", quotaGB),
		}
	}
	if quotaGB > math.MaxInt64/siBytesPerGB {
		return &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_quota",
			Path:    path,
			Message: fmt.Sprintf("quota_gb %d exceeds supported byte range", quotaGB),
		}
	}
	return nil
}

func validateCreateOptions(opts CreateSharedDriveOptions) (security string, members []DriveMember, groups []DriveGroup, err error) {
	if err := ValidateSharedDriveName(opts.Name); err != nil {
		return "", nil, nil, err
	}
	if err := validateQuotaGB(opts.QuotaGB, "/shared"); err != nil {
		return "", nil, nil, err
	}
	members, err = canonicalizeDriveMembers(opts.Members, "/shared")
	if err != nil {
		return "", nil, nil, err
	}
	groups, err = canonicalizeDriveGroups(opts.Groups, "/shared")
	if err != nil {
		return "", nil, nil, err
	}
	security = opts.Security
	if security == "" {
		security = SecurityNone
	}
	switch security {
	case SecurityNone:
	case SecurityEncryption:
		if opts.EncryptionPoolPassword == "" {
			return "", nil, nil, &Error{
				Kind:    KindUnsupported,
				Code:    "missing_encryption_password",
				Path:    "/shared",
				Message: "encryption pool password is required when creating an encrypted shared drive",
			}
		}
	default:
		return "", nil, nil, &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_security",
			Path:    "/shared",
			Message: fmt.Sprintf("security must be %q or %q, got %q", SecurityNone, SecurityEncryption, opts.Security),
		}
	}
	return security, members, groups, nil
}

// sanitizeEncryptionError replaces upstream error messages, details, causes,
// and unrecognized codes with a fixed safe diagnostic so pool passwords or
// short-lived Bearer tokens echoed by the NAS can never leak into diagnostics,
// while preserving Kind, Status, Path, and retry-relevant codes (e.g. ErrCSRF).
func sanitizeEncryptionError(err error, fallbackPath, defaultCode, safeMsg string) error {
	if err == nil {
		return nil
	}
	kind := KindUnavailable
	status := 0
	path := fallbackPath
	code := defaultCode
	var ce *Error
	if errors.As(err, &ce) {
		if ce.Kind != "" {
			kind = ce.Kind
		}
		status = ce.Status
		if ce.Path != "" {
			path = ce.Path
		}
		switch {
		case strings.EqualFold(ce.Code, "ErrCSRF"):
			code = "ErrCSRF"
		case ce.Code == "unauthorized" ||
			ce.Code == "forbidden" ||
			ce.Code == "not_found" ||
			ce.Code == "conflict" ||
			ce.Code == "network" ||
			ce.Code == "read_body" ||
			ce.Code == "server_error" ||
			ce.Code == "response_too_large" ||
			ce.Code == "missing_encryption_token" ||
			ce.Code == "auth_mode_unsupported":
			code = ce.Code
		}
	} else if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		kind = KindUnavailable
		code = "network"
	}
	return &Error{
		Kind:    kind,
		Status:  status,
		Code:    code,
		Path:    path,
		Message: safeMsg,
	}
}

func (c *Client) authenticateEncryptionPool(ctx context.Context, poolID, password string) (string, error) {
	authPath := "/encryption/storage/pools/" + url.PathEscape(poolID) + "/auth"
	var resp struct {
		AccessToken string `json:"accessToken"`
	}
	if err := c.callV1(ctx, http.MethodPost, authPath, map[string]string{"password": password}, &resp); err != nil {
		return "", sanitizeEncryptionError(err, authPath, "encryption_pool_auth_failed", "storage pool encryption authentication failed")
	}
	if strings.TrimSpace(resp.AccessToken) == "" {
		return "", &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "missing_encryption_token",
			Path:    authPath,
			Message: "encryption pool auth response missing accessToken",
		}
	}
	return resp.AccessToken, nil
}

// CreateSharedDriveWithOptions creates a shared drive atomically under
// createDriveMu using Drive 4.6.4's POST /proxy/drive/api/v1/shared payload.
//
// When opts.Security == "encryption", it exchanges opts.EncryptionPoolPassword
// in-memory via POST /proxy/drive/api/v1/encryption/storage/pools/<poolId>/auth
// and sends Authorization: Bearer <accessToken> ONLY on POST /v1/shared.
func (c *Client) CreateSharedDriveWithOptions(ctx context.Context, opts CreateSharedDriveOptions) (Drive, error) {
	security, members, groups, err := validateCreateOptions(opts)
	if err != nil {
		return Drive{}, err
	}
	requireRichReadback := security == SecurityEncryption ||
		len(members) > 0 ||
		len(groups) > 0 ||
		opts.SambaRecycleEnabled ||
		opts.QuotaGB != -1

	c.createDriveMu.Lock()
	defer c.createDriveMu.Unlock()

	const maxGuardedAuthAttempts = 4
	for attempt := 0; attempt < maxGuardedAuthAttempts; attempt++ {
		ds, err := c.ListDrives(ctx)
		if err != nil {
			return Drive{}, err
		}
		preflightIDs := make(map[string]bool, len(ds))
		for _, d := range ds {
			preflightIDs[d.ID] = true
		}

		var pools []StoragePool
		if storageInv, storageErr := c.GetStorage(ctx); storageErr == nil {
			pools = storageInv.Pools
		} else if !isMissingStorageRouteError(storageErr) {
			return Drive{}, storageErr
		}

		chosenPool, template, err := PlanCreateSharedDriveWithPools(ds, pools, opts.Name, opts.StoragePoolID)
		if err != nil {
			return Drive{}, err
		}
		seenGen := c.currentSessionGen()
		if blErr := c.checkLiveBlacklist(ctx, opts.Name, "/shared"); blErr != nil {
			if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(blErr) {
				if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
					return Drive{}, loginErr
				}
				continue
			}
			return Drive{}, blErr
		}

		var headers map[string]string
		if security == SecurityEncryption {
			accessToken, encErr := c.authenticateEncryptionPool(ctx, chosenPool, opts.EncryptionPoolPassword)
			if encErr != nil {
				var ce *Error
				if attempt+1 < maxGuardedAuthAttempts && errors.As(encErr, &ce) && ce.Status == http.StatusForbidden && strings.EqualFold(ce.Code, "ErrCSRF") {
					if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
						return Drive{}, loginErr
					}
					continue
				}
				return Drive{}, encErr
			}
			headers = map[string]string{"Authorization": "Bearer " + accessToken}
		}

		body := createBody{
			Name:                opts.Name,
			StoragePoolID:       chosenPool,
			Quota:               opts.QuotaGB,
			Members:             members,
			Groups:              groups,
			Security:            security,
			DataSync:            template.DataSync,
			RecordSize:          template.RecordSize,
			CompressionLevel:    template.CompressionLevel,
			Deduplication:       template.Deduplication,
			SambaRecycleEnabled: opts.SambaRecycleEnabled,
		}
		postErr := c.callV1WithHeaders(ctx, http.MethodPost, "/shared", headers, body, nil)
		headers = nil
		if postErr != nil {
			ambiguous := isAmbiguousWriteError(postErr)
			preExecAuth := c.isPreExecAuthRejection(postErr)
			safePostErr := postErr
			if security == SecurityEncryption {
				safePostErr = sanitizeEncryptionError(postErr, "/shared", "encrypted_create_failed", "encrypted shared drive creation failed")
			}
			if attempt+1 < maxGuardedAuthAttempts && preExecAuth {
				if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
					return Drive{}, loginErr
				}
				continue
			}
			if ambiguous {
				checkCtx := ctx
				var cancel context.CancelFunc
				if ctx.Err() != nil {
					checkCtx, cancel = context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
					defer cancel()
				}
				after, listErr := c.ListDrives(checkCtx)
				if listErr != nil {
					cause := errors.Join(safePostErr, listErr)
					if security == SecurityEncryption {
						cause = listErr
					}
					return Drive{}, &Error{
						Kind:    KindAmbiguousWrite,
						Code:    "ambiguous_write_unverified",
						Path:    "/shared",
						Message: fmt.Sprintf("POST /shared for %q failed ambiguously and reconciling NAS inventory also failed", opts.Name),
						Detail:  "Inspect the NAS before retrying creation to avoid creating a duplicate drive.",
						Cause:   cause,
					}
				}
				created, found, matchErr := matchCreatedDrive(after, preflightIDs, opts.Name, chosenPool)
				if matchErr != nil {
					return Drive{}, matchErr
				}
				if found {
					var cause error
					if security != SecurityEncryption {
						cause = safePostErr
					}
					return Drive{}, &Error{
						Kind:      KindAmbiguousWrite,
						Code:      "ambiguous_write",
						Path:      "/shared",
						CreatedID: created.ID,
						Message:   fmt.Sprintf("shared drive %q was created (id %s) despite an ambiguous POST /shared error", created.Name, created.ID),
						Detail:    fmt.Sprintf("Do not retry creation; import the created drive with id %q.", created.ID),
						Cause:     cause,
					}
				}
			}
			return Drive{}, safePostErr
		}

		after, err := c.ListDrives(ctx)
		if err != nil {
			return Drive{}, &Error{
				Kind:    KindAmbiguousWrite,
				Code:    "readback_failed",
				Path:    "/shared",
				Message: fmt.Sprintf("shared drive %q created, but reading it back failed", opts.Name),
				Cause:   err,
			}
		}
		created, found, matchErr := matchCreatedDrive(after, preflightIDs, opts.Name, chosenPool)
		if matchErr != nil {
			return Drive{}, matchErr
		}
		if !found {
			return Drive{}, &Error{
				Kind:    KindContractDrift,
				Code:    "readback_missing",
				Path:    "/shared",
				Message: fmt.Sprintf("shared drive %q created on pool %q but not found as a new drive when reading it back", opts.Name, chosenPool),
			}
		}
		sharedAfter, sharedErr := c.ListSharedDrives(ctx)
		if sharedErr == nil {
			matchedShared := false
			for _, sd := range sharedAfter {
				if sd.ID == created.ID {
					merged, mergeErr := mergeDriveWithShared(created, sd)
					if mergeErr != nil {
						return Drive{}, &Error{
							Kind:      KindContractDrift,
							Code:      "create_readback_conflict",
							Path:      "/shared",
							CreatedID: created.ID,
							Message:   fmt.Sprintf("shared drive %q created (id %s), but /drives and /shared inventories disagreed", opts.Name, created.ID),
							Cause:     mergeErr,
						}
					}
					created = merged
					matchedShared = true
					break
				}
			}
			if !matchedShared {
				return Drive{}, &Error{
					Kind:      KindContractDrift,
					Code:      "create_not_converged",
					Path:      "/shared",
					CreatedID: created.ID,
					Message:   fmt.Sprintf("shared drive %q created (id %s) in /drives but missing from /shared inventory", opts.Name, created.ID),
				}
			}
			if err := verifyCreatedDriveConvergence(created, security, opts.QuotaGB, opts.SambaRecycleEnabled, members, groups); err != nil {
				return Drive{}, err
			}
		} else if requireRichReadback || !IsMissingRouteError(sharedErr, "/shared", apiV1Prefix+"/shared") {
			return Drive{}, &Error{
				Kind:      KindAmbiguousWrite,
				Code:      "readback_failed",
				Path:      "/shared",
				CreatedID: created.ID,
				Message:   fmt.Sprintf("shared drive %q created (id %s), but confirming shared drive security/grants via GET /shared failed", opts.Name, created.ID),
				Cause:     sharedErr,
			}
		}
		return created, nil
	}
	return Drive{}, nil
}

func verifyCreatedDriveConvergence(created Drive, wantSecurity string, wantQuota int64, wantRecycle bool, wantMembers []DriveMember, wantGroups []DriveGroup) error {
	if created.EffectiveSecurity() != wantSecurity {
		return &Error{
			Kind:      KindContractDrift,
			Code:      "create_not_converged",
			Path:      "/shared",
			CreatedID: created.ID,
			Message:   fmt.Sprintf("shared drive %q created (id %s) with security %q instead of requested %q", created.Name, created.ID, created.EffectiveSecurity(), wantSecurity),
		}
	}
	if wantSecurity == SecurityEncryption && !strings.EqualFold(created.EffectiveEncryptionStatus(), "encrypted") {
		return &Error{
			Kind:      KindContractDrift,
			Code:      "create_not_converged",
			Path:      "/shared",
			CreatedID: created.ID,
			Message:   fmt.Sprintf("encrypted shared drive %q created (id %s) with encryptionStatus %q instead of encrypted", created.Name, created.ID, created.EffectiveEncryptionStatus()),
		}
	}
	if wantSecurity == SecurityNone && strings.EqualFold(created.EffectiveEncryptionStatus(), "encrypted") {
		return &Error{
			Kind:      KindContractDrift,
			Code:      "create_not_converged",
			Path:      "/shared",
			CreatedID: created.ID,
			Message:   fmt.Sprintf("unencrypted shared drive %q created (id %s) with unexpected encryptionStatus %q", created.Name, created.ID, created.EffectiveEncryptionStatus()),
		}
	}
	if created.Quota != wantQuota {
		return &Error{
			Kind:      KindContractDrift,
			Code:      "create_not_converged",
			Path:      "/shared",
			CreatedID: created.ID,
			Message:   fmt.Sprintf("shared drive %q created (id %s) with quota %d GB instead of requested %d GB", created.Name, created.ID, created.Quota, wantQuota),
		}
	}
	if created.SambaRecycleEnabled == nil || *created.SambaRecycleEnabled != wantRecycle {
		return &Error{
			Kind:      KindContractDrift,
			Code:      "create_not_converged",
			Path:      "/shared",
			CreatedID: created.ID,
			Message:   fmt.Sprintf("shared drive %q created (id %s) with sambaRecycleEnabled not matching requested %t", created.Name, created.ID, wantRecycle),
		}
	}
	gotAccess := canonicalAccessState(created)
	if !driveMembersEqual(gotAccess.Members, wantMembers) || !driveGroupsEqual(gotAccess.Groups, wantGroups) {
		return &Error{
			Kind:      KindContractDrift,
			Code:      "create_not_converged",
			Path:      "/shared",
			CreatedID: created.ID,
			Message:   fmt.Sprintf("shared drive %q created (id %s), but initial members/groups did not match requested atomic grants", created.Name, created.ID),
		}
	}
	return nil
}

// UpdateSharedDrive updates mutable local properties of a shared drive
// (name, quota, sambaRecycleEnabled) under driveMu(id) using Drive 4.6.4's
// PATCH /proxy/drive/api/v1/shared/<current.Name>.
//
// Only changed fields are sent. Lowering quota below current.Usage is rejected
// with KindPreconditionFailed unless opts.AllowBelowUsage is true.
func (c *Client) UpdateSharedDrive(ctx context.Context, id string, opts UpdateSharedDriveOptions) (Drive, error) {
	if strings.TrimSpace(id) == "" {
		return Drive{}, &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_drive_id",
			Path:    "/shared",
			Message: "drive id must be non-empty",
		}
	}
	if opts.Name != nil {
		if err := ValidateSharedDriveName(*opts.Name); err != nil {
			return Drive{}, err
		}
	}
	if opts.QuotaGB != nil {
		if err := validateQuotaGB(*opts.QuotaGB, "/shared"); err != nil {
			return Drive{}, err
		}
	}

	mu := c.driveMu(id)
	mu.Lock()
	defer mu.Unlock()

	const maxGuardedAuthAttempts = 4
	for attempt := 0; attempt < maxGuardedAuthAttempts; attempt++ {
		current, allDrives, err := c.lookupSharedDriveWithInventory(ctx, id, "")
		if err != nil {
			return Drive{}, err
		}
		if opts.ExpectedDigest != "" {
			actual := DriveDigest(current)
			if actual != opts.ExpectedDigest {
				return Drive{}, &Error{
					Kind:    KindPreconditionFailed,
					Code:    "precondition_failed",
					Path:    "/shared/" + url.PathEscape(current.Name),
					Message: fmt.Sprintf("drive %q (%s) changed on the NAS since plan (expected digest %s, got %s)", current.Name, id, opts.ExpectedDigest, actual),
					Detail:  "Re-run plan to refresh state before applying.",
				}
			}
		}

		patch := make(map[string]any)
		renaming := opts.Name != nil && *opts.Name != current.Name
		if renaming {
			for _, d := range allDrives {
				if d.ID != id && strings.EqualFold(d.Name, *opts.Name) {
					return Drive{}, &Error{
						Kind:          KindConflict,
						Code:          "already_exists",
						Path:          "/shared",
						ConflictingID: d.ID,
						Message:       fmt.Sprintf("a drive named %q already exists", d.Name),
					}
				}
			}
			patch["name"] = *opts.Name
		}

		if opts.QuotaGB != nil && *opts.QuotaGB != current.Quota {
			if *opts.QuotaGB > 0 {
				if !current.UsageKnown && !opts.AllowBelowUsage {
					return Drive{}, &Error{
						Kind:    KindPreconditionFailed,
						Code:    "usage_unknown",
						Path:    "/shared/" + url.PathEscape(current.Name),
						Message: fmt.Sprintf("cannot verify finite quota %d GB against current usage on %q because the NAS omitted usage", *opts.QuotaGB, current.Name),
						Detail:  "Ensure the NAS reports drive usage or set allow_below_usage = true to explicitly bypass the usage guard.",
					}
				}
				quotaBytes := *opts.QuotaGB * siBytesPerGB
				if current.UsageKnown && quotaBytes < current.Usage && !opts.AllowBelowUsage {
					return Drive{}, &Error{
						Kind:    KindPreconditionFailed,
						Code:    "quota_below_usage",
						Path:    "/shared/" + url.PathEscape(current.Name),
						Message: fmt.Sprintf("requested quota %d GB (%d bytes) is below current drive usage (%d bytes) on %q", *opts.QuotaGB, quotaBytes, current.Usage, current.Name),
						Detail:  "Increase quota_gb above current usage or set allow_below_usage = true to explicitly allow shrinking quota below current usage.",
					}
				}
			}
			patch["quota"] = *opts.QuotaGB
		}

		if opts.SambaRecycleEnabled != nil {
			if current.SambaRecycleEnabled == nil || *current.SambaRecycleEnabled != *opts.SambaRecycleEnabled {
				patch["sambaRecycleEnabled"] = *opts.SambaRecycleEnabled
			}
		}

		if len(patch) == 0 {
			return current, nil
		}

		if !isSafeRenamePathSegment(current.Name) {
			return Drive{}, &Error{
				Kind:    KindContractDrift,
				Code:    "unsafe_drive_name",
				Path:    "/shared",
				Message: fmt.Sprintf("drive %s has unsafe current name %q for path-addressed PATCH", id, current.Name),
			}
		}
		for _, d := range allDrives {
			if d.ID != id && d.Type == "shared" && strings.EqualFold(d.Name, current.Name) {
				return Drive{}, &Error{
					Kind:          KindConflict,
					Code:          "ambiguous_current_name",
					Path:          "/shared",
					ConflictingID: d.ID,
					Message:       fmt.Sprintf("cannot safely update drive %s: another shared drive (%s) also has name %q", id, d.ID, d.Name),
				}
			}
		}

		seenGen := c.currentSessionGen()
		if renaming {
			if blErr := c.checkLiveBlacklist(ctx, *opts.Name, "/shared"); blErr != nil {
				if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(blErr) {
					if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
						return Drive{}, loginErr
					}
					continue
				}
				return Drive{}, blErr
			}
		}

		patchPath := "/shared/" + url.PathEscape(current.Name)
		if err := c.callV1(ctx, http.MethodPatch, patchPath, patch, nil); err != nil {
			if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(err) {
				if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
					return Drive{}, loginErr
				}
				continue
			}
			return Drive{}, err
		}

		after, err := c.LookupSharedDriveByID(ctx, id, "")
		if err != nil {
			return Drive{}, &Error{
				Kind:    KindAmbiguousWrite,
				Code:    "update_readback_failed",
				Path:    patchPath,
				Message: fmt.Sprintf("update of shared drive %s sent, but confirming converged state failed", id),
				Cause:   err,
			}
		}
		if opts.Name != nil && after.Name != *opts.Name {
			return Drive{}, &Error{
				Kind:    KindContractDrift,
				Code:    "update_not_converged",
				Path:    patchPath,
				Message: fmt.Sprintf("update of drive %s name to %q did not converge (observed %q)", id, *opts.Name, after.Name),
			}
		}
		if opts.QuotaGB != nil && after.Quota != *opts.QuotaGB {
			return Drive{}, &Error{
				Kind:    KindContractDrift,
				Code:    "update_not_converged",
				Path:    patchPath,
				Message: fmt.Sprintf("update of drive %s quota to %d GB did not converge (observed %d)", id, *opts.QuotaGB, after.Quota),
			}
		}
		if opts.SambaRecycleEnabled != nil && (after.SambaRecycleEnabled == nil || *after.SambaRecycleEnabled != *opts.SambaRecycleEnabled) {
			return Drive{}, &Error{
				Kind:    KindContractDrift,
				Code:    "update_not_converged",
				Path:    patchPath,
				Message: fmt.Sprintf("update of drive %s sambaRecycleEnabled to %t did not converge", id, *opts.SambaRecycleEnabled),
			}
		}
		if after.EffectiveSecurity() != current.EffectiveSecurity() ||
			!strings.EqualFold(after.EffectiveEncryptionStatus(), current.EffectiveEncryptionStatus()) {
			return Drive{}, &Error{
				Kind:    KindContractDrift,
				Code:    "unexpected_encryption_change",
				Path:    patchPath,
				Message: fmt.Sprintf("update of drive %s unexpectedly changed encryption state (was %s/%s, now %s/%s)", id, current.EffectiveSecurity(), current.EffectiveEncryptionStatus(), after.EffectiveSecurity(), after.EffectiveEncryptionStatus()),
			}
		}
		return after, nil
	}
	return Drive{}, nil
}

// DeleteDisposableSharedDrive deletes a disposable shared drive (such as a
// "tfacc_*" hardware acceptance test fixture) via Drive 4.6.4's
// POST /proxy/drive/api/v1/systems/storage/shared/batch-operation.
//
// Safety lock: expectedNamePrefix AND exact expectedName MUST both be non-empty,
// expectedName MUST start with expectedNamePrefix, and the live drive name read
// inside the locked delete MUST equal expectedName; otherwise the delete is
// rejected before any write is sent. Never wire this into production resource
// Delete.
func (c *Client) DeleteDisposableSharedDrive(ctx context.Context, id, expectedNamePrefix, expectedName string) error {
	if strings.TrimSpace(id) == "" || strings.TrimSpace(id) != id {
		return &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_drive_id",
			Path:    batchOperationPath,
			Message: "drive id must be non-empty without leading or trailing whitespace",
		}
	}
	if strings.TrimSpace(expectedNamePrefix) == "" {
		return &Error{
			Kind:    KindPreconditionFailed,
			Code:    "missing_disposable_prefix",
			Path:    batchOperationPath,
			Message: "expectedNamePrefix must be non-empty to guard disposable shared drive deletion",
		}
	}
	if strings.TrimSpace(expectedName) == "" || !strings.HasPrefix(expectedName, expectedNamePrefix) {
		return &Error{
			Kind:    KindPreconditionFailed,
			Code:    "disposable_name_mismatch",
			Path:    batchOperationPath,
			Message: fmt.Sprintf("expectedName %q must be non-empty and start with required disposable prefix %q", expectedName, expectedNamePrefix),
		}
	}

	mu := c.driveMu(id)
	mu.Lock()
	defer mu.Unlock()

	const maxGuardedAuthAttempts = 4
	for attempt := 0; attempt < maxGuardedAuthAttempts; attempt++ {
		ds, err := c.ListDrives(ctx)
		if err != nil {
			return err
		}
		var current *Drive
		for i := range ds {
			if ds[i].ID == id {
				current = &ds[i]
				break
			}
		}
		if current == nil {
			return &Error{
				Kind:    KindNotFound,
				Code:    "not_found",
				Path:    "/drives",
				Message: fmt.Sprintf("drive id %q not found", id),
				Cause:   ErrDriveNotFound,
			}
		}
		if current.Type != "shared" {
			return &Error{
				Kind:    KindUnsupported,
				Code:    "not_shared",
				Path:    batchOperationPath,
				Message: fmt.Sprintf("%s is not a shared drive (type %q): delete rejected", id, current.Type),
			}
		}
		if !strings.HasPrefix(current.Name, expectedNamePrefix) {
			return &Error{
				Kind:    KindPreconditionFailed,
				Code:    "disposable_prefix_mismatch",
				Path:    batchOperationPath,
				Message: fmt.Sprintf("refusing to delete shared drive %q (%s): name does not have required disposable prefix %q", current.Name, id, expectedNamePrefix),
			}
		}
		if current.Name != expectedName {
			return &Error{
				Kind:    KindPreconditionFailed,
				Code:    "disposable_name_mismatch",
				Path:    batchOperationPath,
				Message: fmt.Sprintf("refusing to delete shared drive %q (%s): name does not match expected disposable share name %q", current.Name, id, expectedName),
			}
		}
		for _, d := range ds {
			if d.ID != id && d.Type == "shared" && strings.EqualFold(d.Name, current.Name) {
				return &Error{
					Kind:          KindConflict,
					Code:          "ambiguous_current_name",
					Path:          batchOperationPath,
					ConflictingID: d.ID,
					Message:       fmt.Sprintf("cannot safely delete drive %s: another shared drive (%s) also has name %q", id, d.ID, d.Name),
				}
			}
		}

		if !strings.EqualFold(current.Status, "deactivated") {
			seenGen := c.currentSessionGen()
			deactivatePayload := map[string]any{
				"action": "deactivate",
				"names":  []string{current.Name},
			}
			if err := c.callV1(ctx, http.MethodPost, batchOperationPath, deactivatePayload, nil); err != nil {
				if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(err) {
					if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
						return loginErr
					}
					continue
				}
				return err
			}
		}

		seenGen := c.currentSessionGen()
		payload := map[string]any{
			"action": "delete",
			"names":  []string{current.Name},
		}
		if err := c.callV1(ctx, http.MethodPost, batchOperationPath, payload, nil); err != nil {
			if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(err) {
				if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
					return loginErr
				}
				continue
			}
			return err
		}

		after, err := c.ListDrives(ctx)
		if err != nil {
			return &Error{
				Kind:    KindAmbiguousWrite,
				Code:    "delete_readback_failed",
				Path:    batchOperationPath,
				Message: fmt.Sprintf("disposable shared drive %q (%s) delete sent, but confirming removal failed", current.Name, id),
				Cause:   err,
			}
		}
		for _, d := range after {
			if d.ID == id {
				return &Error{
					Kind:    KindContractDrift,
					Code:    "delete_not_converged",
					Path:    batchOperationPath,
					Message: fmt.Sprintf("disposable shared drive %q (%s) still present after batch-operation delete", current.Name, id),
				}
			}
		}
		return nil
	}
	return nil
}

func canonicalizeDriveMembers(in []DriveMember, path string) ([]DriveMember, error) {
	out := make([]DriveMember, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, m := range in {
		if strings.TrimSpace(m.ID) == "" || strings.TrimSpace(m.ID) != m.ID {
			return nil, &Error{
				Kind:    KindUnsupported,
				Code:    "invalid_member",
				Path:    path,
				Message: "member id must be non-empty without leading or trailing whitespace",
			}
		}
		id := m.ID
		if seen[id] {
			return nil, &Error{
				Kind:    KindConflict,
				Code:    "duplicate_member",
				Path:    path,
				Message: fmt.Sprintf("duplicate member id %q", sanitizeDiagIdent(id)),
			}
		}
		if err := ValidateDriveRole(m.Role); err != nil {
			return nil, err
		}
		seen[id] = true
		out = append(out, DriveMember{ID: id, Role: m.Role})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func canonicalizeDriveGroups(in []DriveGroup, path string) ([]DriveGroup, error) {
	out := make([]DriveGroup, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, g := range in {
		if strings.TrimSpace(g.ID) == "" || strings.TrimSpace(g.ID) != g.ID {
			return nil, &Error{
				Kind:    KindUnsupported,
				Code:    "invalid_group",
				Path:    path,
				Message: "group id must be non-empty without leading or trailing whitespace",
			}
		}
		id := g.ID
		if seen[id] {
			return nil, &Error{
				Kind:    KindConflict,
				Code:    "duplicate_group",
				Path:    path,
				Message: fmt.Sprintf("duplicate group id %q", sanitizeDiagIdent(id)),
			}
		}
		if err := ValidateDriveRole(g.Role); err != nil {
			return nil, err
		}
		seen[id] = true
		out = append(out, DriveGroup{ID: id, Role: g.Role})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// matchCreatedDrive locates the unique newly created shared drive in after
// whose ID did not exist in preflightIDs and whose name and storage pool match
// the creation request.
func matchCreatedDrive(after []Drive, preflightIDs map[string]bool, name, pool string) (Drive, bool, error) {
	var matches []Drive
	for _, d := range after {
		if d.Type != "shared" {
			continue
		}
		if preflightIDs[d.ID] {
			continue
		}
		if !strings.EqualFold(d.Name, name) {
			continue
		}
		if d.StoragePoolID != pool {
			continue
		}
		matches = append(matches, d)
	}
	switch len(matches) {
	case 0:
		return Drive{}, false, nil
	case 1:
		return matches[0], true, nil
	default:
		return Drive{}, false, &Error{
			Kind:    KindContractDrift,
			Code:    "ambiguous_readback",
			Path:    "/shared",
			Message: fmt.Sprintf("found %d newly created shared drives named %q on pool %q", len(matches), name, pool),
		}
	}
}

func isAmbiguousWriteError(err error) bool {
	if err == nil {
		return false
	}
	var e *Error
	if errors.As(err, &e) {
		// Any known 4xx HTTP response (including 429) means the NAS rejected
		// the request prior to creating the resource; never reconcile as ambiguous.
		if e.Status >= 400 && e.Status < 500 {
			return false
		}
		if e.Status >= 500 {
			return true
		}
	}
	if IsKind(err, KindUnavailable) {
		return true
	}
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}
