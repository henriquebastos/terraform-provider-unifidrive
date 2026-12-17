package drivecore

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
)

// DriveDigest returns a deterministic SHA-256 digest of a Drive's own
// properties for optimistic concurrency / TOCTOU precondition checks.
//
// It is strictly scoped to the drive's local properties and deliberately
// excludes Members, Groups, Snapshot, Protections.SnapshotEnabled, Usage, and
// other volatile or orthogonal-resource fields.
func DriveDigest(d Drive) string {
	type canonicalDrive struct {
		ID                  string `json:"id"`
		Name                string `json:"name"`
		Type                string `json:"type"`
		Status              string `json:"status"`
		StoragePoolID       string `json:"storagePoolId"`
		Quota               int64  `json:"quota"`
		NFSIsolated         *bool  `json:"nfsIsolated"`
		EncryptionStatus    string `json:"encryptionStatus"`
		SambaRecycleEnabled *bool  `json:"sambaRecycleEnabled"`
		Security            string `json:"security"`
		DataSync            string `json:"dataSync"`
		RecordSize          string `json:"recordSize"`
		CompressionLevel    string `json:"compressionLevel"`
		Deduplication       string `json:"deduplication"`
	}
	return canonicalSHA256(canonicalDrive{
		ID:                  d.ID,
		Name:                d.Name,
		Type:                d.Type,
		Status:              d.Status,
		StoragePoolID:       d.StoragePoolID,
		Quota:               d.Quota,
		NFSIsolated:         d.NFSIsolated,
		EncryptionStatus:    d.EffectiveEncryptionStatus(),
		SambaRecycleEnabled: d.SambaRecycleEnabled,
		Security:            d.EffectiveSecurity(),
		DataSync:            d.DataSync,
		RecordSize:          d.RecordSize,
		CompressionLevel:    d.CompressionLevel,
		Deduplication:       d.Deduplication,
	})
}

// AccessPolicyDigest returns a deterministic SHA-256 digest of a shared drive's
// authoritative RBAC member and group assignments, independent of input order.
func AccessPolicyDigest(driveID string, members []DriveMember, groups []DriveGroup) string {
	sortedMembers := make([]DriveMember, len(members))
	copy(sortedMembers, members)
	sort.Slice(sortedMembers, func(i, j int) bool {
		if sortedMembers[i].ID != sortedMembers[j].ID {
			return sortedMembers[i].ID < sortedMembers[j].ID
		}
		return sortedMembers[i].Role < sortedMembers[j].Role
	})

	sortedGroups := make([]DriveGroup, len(groups))
	copy(sortedGroups, groups)
	sort.Slice(sortedGroups, func(i, j int) bool {
		if sortedGroups[i].ID != sortedGroups[j].ID {
			return sortedGroups[i].ID < sortedGroups[j].ID
		}
		return sortedGroups[i].Role < sortedGroups[j].Role
	})

	return canonicalSHA256(struct {
		DriveID string        `json:"driveId"`
		Members []DriveMember `json:"members"`
		Groups  []DriveGroup  `json:"groups"`
	}{
		DriveID: driveID,
		Members: sortedMembers,
		Groups:  sortedGroups,
	})
}

// AccessGrantDigest returns a deterministic SHA-256 digest scoped to a single
// principal's RBAC grant on one shared drive. When exists is false, role is
// canonicalized to "" so absence always produces one stable digest.
func AccessGrantDigest(driveID, principalType, principalID string, exists bool, role string) string {
	if !exists {
		role = ""
	}
	return canonicalSHA256(struct {
		DriveID       string `json:"driveId"`
		PrincipalType string `json:"principalType"`
		PrincipalID   string `json:"principalId"`
		Exists        bool   `json:"exists"`
		Role          string `json:"role"`
	}{
		DriveID:       driveID,
		PrincipalType: principalType,
		PrincipalID:   principalID,
		Exists:        exists,
		Role:          role,
	})
}

// SnapshotPolicyDigest returns a deterministic SHA-256 digest of a shared
// drive's snapshot retention and schedule policy, always hashing the full
// schedule while excluding volatile counts and timestamps.
func SnapshotPolicyDigest(driveID string, policy SnapshotPolicy) string {
	return canonicalSHA256(struct {
		DriveID      string           `json:"driveId"`
		Enabled      bool             `json:"enabled"`
		MaxSnapshots int              `json:"maxSnapshots"`
		Schedule     SnapshotSchedule `json:"schedule"`
	}{
		DriveID:      driveID,
		Enabled:      policy.Enabled,
		MaxSnapshots: policy.MaxSnapshots,
		Schedule:     policy.Schedule,
	})
}

// NFSDigest returns a deterministic SHA-256 digest of NFSSettings, using a
// strict total order over connections and shared drives so identical NAS
// configurations always yield the same digest regardless of wire ordering or
// volatile read-only fields.
func NFSDigest(n NFSSettings) string {
	type canonicalShare struct {
		ID           string `json:"id"`
		Permission   string `json:"permission"`
		NoRootSquash bool   `json:"noRootSquash"`
	}
	type canonicalConn struct {
		Client       string           `json:"client"`
		Async        bool             `json:"async"`
		SharedDrives []canonicalShare `json:"sharedDrives"`
	}

	conns := make([]canonicalConn, 0, len(n.Connections))
	for _, c := range n.Connections {
		shares := make([]canonicalShare, 0, len(c.SharedDrives))
		for _, sd := range c.SharedDrives {
			shares = append(shares, canonicalShare{
				ID:           sd.ID,
				Permission:   sd.Permission,
				NoRootSquash: sd.NoRootSquash,
			})
		}
		sort.Slice(shares, func(i, j int) bool {
			if shares[i].ID != shares[j].ID {
				return shares[i].ID < shares[j].ID
			}
			if shares[i].Permission != shares[j].Permission {
				return shares[i].Permission < shares[j].Permission
			}
			return !shares[i].NoRootSquash && shares[j].NoRootSquash
		})
		conns = append(conns, canonicalConn{
			Client:       NormalizeClient(c.Client),
			Async:        c.Async,
			SharedDrives: shares,
		})
	}
	sort.Slice(conns, func(i, j int) bool {
		if conns[i].Client != conns[j].Client {
			return conns[i].Client < conns[j].Client
		}
		if conns[i].Async != conns[j].Async {
			return !conns[i].Async && conns[j].Async
		}
		a, b := conns[i].SharedDrives, conns[j].SharedDrives
		minLen := len(a)
		if len(b) < minLen {
			minLen = len(b)
		}
		for k := 0; k < minLen; k++ {
			if a[k].ID != b[k].ID {
				return a[k].ID < b[k].ID
			}
			if a[k].Permission != b[k].Permission {
				return a[k].Permission < b[k].Permission
			}
			if a[k].NoRootSquash != b[k].NoRootSquash {
				return !a[k].NoRootSquash && b[k].NoRootSquash
			}
		}
		return len(a) < len(b)
	})
	return canonicalSHA256(struct {
		Connections []canonicalConn `json:"connections"`
	}{Connections: conns})
}

// IsValidDigest reports whether s is a well-formed "sha256:<64 lowercase hex>"
// digest string.
func IsValidDigest(s string) bool {
	const prefix = "sha256:"
	if !strings.HasPrefix(s, prefix) {
		return false
	}
	hexPart := s[len(prefix):]
	if len(hexPart) != 64 {
		return false
	}
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func canonicalSHA256(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic("unifidrive: canonical digest marshal failed: " + err.Error())
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}
