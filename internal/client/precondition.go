package client

import "github.com/henriquebastos/terraform-provider-unifidrive/internal/drivecore"

// DriveDigest returns a deterministic SHA-256 digest of a Drive's own
// properties for optimistic concurrency / TOCTOU precondition checks.
func DriveDigest(d Drive) string {
	return drivecore.DriveDigest(d)
}

// AccessPolicyDigest returns a deterministic SHA-256 digest of a shared drive's
// authoritative RBAC member and group assignments, independent of input order.
func AccessPolicyDigest(driveID string, members []DriveMember, groups []DriveGroup) string {
	return drivecore.AccessPolicyDigest(driveID, members, groups)
}

// AccessGrantDigest returns a deterministic SHA-256 digest scoped to a single
// principal's RBAC grant on one shared drive.
func AccessGrantDigest(driveID, principalType, principalID string, exists bool, role string) string {
	return drivecore.AccessGrantDigest(driveID, principalType, principalID, exists, role)
}

// SnapshotPolicyDigest returns a deterministic SHA-256 digest of a shared
// drive's snapshot retention and schedule policy.
func SnapshotPolicyDigest(driveID string, policy SnapshotPolicy) string {
	return drivecore.SnapshotPolicyDigest(driveID, policy)
}

// NFSDigest returns a deterministic SHA-256 digest of NFSSettings.
func NFSDigest(n NFSSettings) string {
	return drivecore.NFSDigest(n)
}
