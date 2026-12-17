package client

import "github.com/henriquebastos/terraform-provider-unifidrive/internal/drivecore"

// Hardware-verified UniFi Drive 4.6.4 RBAC role values.
const (
	RoleAdmin  = drivecore.RoleAdmin
	RoleOwner  = drivecore.RoleOwner
	RoleEditor = drivecore.RoleEditor
	RoleViewer = drivecore.RoleViewer
)

// Principal types supported by surgical single-grant operations.
const (
	PrincipalTypeUser  = drivecore.PrincipalUser
	PrincipalTypeGroup = drivecore.PrincipalGroup
)

const driveGroupsPath = "/groups"

// DriveAccessState is re-exported from internal/drivecore as an alias.
type DriveAccessState = drivecore.DriveAccessState

// ValidateDriveRole checks whether role is a valid Drive 4.6.4 RBAC role
// ("admin", "owner", "editor", or "viewer").
func ValidateDriveRole(role string) error {
	if err := drivecore.ValidateDriveRole(role); err != nil {
		return &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_role",
			Path:    "/drives",
			Message: err.Error(),
			Cause:   err,
		}
	}
	return nil
}

func validatePrincipalType(principalType string) error {
	if err := drivecore.ValidatePrincipalType(principalType); err != nil {
		return &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_principal_type",
			Path:    "/drives",
			Message: err.Error(),
			Cause:   err,
		}
	}
	return nil
}

func canonicalAccessState(drive Drive) DriveAccessState {
	return drivecore.CanonicalAccessState(drive)
}

func findGrantRole(drive Drive, principalType, principalID string) (bool, string) {
	return drivecore.FindGrantRole(drive, principalType, principalID)
}

func diffDriveMembers(current, desired []DriveMember) (upsert []DriveMember, revoke []string) {
	return drivecore.DiffDriveMembers(current, desired)
}

func diffDriveGroups(current, desired []DriveGroup) (upsert []DriveGroup, revoke []string) {
	return drivecore.DiffDriveGroups(current, desired)
}

func driveMembersEqual(a, b []DriveMember) bool {
	return drivecore.DriveMembersEqual(a, b)
}

func driveGroupsEqual(a, b []DriveGroup) bool {
	return drivecore.DriveGroupsEqual(a, b)
}

func nonNilDriveGroups(in []DriveGroup) []DriveGroup {
	if in == nil {
		return []DriveGroup{}
	}
	return in
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func applyMemberUpserts(current, upserts []DriveMember) []DriveMember {
	return drivecore.ApplyMemberUpserts(current, upserts)
}

func applyMemberRevokes(current []DriveMember, revokes []string) []DriveMember {
	return drivecore.ApplyMemberRevokes(current, revokes)
}
