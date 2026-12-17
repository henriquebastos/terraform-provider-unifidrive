package client

import (
	"fmt"
	"sort"
)

// Hardware-verified UniFi Drive 4.6.4 RBAC role values.
const (
	RoleAdmin  = "admin"
	RoleOwner  = "owner"
	RoleEditor = "editor"
	RoleViewer = "viewer"
)

// Principal types supported by surgical single-grant operations.
const (
	PrincipalTypeUser  = "user"
	PrincipalTypeGroup = "group"
)

const driveGroupsPath = "/groups"

// ValidateDriveRole checks whether role is a valid Drive 4.6.4 RBAC role
// ("admin", "owner", "editor", or "viewer").
func ValidateDriveRole(role string) error {
	switch role {
	case RoleAdmin, RoleOwner, RoleEditor, RoleViewer:
		return nil
	default:
		return &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_role",
			Path:    "/drives",
			Message: fmt.Sprintf("invalid drive role %q (expected admin, owner, editor, or viewer)", role),
		}
	}
}

func validatePrincipalType(principalType string) error {
	switch principalType {
	case PrincipalTypeUser, PrincipalTypeGroup:
		return nil
	default:
		return &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_principal_type",
			Path:    "/drives",
			Message: fmt.Sprintf("invalid principal_type %q (expected user or group)", principalType),
		}
	}
}

func roleRank(role string) int {
	switch role {
	case RoleAdmin:
		return 4
	case RoleOwner:
		return 3
	case RoleEditor:
		return 2
	case RoleViewer:
		return 1
	default:
		return 0
	}
}

func higherRole(a, b string) string {
	if roleRank(b) > roleRank(a) {
		return b
	}
	return a
}

// DriveAccessState represents the canonicalized RBAC member and group state of
// a single shared drive.
type DriveAccessState struct {
	DriveID string
	Members []DriveMember
	Groups  []DriveGroup
}

func canonicalAccessState(drive Drive) DriveAccessState {
	members := make([]DriveMember, len(drive.Members))
	copy(members, drive.Members)
	sort.Slice(members, func(i, j int) bool { return members[i].ID < members[j].ID })

	groups := make([]DriveGroup, len(drive.Groups))
	copy(groups, drive.Groups)
	sort.Slice(groups, func(i, j int) bool { return groups[i].ID < groups[j].ID })

	return DriveAccessState{
		DriveID: drive.ID,
		Members: members,
		Groups:  groups,
	}
}

func findGrantRole(drive Drive, principalType, principalID string) (bool, string) {
	if principalType == PrincipalTypeUser {
		for _, m := range drive.Members {
			if m.ID == principalID {
				return true, m.Role
			}
		}
		return false, ""
	}
	for _, g := range drive.Groups {
		if g.ID == principalID {
			return true, g.Role
		}
	}
	return false, ""
}

func diffDriveMembers(current, desired []DriveMember) (upsert []DriveMember, revoke []string) {
	curMap := make(map[string]string, len(current))
	for _, m := range current {
		curMap[m.ID] = m.Role
	}
	desMap := make(map[string]string, len(desired))
	for _, m := range desired {
		desMap[m.ID] = m.Role
		if curRole, ok := curMap[m.ID]; !ok || curRole != m.Role {
			upsert = append(upsert, m)
		}
	}
	for _, m := range current {
		if _, ok := desMap[m.ID]; !ok {
			revoke = append(revoke, m.ID)
		}
	}
	sort.Slice(upsert, func(i, j int) bool { return upsert[i].ID < upsert[j].ID })
	sort.Strings(revoke)
	return upsert, revoke
}

func diffDriveGroups(current, desired []DriveGroup) (upsert []DriveGroup, revoke []string) {
	curMap := make(map[string]string, len(current))
	for _, g := range current {
		curMap[g.ID] = g.Role
	}
	desMap := make(map[string]string, len(desired))
	for _, g := range desired {
		desMap[g.ID] = g.Role
		if curRole, ok := curMap[g.ID]; !ok || curRole != g.Role {
			upsert = append(upsert, g)
		}
	}
	for _, g := range current {
		if _, ok := desMap[g.ID]; !ok {
			revoke = append(revoke, g.ID)
		}
	}
	sort.Slice(upsert, func(i, j int) bool { return upsert[i].ID < upsert[j].ID })
	sort.Strings(revoke)
	return upsert, revoke
}

func driveMembersEqual(a, b []DriveMember) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func driveGroupsEqual(a, b []DriveGroup) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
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
	byID := make(map[string]string, len(current)+len(upserts))
	for _, m := range current {
		byID[m.ID] = m.Role
	}
	for _, m := range upserts {
		byID[m.ID] = m.Role
	}
	out := make([]DriveMember, 0, len(byID))
	for id, role := range byID {
		out = append(out, DriveMember{ID: id, Role: role})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func applyMemberRevokes(current []DriveMember, revokes []string) []DriveMember {
	drop := make(map[string]bool, len(revokes))
	for _, id := range revokes {
		drop[id] = true
	}
	out := make([]DriveMember, 0, len(current))
	for _, m := range current {
		if !drop[m.ID] {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
