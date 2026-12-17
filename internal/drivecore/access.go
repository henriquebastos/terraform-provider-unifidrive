package drivecore

import (
	"fmt"
	"sort"
	"strings"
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
	PrincipalUser  = "user"
	PrincipalGroup = "group"
)

// ValidateDriveRole checks whether role is a valid Drive 4.6.4 RBAC role.
func ValidateDriveRole(role string) error {
	switch role {
	case RoleAdmin, RoleOwner, RoleEditor, RoleViewer:
		return nil
	default:
		return &Violation{
			Reason:  ReasonInvalidRole,
			Message: fmt.Sprintf("invalid drive role %q (expected admin, owner, editor, or viewer)", role),
		}
	}
}

// ValidatePrincipalType checks whether principalType is "user" or "group".
func ValidatePrincipalType(principalType string) error {
	switch principalType {
	case PrincipalUser, PrincipalGroup:
		return nil
	default:
		return &Violation{
			Reason:  ReasonInvalidPrincipalType,
			Message: fmt.Sprintf("invalid principal_type %q (expected user or group)", principalType),
		}
	}
}

// RoleRank returns the privilege rank of an RBAC role (higher is more
// privileged; unknown roles return 0).
func RoleRank(role string) int {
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

// HigherRole returns whichever of a or b has the higher RBAC privilege rank.
func HigherRole(a, b string) string {
	if RoleRank(b) > RoleRank(a) {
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

// CanonicalAccessState returns a sorted copy of drive's direct member and group
// assignments.
func CanonicalAccessState(drive Drive) DriveAccessState {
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

// FindGrantRole looks up a single user or group RBAC grant on drive.
func FindGrantRole(drive Drive, principalType, principalID string) (bool, string) {
	if principalType == PrincipalUser {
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

// roleAssignment is the shared internal representation used for member and
// group canonicalization and diffing while keeping member and group domain
// types separate at the boundary.
type roleAssignment struct {
	ID   string
	Role string
}

func canonicalizeAssignments(in []roleAssignment, invalidReason, dupReason ViolationReason, label string) ([]roleAssignment, error) {
	out := make([]roleAssignment, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, item := range in {
		if strings.TrimSpace(item.ID) == "" || strings.TrimSpace(item.ID) != item.ID {
			return nil, &Violation{
				Reason:  invalidReason,
				Message: label + " id must be non-empty without leading or trailing whitespace",
			}
		}
		if seen[item.ID] {
			return nil, &Violation{
				Reason:  dupReason,
				ID:      item.ID,
				Message: fmt.Sprintf("duplicate %s id %q", label, safeIdent(item.ID)),
			}
		}
		if err := ValidateDriveRole(item.Role); err != nil {
			return nil, err
		}
		seen[item.ID] = true
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func diffAssignments(current, desired []roleAssignment) (upsert []roleAssignment, revoke []string) {
	curMap := make(map[string]string, len(current))
	for _, c := range current {
		curMap[c.ID] = c.Role
	}
	desMap := make(map[string]string, len(desired))
	for _, d := range desired {
		desMap[d.ID] = d.Role
		if curRole, ok := curMap[d.ID]; !ok || curRole != d.Role {
			upsert = append(upsert, d)
		}
	}
	for _, c := range current {
		if _, ok := desMap[c.ID]; !ok {
			revoke = append(revoke, c.ID)
		}
	}
	sort.Slice(upsert, func(i, j int) bool { return upsert[i].ID < upsert[j].ID })
	sort.Strings(revoke)
	return upsert, revoke
}

// CanonicalizeDriveMembers validates, deduplicates, and sorts member entries.
func CanonicalizeDriveMembers(in []DriveMember) ([]DriveMember, error) {
	raw := make([]roleAssignment, len(in))
	for i, m := range in {
		raw[i] = roleAssignment(m)
	}
	canon, err := canonicalizeAssignments(raw, ReasonInvalidMember, ReasonDuplicateMember, "member")
	if err != nil {
		return nil, err
	}
	out := make([]DriveMember, len(canon))
	for i, item := range canon {
		out[i] = DriveMember(item)
	}
	return out, nil
}

// CanonicalizeDriveGroups validates, deduplicates, and sorts group entries.
func CanonicalizeDriveGroups(in []DriveGroup) ([]DriveGroup, error) {
	raw := make([]roleAssignment, len(in))
	for i, g := range in {
		raw[i] = roleAssignment(g)
	}
	canon, err := canonicalizeAssignments(raw, ReasonInvalidGroup, ReasonDuplicateGroup, "group")
	if err != nil {
		return nil, err
	}
	out := make([]DriveGroup, len(canon))
	for i, item := range canon {
		out[i] = DriveGroup(item)
	}
	return out, nil
}

// DiffDriveMembers returns the minimal sorted member upserts and revocations
// needed to transition from current to desired.
func DiffDriveMembers(current, desired []DriveMember) (upsert []DriveMember, revoke []string) {
	cur := make([]roleAssignment, len(current))
	for i, m := range current {
		cur[i] = roleAssignment(m)
	}
	des := make([]roleAssignment, len(desired))
	for i, m := range desired {
		des[i] = roleAssignment(m)
	}
	uRaw, revoke := diffAssignments(cur, des)
	if len(uRaw) > 0 {
		upsert = make([]DriveMember, len(uRaw))
		for i, item := range uRaw {
			upsert[i] = DriveMember(item)
		}
	}
	return upsert, revoke
}

// DiffDriveGroups returns the minimal sorted group upserts and revocations
// needed to transition from current to desired.
func DiffDriveGroups(current, desired []DriveGroup) (upsert []DriveGroup, revoke []string) {
	cur := make([]roleAssignment, len(current))
	for i, g := range current {
		cur[i] = roleAssignment(g)
	}
	des := make([]roleAssignment, len(desired))
	for i, g := range desired {
		des[i] = roleAssignment(g)
	}
	uRaw, revoke := diffAssignments(cur, des)
	if len(uRaw) > 0 {
		upsert = make([]DriveGroup, len(uRaw))
		for i, item := range uRaw {
			upsert[i] = DriveGroup(item)
		}
	}
	return upsert, revoke
}

// DriveMembersEqual reports whether two sorted DriveMember slices are equal.
func DriveMembersEqual(a, b []DriveMember) bool {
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

// DriveGroupsEqual reports whether two sorted DriveGroup slices are equal.
func DriveGroupsEqual(a, b []DriveGroup) bool {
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

// ApplyMemberUpserts merges upserts into current and returns a sorted slice.
func ApplyMemberUpserts(current, upserts []DriveMember) []DriveMember {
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

// ApplyMemberRevokes removes revoked IDs from current and returns a sorted slice.
func ApplyMemberRevokes(current []DriveMember, revokes []string) []DriveMember {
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
