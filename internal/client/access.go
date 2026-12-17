package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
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

// DriveGroupInventory mirrors one entry returned by GET /proxy/drive/api/v1/groups
// (which includes Drive-managed default groups such as "Drive Manager" that may
// not appear in /proxy/users/api/v2/user_groups).
type DriveGroupInventory struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Type            string   `json:"type,omitempty"`
	UserIDs         []string `json:"userIds"`
	MembershipKnown bool     `json:"-"`
}

type driveGroupInventoryWire struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Type    string    `json:"type,omitempty"`
	UserIDs []*string `json:"userIds"`
}

// ListDriveGroups fetches Drive-scoped user groups from
// GET /proxy/drive/api/v1/groups (enveloped collection; session-only).
// Distinguishes an explicit userIds array (even empty []) from an omitted/null
// userIds field via MembershipKnown.
func (c *Client) ListDriveGroups(ctx context.Context) ([]DriveGroupInventory, error) {
	var raw []*driveGroupInventoryWire
	if err := c.callV1(ctx, http.MethodGet, driveGroupsPath, nil, &raw); err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_drive_groups",
			Message: "Drive groups response missing data array: read rejected",
			Path:    driveGroupsPath,
		}
	}
	out := make([]DriveGroupInventory, 0, len(raw))
	seen := make(map[string]bool, len(raw))
	for _, gp := range raw {
		if gp == nil {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_drive_groups",
				Message: "Drive groups response contains null entry: read rejected",
				Path:    driveGroupsPath,
			}
		}
		if strings.TrimSpace(gp.ID) == "" || strings.TrimSpace(gp.ID) != gp.ID {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_drive_groups",
				Message: "Drive group entry has empty or whitespace-padded id: read rejected",
				Path:    driveGroupsPath,
			}
		}
		if seen[gp.ID] {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_drive_groups",
				Message: fmt.Sprintf("duplicate Drive group id %q: read rejected", sanitizeDiagIdent(gp.ID)),
				Path:    driveGroupsPath,
			}
		}
		seen[gp.ID] = true
		g := DriveGroupInventory{
			ID:      gp.ID,
			Name:    gp.Name,
			Type:    gp.Type,
			UserIDs: []string{},
		}
		if gp.UserIDs != nil {
			g.MembershipKnown = true
			for _, up := range gp.UserIDs {
				if up == nil || strings.TrimSpace(*up) == "" || strings.TrimSpace(*up) != *up {
					return nil, &Error{
						Kind:    KindContractDrift,
						Status:  http.StatusOK,
						Code:    "invalid_drive_groups",
						Message: fmt.Sprintf("Drive group %q contains null, blank, or whitespace-padded userId: read rejected", sanitizeDiagIdent(gp.ID)),
						Path:    driveGroupsPath,
					}
				}
				g.UserIDs = append(g.UserIDs, *up)
			}
		}
		out = append(out, g)
	}
	return out, nil
}

// ReconcileDriveAccessPolicy reconciles the complete authoritative RBAC member
// and group lists of driveID under driveMu(driveID) using Drive 4.6.4's
// surgical v2 endpoints:
//   - POST /proxy/drive/api/v2/drives/<driveID>/members
//   - POST /proxy/drive/api/v2/drives/<driveID>/group-permissions
//
// When expectedDigest is non-empty, it verifies AccessPolicyDigest before the
// first mutation and aborts with KindPreconditionFailed on external drift.
// After applying minimal diffs, it re-reads live state and fails closed with
// KindContractDrift if the NAS silently dropped or altered any grant.
func (c *Client) ReconcileDriveAccessPolicy(
	ctx context.Context,
	driveID string,
	desiredMembers []DriveMember,
	desiredGroups []DriveGroup,
	expectedDigest string,
) (DriveAccessState, error) {
	if strings.TrimSpace(driveID) == "" || strings.TrimSpace(driveID) != driveID {
		return DriveAccessState{}, &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_drive_id",
			Path:    "/drives",
			Message: "drive id must be non-empty without leading or trailing whitespace",
		}
	}
	membersPath := "/drives/" + url.PathEscape(driveID) + "/members"
	groupsPath := "/drives/" + url.PathEscape(driveID) + "/group-permissions"

	canonMembers, err := canonicalizeDriveMembers(desiredMembers, membersPath)
	if err != nil {
		return DriveAccessState{}, err
	}
	canonGroups, err := canonicalizeDriveGroups(desiredGroups, groupsPath)
	if err != nil {
		return DriveAccessState{}, err
	}

	mu := c.driveMu(driveID)
	mu.Lock()
	defer mu.Unlock()

	const maxGuardedAuthAttempts = 4
	expectedCurrentDigest := expectedDigest
	for attempt := 0; attempt < maxGuardedAuthAttempts; attempt++ {
		current, err := c.LookupSharedDriveByID(ctx, driveID, "")
		if err != nil {
			return DriveAccessState{}, err
		}
		if expectedCurrentDigest != "" {
			actual := AccessPolicyDigest(driveID, current.Members, current.Groups)
			if actual != expectedCurrentDigest {
				return DriveAccessState{}, &Error{
					Kind:    KindPreconditionFailed,
					Code:    "precondition_failed",
					Path:    membersPath,
					Message: fmt.Sprintf("access policy for drive %q (%s) changed on the NAS since plan (expected digest %s, got %s)", current.Name, driveID, expectedCurrentDigest, actual),
					Detail:  "Re-run plan to refresh access policy state before applying.",
				}
			}
		}

		membersUpsert, membersRevoke := diffDriveMembers(current.Members, canonMembers)
		groupsUpsert, groupsRevoke := diffDriveGroups(current.Groups, canonGroups)

		if len(membersUpsert) == 0 && len(membersRevoke) == 0 && len(groupsUpsert) == 0 && len(groupsRevoke) == 0 {
			return canonicalAccessState(current), nil
		}

		// Track the exact expected intermediate state after each sub-POST so
		// an auth retry between sub-POSTs verifies no concurrent external grant
		// was added mid-flight before revoking anything.
		expectedMembers := append([]DriveMember{}, current.Members...)
		expectedGroups := append([]DriveGroup{}, current.Groups...)

		if len(membersUpsert) > 0 {
			seenGen := c.currentSessionGen()
			if err := c.callV2Session(ctx, http.MethodPost, membersPath, map[string]any{"members": membersUpsert}, nil); err != nil {
				if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(err) {
					if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
						return DriveAccessState{}, loginErr
					}
					continue
				}
				return DriveAccessState{}, err
			}
			expectedMembers = applyMemberUpserts(expectedMembers, membersUpsert)
			expectedCurrentDigest = AccessPolicyDigest(driveID, expectedMembers, expectedGroups)
		}

		if len(membersRevoke) > 0 {
			seenGen := c.currentSessionGen()
			if err := c.callV2Session(ctx, http.MethodPost, membersPath, map[string]any{"revokeMemberIds": membersRevoke}, nil); err != nil {
				if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(err) {
					if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
						return DriveAccessState{}, loginErr
					}
					continue
				}
				return DriveAccessState{}, err
			}
			expectedMembers = applyMemberRevokes(expectedMembers, membersRevoke)
			expectedCurrentDigest = AccessPolicyDigest(driveID, expectedMembers, expectedGroups)
		}

		if len(groupsUpsert) > 0 || len(groupsRevoke) > 0 {
			seenGen := c.currentSessionGen()
			payload := map[string]any{
				"groupPermissions": nonNilDriveGroups(groupsUpsert),
				"revokeGroupIds":   nonNilStrings(groupsRevoke),
			}
			if err := c.callV2Session(ctx, http.MethodPost, groupsPath, payload, nil); err != nil {
				if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(err) {
					if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
						return DriveAccessState{}, loginErr
					}
					continue
				}
				return DriveAccessState{}, err
			}
			expectedGroups = applyGroupChanges(expectedGroups, groupsUpsert, groupsRevoke)
			expectedCurrentDigest = AccessPolicyDigest(driveID, expectedMembers, expectedGroups)
		}

		after, err := c.LookupSharedDriveByID(ctx, driveID, "")
		if err != nil {
			return DriveAccessState{}, &Error{
				Kind:    KindAmbiguousWrite,
				Code:    "access_policy_readback_failed",
				Path:    membersPath,
				Message: fmt.Sprintf("access policy updates for drive %s sent, but confirming converged state failed", driveID),
				Cause:   err,
			}
		}
		state := canonicalAccessState(after)
		if !driveMembersEqual(state.Members, canonMembers) || !driveGroupsEqual(state.Groups, canonGroups) {
			return DriveAccessState{}, &Error{
				Kind:    KindContractDrift,
				Code:    "access_policy_not_converged",
				Path:    membersPath,
				Message: fmt.Sprintf("access policy for drive %s did not converge to desired members/groups after apply", driveID),
			}
		}
		return state, nil
	}
	return DriveAccessState{}, nil
}

// UpsertDriveAccessGrant surgically grants or updates one user or group's RBAC
// role on driveID under driveMu(driveID), preserving all other members and
// groups. When expectedGrantDigest is non-empty, verifies AccessGrantDigest
// before mutating.
func (c *Client) UpsertDriveAccessGrant(
	ctx context.Context,
	driveID, principalType, principalID, role, expectedGrantDigest string,
) (DriveAccessState, error) {
	if strings.TrimSpace(driveID) == "" || strings.TrimSpace(driveID) != driveID {
		return DriveAccessState{}, &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_drive_id",
			Path:    "/drives",
			Message: "drive id must be non-empty without leading or trailing whitespace",
		}
	}
	if err := validatePrincipalType(principalType); err != nil {
		return DriveAccessState{}, err
	}
	if strings.TrimSpace(principalID) == "" || strings.TrimSpace(principalID) != principalID {
		return DriveAccessState{}, &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_principal_id",
			Path:    "/drives",
			Message: "principal id must be non-empty without leading or trailing whitespace",
		}
	}
	if err := ValidateDriveRole(role); err != nil {
		return DriveAccessState{}, err
	}

	mu := c.driveMu(driveID)
	mu.Lock()
	defer mu.Unlock()

	membersPath := "/drives/" + url.PathEscape(driveID) + "/members"
	groupsPath := "/drives/" + url.PathEscape(driveID) + "/group-permissions"

	const maxGuardedAuthAttempts = 4
	for attempt := 0; attempt < maxGuardedAuthAttempts; attempt++ {
		current, err := c.LookupSharedDriveByID(ctx, driveID, "")
		if err != nil {
			return DriveAccessState{}, err
		}
		exists, curRole := findGrantRole(current, principalType, principalID)
		if expectedGrantDigest != "" {
			actual := AccessGrantDigest(driveID, principalType, principalID, exists, curRole)
			if actual != expectedGrantDigest {
				return DriveAccessState{}, &Error{
					Kind:    KindPreconditionFailed,
					Code:    "precondition_failed",
					Path:    membersPath,
					Message: fmt.Sprintf("access grant (%s %q) on drive %s changed on the NAS since plan (expected digest %s, got %s)", principalType, sanitizeDiagIdent(principalID), driveID, expectedGrantDigest, actual),
					Detail:  "Re-run plan to refresh grant state before applying.",
				}
			}
		}
		if exists && curRole == role {
			return canonicalAccessState(current), nil
		}

		seenGen := c.currentSessionGen()
		var writePath string
		var writeErr error
		if principalType == PrincipalTypeUser {
			writePath = membersPath
			writeErr = c.callV2Session(ctx, http.MethodPost, membersPath, map[string]any{
				"members": []DriveMember{{ID: principalID, Role: role}},
			}, nil)
		} else {
			writePath = groupsPath
			writeErr = c.callV2Session(ctx, http.MethodPost, groupsPath, map[string]any{
				"groupPermissions": []DriveGroup{{ID: principalID, Role: role}},
				"revokeGroupIds":   []string{},
			}, nil)
		}
		if writeErr != nil {
			if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(writeErr) {
				if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
					return DriveAccessState{}, loginErr
				}
				continue
			}
			return DriveAccessState{}, writeErr
		}

		after, err := c.LookupSharedDriveByID(ctx, driveID, "")
		if err != nil {
			return DriveAccessState{}, &Error{
				Kind:    KindAmbiguousWrite,
				Code:    "access_grant_readback_failed",
				Path:    writePath,
				Message: fmt.Sprintf("access grant upsert for %s on drive %s sent, but confirming state failed", principalType, driveID),
				Cause:   err,
			}
		}
		afterExists, afterRole := findGrantRole(after, principalType, principalID)
		if !afterExists || afterRole != role {
			return DriveAccessState{}, &Error{
				Kind:    KindContractDrift,
				Code:    "access_grant_not_converged",
				Path:    writePath,
				Message: fmt.Sprintf("access grant (%s %q -> %q) on drive %s did not converge after apply", principalType, sanitizeDiagIdent(principalID), role, driveID),
			}
		}
		return canonicalAccessState(after), nil
	}
	return DriveAccessState{}, nil
}

// RevokeDriveAccessGrant surgically revokes one user or group's RBAC grant on
// driveID under driveMu(driveID), preserving all other members and groups.
//
// If driveID no longer exists on the NAS, returns *Error{Kind: KindNotFound}
// wrapping ErrDriveNotFound so provider Delete can detach without deadlocking.
func (c *Client) RevokeDriveAccessGrant(
	ctx context.Context,
	driveID, principalType, principalID, expectedGrantDigest string,
) error {
	if strings.TrimSpace(driveID) == "" || strings.TrimSpace(driveID) != driveID {
		return &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_drive_id",
			Path:    "/drives",
			Message: "drive id must be non-empty without leading or trailing whitespace",
		}
	}
	if err := validatePrincipalType(principalType); err != nil {
		return err
	}
	if strings.TrimSpace(principalID) == "" || strings.TrimSpace(principalID) != principalID {
		return &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_principal_id",
			Path:    "/drives",
			Message: "principal id must be non-empty without leading or trailing whitespace",
		}
	}

	mu := c.driveMu(driveID)
	mu.Lock()
	defer mu.Unlock()

	membersPath := "/drives/" + url.PathEscape(driveID) + "/members"
	groupsPath := "/drives/" + url.PathEscape(driveID) + "/group-permissions"

	const maxGuardedAuthAttempts = 4
	for attempt := 0; attempt < maxGuardedAuthAttempts; attempt++ {
		current, err := c.LookupSharedDriveByID(ctx, driveID, "")
		if err != nil {
			return err
		}
		exists, curRole := findGrantRole(current, principalType, principalID)
		if expectedGrantDigest != "" {
			actual := AccessGrantDigest(driveID, principalType, principalID, exists, curRole)
			if actual != expectedGrantDigest {
				return &Error{
					Kind:    KindPreconditionFailed,
					Code:    "precondition_failed",
					Path:    membersPath,
					Message: fmt.Sprintf("access grant (%s %q) on drive %s changed on the NAS since plan (expected digest %s, got %s)", principalType, sanitizeDiagIdent(principalID), driveID, expectedGrantDigest, actual),
					Detail:  "Re-run plan to refresh grant state before revoking.",
				}
			}
		}
		if !exists {
			return nil
		}

		seenGen := c.currentSessionGen()
		var writePath string
		var writeErr error
		if principalType == PrincipalTypeUser {
			writePath = membersPath
			writeErr = c.callV2Session(ctx, http.MethodPost, membersPath, map[string]any{
				"revokeMemberIds": []string{principalID},
			}, nil)
		} else {
			writePath = groupsPath
			writeErr = c.callV2Session(ctx, http.MethodPost, groupsPath, map[string]any{
				"groupPermissions": []DriveGroup{},
				"revokeGroupIds":   []string{principalID},
			}, nil)
		}
		if writeErr != nil {
			if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(writeErr) {
				if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
					return loginErr
				}
				continue
			}
			// If the drive disappeared between the pre-read and the revoke POST,
			// confirm absence in live inventory and return ErrDriveNotFound so
			// provider Delete can detach cleanly.
			if IsKind(writeErr, KindNotFound) {
				if _, checkErr := c.LookupSharedDriveByID(ctx, driveID, ""); errors.Is(checkErr, ErrDriveNotFound) {
					return checkErr
				}
			}
			return writeErr
		}

		after, err := c.LookupSharedDriveByID(ctx, driveID, "")
		if err != nil {
			return &Error{
				Kind:    KindAmbiguousWrite,
				Code:    "access_grant_readback_failed",
				Path:    writePath,
				Message: fmt.Sprintf("access grant revoke for %s on drive %s sent, but confirming state failed", principalType, driveID),
				Cause:   err,
			}
		}
		if afterExists, _ := findGrantRole(after, principalType, principalID); afterExists {
			return &Error{
				Kind:    KindContractDrift,
				Code:    "access_grant_revoke_not_converged",
				Path:    writePath,
				Message: fmt.Sprintf("access grant (%s %q) on drive %s still present after revoke", principalType, sanitizeDiagIdent(principalID), driveID),
			}
		}
		return nil
	}
	return nil
}

// EffectiveUserAccess summarizes a user's effective access to a shared drive
// across direct grants, expanded group memberships, and implicit Drive admin
// privileges.
type EffectiveUserAccess struct {
	UserID        string   `json:"user_id"`
	Username      string   `json:"username,omitempty"`
	EffectiveRole string   `json:"effective_role"`
	IsDriveAdmin  bool     `json:"is_drive_admin"`
	Sources       []string `json:"sources"`
}

// DriveNFSExport summarizes one NFS client export referencing a shared drive.
type DriveNFSExport struct {
	Client       string `json:"client"`
	Async        bool   `json:"async"`
	Permission   string `json:"permission"`
	NoRootSquash bool   `json:"no_root_squash"`
}

// SharedDriveAccessAnalysis aggregates RBAC grants, expanded group membership,
// implicit Drive admins, NFS exports, global service flags, public share links,
// and exclusivity verifiability for one shared drive.
type SharedDriveAccessAnalysis struct {
	DriveID               string                `json:"drive_id"`
	DriveName             string                `json:"drive_name"`
	ACLState              string                `json:"acl_state"`
	NFSIsolated           bool                  `json:"nfs_isolated"`
	DirectUsers           []DriveMember         `json:"direct_users"`
	DirectGroups          []DriveGroup          `json:"direct_groups"`
	EffectiveUsers        []EffectiveUserAccess `json:"effective_users"`
	ImplicitAdminIDs      []string              `json:"implicit_admin_ids"`
	NFSExports            []DriveNFSExport      `json:"nfs_exports"`
	PublicLinks           []FileSharingLink     `json:"public_links"`
	SMBEnabled            bool                  `json:"smb_enabled"`
	TimeMachineEnabled    bool                  `json:"time_machine_enabled"`
	NFSEnabled            bool                  `json:"nfs_enabled"`
	FileSharingEnabled    bool                  `json:"file_sharing_enabled"`
	AdvancedACLEnabled    bool                  `json:"advanced_acl_enabled"`
	ExclusivityVerifiable bool                  `json:"exclusivity_verifiable"`
	UnverifiableChannels  []string              `json:"unverifiable_channels"`
	KnownGroupIDs         []string              `json:"known_group_ids,omitempty"`
}

// UnverifiableProposedGroups returns sorted unverifiable-channel labels for any
// proposed group ID whose membership is not explicitly known in this analysis.
func (a SharedDriveAccessAnalysis) UnverifiableProposedGroups(proposed []DriveGroup) []string {
	known := make(map[string]bool, len(a.KnownGroupIDs))
	for _, id := range a.KnownGroupIDs {
		known[id] = true
	}
	seen := make(map[string]bool)
	var out []string
	for _, g := range proposed {
		if g.ID == "" || known[g.ID] {
			continue
		}
		ch := "group:" + g.ID + ":membership_unresolvable"
		if !seen[ch] {
			seen[ch] = true
			out = append(out, ch)
		}
	}
	sort.Strings(out)
	return out
}

// GetSharedDriveAccessAnalysis computes effective access and exclusivity
// verifiability for driveID by combining live shared drive RBAC, UniFi OS users
// and groups, Drive groups, NFS exports, and Drive global service settings.
func (c *Client) GetSharedDriveAccessAnalysis(ctx context.Context, driveID string) (SharedDriveAccessAnalysis, error) {
	if strings.TrimSpace(driveID) == "" || strings.TrimSpace(driveID) != driveID {
		return SharedDriveAccessAnalysis{}, &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_drive_id",
			Path:    "/shared",
			Message: "drive id must be non-empty without leading or trailing whitespace",
		}
	}

	drive, err := c.LookupSharedDriveByID(ctx, driveID, "")
	if err != nil {
		return SharedDriveAccessAnalysis{}, err
	}
	users, err := c.ListUsers(ctx)
	if err != nil {
		return SharedDriveAccessAnalysis{}, err
	}
	identityGroups, err := c.ListGroups(ctx)
	if err != nil {
		return SharedDriveAccessAnalysis{}, err
	}

	unverifiableSet := make(map[string]bool)

	var driveGroups []DriveGroupInventory
	if dg, dgErr := c.ListDriveGroups(ctx); dgErr == nil {
		driveGroups = dg
	} else if IsMissingRouteError(dgErr, driveGroupsPath, apiV1Prefix+driveGroupsPath) || IsKind(dgErr, KindAuthFailed) {
		unverifiableSet["drive_groups:unreadable"] = true
	} else {
		return SharedDriveAccessAnalysis{}, dgErr
	}

	nfs, err := c.ReadNFS(ctx)
	if err != nil {
		return SharedDriveAccessAnalysis{}, err
	}

	smb, err := c.GetSMBSettings(ctx)
	if err != nil {
		return SharedDriveAccessAnalysis{}, err
	}
	tm, err := c.GetTimeMachineSettings(ctx)
	if err != nil {
		return SharedDriveAccessAnalysis{}, err
	}

	var nfsSvc NFSServiceSettings
	if ns, nsErr := c.GetNFSServiceSettings(ctx); nsErr == nil {
		nfsSvc = ns
	} else if IsMissingRouteError(nsErr, nfsServiceSettingsPath, apiV1Prefix+nfsServiceSettingsPath) || IsKind(nsErr, KindAuthFailed) {
		unverifiableSet["nfs:service_settings_unreadable"] = true
	} else {
		return SharedDriveAccessAnalysis{}, nsErr
	}

	var fs FileSharingSettings
	if fss, fsErr := c.GetFileSharingSettings(ctx); fsErr == nil {
		fs = fss
	} else if IsMissingRouteError(fsErr, fileSharingInfoPath, apiV1Prefix+fileSharingInfoPath, fileSharingSettingsPath, apiV1Prefix+fileSharingSettingsPath) || IsKind(fsErr, KindAuthFailed) {
		unverifiableSet["file_sharing:settings_unreadable"] = true
	} else {
		return SharedDriveAccessAnalysis{}, fsErr
	}

	var aclSettings ACLSettings
	if as, asErr := c.GetACLSettings(ctx); asErr == nil {
		aclSettings = as
	} else if IsMissingRouteError(asErr, aclSettingsPath, apiV2Prefix+aclSettingsPath) || IsKind(asErr, KindAuthFailed) {
		unverifiableSet["acl:settings_unreadable"] = true
	} else {
		return SharedDriveAccessAnalysis{}, asErr
	}

	var allLinks []FileSharingLink
	if links, linkErr := c.ListFileSharingLinks(ctx); linkErr == nil {
		allLinks = links
	} else if IsMissingRouteError(linkErr, fileSharingLinksPath, apiV1Prefix+fileSharingLinksPath) || IsKind(linkErr, KindAuthFailed) {
		// Any unreadable required channel unconditionally makes exclusivity
		// unverifiable, independent of global file-sharing enablement flags.
		unverifiableSet["file_sharing:links_unreadable"] = true
	} else {
		return SharedDriveAccessAnalysis{}, linkErr
	}

	usersByID := make(map[string]IdentityUser, len(users))
	groupMembers := make(map[string]map[string]bool)
	knownGroupIDs := make(map[string]bool)

	addGroupMember := func(gid, uid string) {
		if groupMembers[gid] == nil {
			groupMembers[gid] = make(map[string]bool)
		}
		if uid != "" {
			groupMembers[gid][uid] = true
		}
	}

	for _, g := range identityGroups {
		if g.MembershipKnown {
			knownGroupIDs[g.UniqueID] = true
			for _, uid := range g.MemberUserIDs {
				addGroupMember(g.UniqueID, uid)
			}
		}
	}
	for _, g := range driveGroups {
		if g.MembershipKnown {
			knownGroupIDs[g.ID] = true
			for _, uid := range g.UserIDs {
				addGroupMember(g.ID, uid)
			}
		}
	}

	var implicitAdminIDs []string
	for _, u := range users {
		usersByID[u.UniqueID] = u
		for _, gid := range u.GroupIDs {
			addGroupMember(gid, u.UniqueID)
		}
		if u.IsDriveAdmin() {
			implicitAdminIDs = append(implicitAdminIDs, u.UniqueID)
		}
	}
	sort.Strings(implicitAdminIDs)

	accessState := canonicalAccessState(drive)

	type effectiveAccum struct {
		userID       string
		username     string
		role         string
		isDriveAdmin bool
		sources      map[string]bool
	}
	effMap := make(map[string]*effectiveAccum)
	ensureEff := func(uid string) *effectiveAccum {
		acc, ok := effMap[uid]
		if !ok {
			u := usersByID[uid]
			acc = &effectiveAccum{
				userID:       uid,
				username:     u.Username,
				isDriveAdmin: u.IsDriveAdmin(),
				sources:      make(map[string]bool),
			}
			effMap[uid] = acc
		}
		return acc
	}

	for _, m := range accessState.Members {
		acc := ensureEff(m.ID)
		acc.role = higherRole(acc.role, m.Role)
		acc.sources["direct"] = true
	}

	for _, g := range accessState.Groups {
		if !knownGroupIDs[g.ID] {
			unverifiableSet["group:"+g.ID+":membership_unresolvable"] = true
			continue
		}
		for uid := range groupMembers[g.ID] {
			acc := ensureEff(uid)
			acc.role = higherRole(acc.role, g.Role)
			acc.sources["group:"+g.ID] = true
		}
	}

	for _, adminID := range implicitAdminIDs {
		acc := ensureEff(adminID)
		acc.isDriveAdmin = true
		acc.role = higherRole(acc.role, RoleAdmin)
		acc.sources["drive_admin"] = true
	}

	effectiveUsers := make([]EffectiveUserAccess, 0, len(effMap))
	for _, acc := range effMap {
		sources := make([]string, 0, len(acc.sources))
		for s := range acc.sources {
			sources = append(sources, s)
		}
		sort.Strings(sources)
		effectiveUsers = append(effectiveUsers, EffectiveUserAccess{
			UserID:        acc.userID,
			Username:      acc.username,
			EffectiveRole: acc.role,
			IsDriveAdmin:  acc.isDriveAdmin,
			Sources:       sources,
		})
	}
	sort.Slice(effectiveUsers, func(i, j int) bool {
		return effectiveUsers[i].UserID < effectiveUsers[j].UserID
	})

	nfsIsolated := drive.NFSIsolated != nil && *drive.NFSIsolated
	nfsExports := []DriveNFSExport{}
	for _, conn := range nfs.Connections {
		for _, sd := range conn.SharedDrives {
			if sd.ID == driveID {
				nfsExports = append(nfsExports, DriveNFSExport{
					Client:       conn.Client,
					Async:        conn.Async,
					Permission:   sd.Permission,
					NoRootSquash: nfsIsolated,
				})
			}
		}
	}
	sort.Slice(nfsExports, func(i, j int) bool {
		if nfsExports[i].Client != nfsExports[j].Client {
			return nfsExports[i].Client < nfsExports[j].Client
		}
		return nfsExports[i].Permission < nfsExports[j].Permission
	})

	aclState := ""
	if drive.ACL != nil {
		aclState = strings.TrimSpace(drive.ACL.State)
	}
	if aclState == "" {
		unverifiableSet["acl:unknown_state"] = true
	} else if !strings.EqualFold(aclState, "rbac") {
		unverifiableSet["acl:non_rbac_state:"+strings.ToLower(aclState)] = true
	}
	if aclSettings.Enabled {
		unverifiableSet["acl:global_advanced_acl_enabled"] = true
	}

	fileSharingEnabled := fs.Enabled || fs.InfoEnabled

	publicLinks := []FileSharingLink{}
	for _, link := range allLinks {
		matched, attributable := matchFileSharingLinkToDrive(link, drive)
		if !attributable {
			unverifiableSet["file_sharing:unattributable_link"] = true
			continue
		}
		if matched {
			publicLinks = append(publicLinks, link)
		}
	}
	sort.Slice(publicLinks, func(i, j int) bool {
		return publicLinks[i].ID < publicLinks[j].ID
	})

	unverifiable := make([]string, 0, len(unverifiableSet))
	for ch := range unverifiableSet {
		unverifiable = append(unverifiable, ch)
	}
	sort.Strings(unverifiable)

	if implicitAdminIDs == nil {
		implicitAdminIDs = []string{}
	}

	knownGroups := make([]string, 0, len(knownGroupIDs))
	for gid := range knownGroupIDs {
		knownGroups = append(knownGroups, gid)
	}
	sort.Strings(knownGroups)

	return SharedDriveAccessAnalysis{
		DriveID:               drive.ID,
		DriveName:             drive.Name,
		ACLState:              aclState,
		NFSIsolated:           nfsIsolated,
		DirectUsers:           accessState.Members,
		DirectGroups:          accessState.Groups,
		EffectiveUsers:        effectiveUsers,
		ImplicitAdminIDs:      implicitAdminIDs,
		NFSExports:            nfsExports,
		PublicLinks:           publicLinks,
		SMBEnabled:            smb.Enabled,
		TimeMachineEnabled:    tm.Enabled,
		NFSEnabled:            nfsSvc.Enabled,
		FileSharingEnabled:    fileSharingEnabled,
		AdvancedACLEnabled:    aclSettings.Enabled,
		ExclusivityVerifiable: len(unverifiable) == 0,
		UnverifiableChannels:  unverifiable,
		KnownGroupIDs:         knownGroups,
	}, nil
}

func matchFileSharingLinkToDrive(link FileSharingLink, drive Drive) (matched bool, attributable bool) {
	if link.DriveID != "" || link.SharedDriveID != "" {
		return link.DriveID == drive.ID || link.SharedDriveID == drive.ID, true
	}
	if link.DriveName != "" {
		return strings.EqualFold(link.DriveName, drive.Name), true
	}
	trimmed := strings.TrimSpace(link.Path)
	if trimmed == "" {
		return false, false
	}
	trimmed = strings.TrimPrefix(trimmed, "/")
	parts := strings.Split(trimmed, "/")
	if len(parts) == 0 || parts[0] == "" {
		return false, false
	}
	if strings.EqualFold(parts[0], "shared") && len(parts) >= 2 && parts[1] != "" {
		return strings.EqualFold(parts[1], drive.Name), true
	}
	if strings.EqualFold(parts[0], "personal") {
		return false, true
	}
	return strings.EqualFold(parts[0], drive.Name), true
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

func applyGroupChanges(current, upserts []DriveGroup, revokes []string) []DriveGroup {
	byID := make(map[string]string, len(current)+len(upserts))
	for _, g := range current {
		byID[g.ID] = g.Role
	}
	for _, g := range upserts {
		byID[g.ID] = g.Role
	}
	for _, id := range revokes {
		delete(byID, id)
	}
	out := make([]DriveGroup, 0, len(byID))
	for id, role := range byID {
		out = append(out, DriveGroup{ID: id, Role: role})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
