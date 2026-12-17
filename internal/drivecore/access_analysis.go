package drivecore

import (
	"fmt"
	"sort"
	"strings"
)

// FileSharingLink represents one public share link returned by the NAS.
type FileSharingLink struct {
	ID            string `json:"id"`
	Type          string `json:"type,omitempty"`
	Path          string `json:"path,omitempty"`
	DriveID       string `json:"driveId,omitempty"`
	SharedDriveID string `json:"sharedDriveId,omitempty"`
	DriveName     string `json:"driveName,omitempty"`
	ExpiresAt     string `json:"expiresAt,omitempty"`
	AccessLimit   *int   `json:"accessLimit,omitempty"`
	UploadEnabled bool   `json:"uploadEnabled,omitempty"`
	HasPassword   bool   `json:"hasPassword,omitempty"`
	Status        string `json:"status,omitempty"`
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

// AccessUserRole captures the system-role fields needed for Drive admin
// precedence evaluation.
type AccessUserRole struct {
	Name       string
	SystemRole bool
}

// AccessUser is the pure projection of a UniFi OS user needed for effective
// access analysis.
type AccessUser struct {
	ID          string
	Username    string
	GroupIDs    []string
	Roles       []AccessUserRole
	Permissions map[string][]string
}

// IsDriveAdmin reports whether permissions/roles grant administrative
// privileges over UniFi Drive. When drive.management permissions are present,
// they are authoritative (explicit non-admin permissions are never overridden
// by role display names). Otherwise, fallback is restricted strictly to
// verified privileged system roles (SystemRole == true).
func IsDriveAdmin(permissions map[string][]string, roles []AccessUserRole) bool {
	if perms, hasDrivePerm := permissions["drive.management"]; hasDrivePerm {
		for _, p := range perms {
			switch strings.ToLower(strings.TrimSpace(p)) {
			case "admin", "super_admin", "owner":
				return true
			}
		}
		return false
	}
	for _, r := range roles {
		if !r.SystemRole {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(r.Name)) {
		case "owner", "super admin", "super_admin", "drive admin", "drive_admin":
			return true
		}
	}
	return false
}

// IsDriveAdmin reports whether u holds administrative privileges over UniFi Drive.
func (u AccessUser) IsDriveAdmin() bool {
	return IsDriveAdmin(u.Permissions, u.Roles)
}

// AccessGroup is the pure projection of a UniFi OS or Drive group needed for
// group-membership expansion, preserving unknown vs known-empty membership.
type AccessGroup struct {
	ID              string
	MemberUserIDs   []string
	MembershipKnown bool
}

// AccessInputs bundles all facts gathered by the imperative shell for pure
// effective access and exclusivity analysis.
type AccessInputs struct {
	Drive                Drive
	Users                []AccessUser
	IdentityGroups       []AccessGroup
	DriveGroups          []AccessGroup
	NFS                  NFSSettings
	PublicLinks          []FileSharingLink
	SMBEnabled           bool
	TimeMachineEnabled   bool
	NFSEnabled           bool
	FileSharingEnabled   bool
	AdvancedACLEnabled   bool
	UnverifiableChannels []string
}

// AnalyzeAccess computes effective users, implicit Drive admins, NFS exports,
// attributed public links, and exclusivity verifiability purely from in.
func AnalyzeAccess(in AccessInputs) SharedDriveAccessAnalysis {
	unverifiableSet := make(map[string]bool, len(in.UnverifiableChannels))
	for _, ch := range in.UnverifiableChannels {
		if ch != "" {
			unverifiableSet[ch] = true
		}
	}

	usersByID := make(map[string]AccessUser, len(in.Users))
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

	for _, g := range in.IdentityGroups {
		if g.MembershipKnown {
			knownGroupIDs[g.ID] = true
			for _, uid := range g.MemberUserIDs {
				addGroupMember(g.ID, uid)
			}
		}
	}
	for _, g := range in.DriveGroups {
		if g.MembershipKnown {
			knownGroupIDs[g.ID] = true
			for _, uid := range g.MemberUserIDs {
				addGroupMember(g.ID, uid)
			}
		}
	}

	var implicitAdminIDs []string
	for _, u := range in.Users {
		usersByID[u.ID] = u
		for _, gid := range u.GroupIDs {
			addGroupMember(gid, u.ID)
		}
		if u.IsDriveAdmin() {
			implicitAdminIDs = append(implicitAdminIDs, u.ID)
		}
	}
	sort.Strings(implicitAdminIDs)

	accessState := CanonicalAccessState(in.Drive)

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
		acc.role = HigherRole(acc.role, m.Role)
		acc.sources["direct"] = true
	}

	for _, g := range accessState.Groups {
		if !knownGroupIDs[g.ID] {
			unverifiableSet["group:"+g.ID+":membership_unresolvable"] = true
			continue
		}
		for uid := range groupMembers[g.ID] {
			acc := ensureEff(uid)
			acc.role = HigherRole(acc.role, g.Role)
			acc.sources["group:"+g.ID] = true
		}
	}

	for _, adminID := range implicitAdminIDs {
		acc := ensureEff(adminID)
		acc.isDriveAdmin = true
		acc.role = HigherRole(acc.role, RoleAdmin)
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

	nfsIsolated := in.Drive.NFSIsolated != nil && *in.Drive.NFSIsolated
	nfsExports := []DriveNFSExport{}
	for _, conn := range in.NFS.Connections {
		for _, sd := range conn.SharedDrives {
			if sd.ID == in.Drive.ID {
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
	if in.Drive.ACL != nil {
		aclState = strings.TrimSpace(in.Drive.ACL.State)
	}
	if aclState == "" {
		unverifiableSet["acl:unknown_state"] = true
	} else if !strings.EqualFold(aclState, "rbac") {
		unverifiableSet["acl:non_rbac_state:"+strings.ToLower(aclState)] = true
	}
	if in.AdvancedACLEnabled {
		unverifiableSet["acl:global_advanced_acl_enabled"] = true
	}

	publicLinks := []FileSharingLink{}
	for _, link := range in.PublicLinks {
		matched, attributable := matchFileSharingLinkToDrive(link, in.Drive)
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
		DriveID:               in.Drive.ID,
		DriveName:             in.Drive.Name,
		ACLState:              aclState,
		NFSIsolated:           nfsIsolated,
		DirectUsers:           accessState.Members,
		DirectGroups:          accessState.Groups,
		EffectiveUsers:        effectiveUsers,
		ImplicitAdminIDs:      implicitAdminIDs,
		NFSExports:            nfsExports,
		PublicLinks:           publicLinks,
		SMBEnabled:            in.SMBEnabled,
		TimeMachineEnabled:    in.TimeMachineEnabled,
		NFSEnabled:            in.NFSEnabled,
		FileSharingEnabled:    in.FileSharingEnabled,
		AdvancedACLEnabled:    in.AdvancedACLEnabled,
		ExclusivityVerifiable: len(unverifiable) == 0,
		UnverifiableChannels:  unverifiable,
		KnownGroupIDs:         knownGroups,
	}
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

// ExclusivityGapKind classifies a condition that prevents proving exclusive
// RBAC access to a shared drive.
type ExclusivityGapKind string

const (
	ExclusivityGapUnverifiableChannels ExclusivityGapKind = "unverifiable_channels"
	ExclusivityGapNFSExports           ExclusivityGapKind = "nfs_exports"
	ExclusivityGapPublicLinks          ExclusivityGapKind = "public_links"
)

// ExclusivityGap describes one concrete reason why exclusive RBAC access could
// not be proven for a shared drive.
type ExclusivityGap struct {
	Kind     ExclusivityGapKind
	Channels []string
	Exports  []DriveNFSExport
	Count    int
	Summary  string
}

// EvaluateExclusivityProof evaluates whether a shared drive's RBAC access is
// provably exclusive given its live access analysis and any proposed group
// grants. Returns nil when exclusivity is fully proven.
func EvaluateExclusivityProof(analysis SharedDriveAccessAnalysis, proposedGroups []DriveGroup) []ExclusivityGap {
	unverifiableSet := make(map[string]bool, len(analysis.UnverifiableChannels))
	for _, ch := range analysis.UnverifiableChannels {
		unverifiableSet[ch] = true
	}
	for _, ch := range analysis.UnverifiableProposedGroups(proposedGroups) {
		unverifiableSet[ch] = true
	}
	unverifiable := make([]string, 0, len(unverifiableSet))
	for ch := range unverifiableSet {
		unverifiable = append(unverifiable, ch)
	}
	sort.Strings(unverifiable)

	var gaps []ExclusivityGap
	if !analysis.ExclusivityVerifiable || len(unverifiable) > 0 {
		gaps = append(gaps, ExclusivityGap{
			Kind:     ExclusivityGapUnverifiableChannels,
			Channels: unverifiable,
			Summary:  fmt.Sprintf("access exclusivity is not fully verifiable (unverifiable channels: %s)", strings.Join(unverifiable, ", ")),
		})
	}
	if len(analysis.NFSExports) > 0 {
		clients := make([]string, 0, len(analysis.NFSExports))
		exports := make([]DriveNFSExport, len(analysis.NFSExports))
		copy(exports, analysis.NFSExports)
		for _, e := range exports {
			clients = append(clients, fmt.Sprintf("%s (%s)", e.Client, e.Permission))
		}
		gaps = append(gaps, ExclusivityGap{
			Kind:    ExclusivityGapNFSExports,
			Exports: exports,
			Count:   len(exports),
			Summary: fmt.Sprintf("active NFS exports exist outside RBAC: %s", strings.Join(clients, ", ")),
		})
	}
	if len(analysis.PublicLinks) > 0 {
		gaps = append(gaps, ExclusivityGap{
			Kind:    ExclusivityGapPublicLinks,
			Count:   len(analysis.PublicLinks),
			Summary: fmt.Sprintf("%d active public file-sharing link(s) are attributed to this shared drive", len(analysis.PublicLinks)),
		})
	}
	return gaps
}
