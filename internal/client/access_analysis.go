package client

import (
	"context"
	"sort"
	"strings"
)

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
