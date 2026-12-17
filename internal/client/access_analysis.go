package client

import (
	"context"
	"strings"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/drivecore"
)

// Access analysis domain types re-exported from internal/drivecore as aliases.
type (
	EffectiveUserAccess       = drivecore.EffectiveUserAccess
	DriveNFSExport            = drivecore.DriveNFSExport
	SharedDriveAccessAnalysis = drivecore.SharedDriveAccessAnalysis
)

// GetSharedDriveAccessAnalysis gathers live shared drive RBAC, UniFi OS users
// and groups, Drive groups, NFS exports, global service flags, and public
// links, then delegates pure effective-access and exclusivity-verifiability
// computation to drivecore.AnalyzeAccess.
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

	var unverifiable []string

	var driveGroups []DriveGroupInventory
	if dg, dgErr := c.ListDriveGroups(ctx); dgErr == nil {
		driveGroups = dg
	} else if IsMissingRouteError(dgErr, driveGroupsPath, apiV1Prefix+driveGroupsPath) || IsKind(dgErr, KindAuthFailed) {
		unverifiable = append(unverifiable, "drive_groups:unreadable")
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
		unverifiable = append(unverifiable, "nfs:service_settings_unreadable")
	} else {
		return SharedDriveAccessAnalysis{}, nsErr
	}

	var fs FileSharingSettings
	if fss, fsErr := c.GetFileSharingSettings(ctx); fsErr == nil {
		fs = fss
	} else if IsMissingRouteError(fsErr, fileSharingInfoPath, apiV1Prefix+fileSharingInfoPath, fileSharingSettingsPath, apiV1Prefix+fileSharingSettingsPath) || IsKind(fsErr, KindAuthFailed) {
		unverifiable = append(unverifiable, "file_sharing:settings_unreadable")
	} else {
		return SharedDriveAccessAnalysis{}, fsErr
	}

	var aclSettings ACLSettings
	if as, asErr := c.GetACLSettings(ctx); asErr == nil {
		aclSettings = as
	} else if IsMissingRouteError(asErr, aclSettingsPath, apiV2Prefix+aclSettingsPath) || IsKind(asErr, KindAuthFailed) {
		unverifiable = append(unverifiable, "acl:settings_unreadable")
	} else {
		return SharedDriveAccessAnalysis{}, asErr
	}

	var allLinks []FileSharingLink
	if links, linkErr := c.ListFileSharingLinks(ctx); linkErr == nil {
		allLinks = links
	} else if IsMissingRouteError(linkErr, fileSharingLinksPath, apiV1Prefix+fileSharingLinksPath) || IsKind(linkErr, KindAuthFailed) {
		// Any unreadable required channel unconditionally makes exclusivity
		// unverifiable, independent of global file-sharing enablement flags.
		unverifiable = append(unverifiable, "file_sharing:links_unreadable")
	} else {
		return SharedDriveAccessAnalysis{}, linkErr
	}

	accessUsers := make([]drivecore.AccessUser, 0, len(users))
	for _, u := range users {
		roles := make([]drivecore.AccessUserRole, len(u.Roles))
		for i, r := range u.Roles {
			roles[i] = drivecore.AccessUserRole{Name: r.Name, SystemRole: r.SystemRole}
		}
		accessUsers = append(accessUsers, drivecore.AccessUser{
			ID:          u.UniqueID,
			Username:    u.Username,
			GroupIDs:    u.GroupIDs,
			Roles:       roles,
			Permissions: u.Permissions,
		})
	}

	accessIdentityGroups := make([]drivecore.AccessGroup, 0, len(identityGroups))
	for _, g := range identityGroups {
		accessIdentityGroups = append(accessIdentityGroups, drivecore.AccessGroup{
			ID:              g.UniqueID,
			MemberUserIDs:   g.MemberUserIDs,
			MembershipKnown: g.MembershipKnown,
		})
	}

	accessDriveGroups := make([]drivecore.AccessGroup, 0, len(driveGroups))
	for _, g := range driveGroups {
		accessDriveGroups = append(accessDriveGroups, drivecore.AccessGroup{
			ID:              g.ID,
			MemberUserIDs:   g.UserIDs,
			MembershipKnown: g.MembershipKnown,
		})
	}

	return drivecore.AnalyzeAccess(drivecore.AccessInputs{
		Drive:                drive,
		Users:                accessUsers,
		IdentityGroups:       accessIdentityGroups,
		DriveGroups:          accessDriveGroups,
		NFS:                  nfs,
		PublicLinks:          allLinks,
		SMBEnabled:           smb.Enabled,
		TimeMachineEnabled:   tm.Enabled,
		NFSEnabled:           nfsSvc.Enabled,
		FileSharingEnabled:   fs.Enabled || fs.InfoEnabled,
		AdvancedACLEnabled:   aclSettings.Enabled,
		UnverifiableChannels: unverifiable,
	}), nil
}
