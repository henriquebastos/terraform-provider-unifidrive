package client

import (
	"context"
	"fmt"
	"net/http"
	"strings"
)

const (
	smbSettingsPath         = "/services/smb/settings"
	smbAdvancedSettingsPath = "/services/smb/advanced-settings"
	timeMachineSettingsPath = "/services/time-machine/settings"
	nfsServiceSettingsPath  = "/services/nfs/settings"
	fileSharingInfoPath     = "/file-sharing/info"
	fileSharingSettingsPath = "/file-sharing/settings"
	fileSharingLinksPath    = "/file-sharing/links"
	aclSettingsPath         = "/acl/settings"
)

// SMBSettings holds the global SMB service state from
// GET /v1/services/smb/settings and GET /v1/services/smb/advanced-settings.
type SMBSettings struct {
	Enabled                     bool   `json:"enabled"`
	PersonalDriveRecycleEnabled bool   `json:"personal_drive_recycle_enabled"`
	PersonalDriveRecycleStatus  string `json:"personal_drive_recycle_status,omitempty"`
}

// TimeMachineSettings holds the global Time Machine service state from
// GET /v1/services/time-machine/settings. Time Machine is global-only in Drive 4.6.4.
type TimeMachineSettings struct {
	Enabled bool `json:"enabled"`
}

// NFSServiceSettings holds the global NFS service enablement state from
// GET /v1/services/nfs/settings.
type NFSServiceSettings struct {
	Enabled bool `json:"enabled"`
}

// FileSharingLink mirrors one public share link returned by
// GET /proxy/drive/api/v1/file-sharing/links.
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

// FileSharingSettings aggregates GET /v1/file-sharing/info,
// GET /v1/file-sharing/settings, and GET /v1/file-sharing/links.
type FileSharingSettings struct {
	InfoEnabled                       bool              `json:"info_enabled"`
	Enabled                           bool              `json:"enabled"`
	NonAdminPersonalDriveGuestUploads bool              `json:"non_admin_personal_drive_guest_uploads"`
	LinksReadable                     bool              `json:"links_readable"`
	Links                             []FileSharingLink `json:"links"`
}

// ACLSettings holds the global Advanced ACL settings from
// GET /proxy/drive/api/v2/acl/settings.
type ACLSettings struct {
	Enabled   bool `json:"enabled"`
	DefaultOn bool `json:"default_on"`
}

// ServicesSummary aggregates all Drive 4.6.4 global file-sharing and protocol
// service settings observed under local session authentication.
type ServicesSummary struct {
	SMB         SMBSettings         `json:"smb"`
	TimeMachine TimeMachineSettings `json:"time_machine"`
	NFS         NFSServiceSettings  `json:"nfs"`
	FileSharing FileSharingSettings `json:"file_sharing"`
	ACL         ACLSettings         `json:"acl"`
}

// GetSMBSettings reads global SMB enablement and advanced recycle settings
// fail-closed from GET /v1/services/smb/settings and
// GET /v1/services/smb/advanced-settings.
func (c *Client) GetSMBSettings(ctx context.Context) (SMBSettings, error) {
	var basic struct {
		Enable *bool `json:"enable"`
	}
	if err := c.callV1(ctx, http.MethodGet, smbSettingsPath, nil, &basic); err != nil {
		return SMBSettings{}, err
	}
	if basic.Enable == nil {
		return SMBSettings{}, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_smb_settings",
			Message: "SMB settings response missing required enable field: read rejected",
			Path:    smbSettingsPath,
		}
	}

	var adv struct {
		PersonalDriveRecycleEnabled *bool  `json:"personalDriveRecycleEnabled"`
		PersonalDriveRecycleStatus  string `json:"personalDriveRecycleStatus"`
	}
	if err := c.callV1(ctx, http.MethodGet, smbAdvancedSettingsPath, nil, &adv); err != nil {
		return SMBSettings{}, err
	}
	if adv.PersonalDriveRecycleEnabled == nil {
		return SMBSettings{}, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_smb_advanced_settings",
			Message: "SMB advanced settings response missing required personalDriveRecycleEnabled field: read rejected",
			Path:    smbAdvancedSettingsPath,
		}
	}

	return SMBSettings{
		Enabled:                     *basic.Enable,
		PersonalDriveRecycleEnabled: *adv.PersonalDriveRecycleEnabled,
		PersonalDriveRecycleStatus:  adv.PersonalDriveRecycleStatus,
	}, nil
}

// GetTimeMachineSettings reads global Time Machine enablement fail-closed from
// GET /v1/services/time-machine/settings.
func (c *Client) GetTimeMachineSettings(ctx context.Context) (TimeMachineSettings, error) {
	var wire struct {
		Enable *bool `json:"enable"`
	}
	if err := c.callV1(ctx, http.MethodGet, timeMachineSettingsPath, nil, &wire); err != nil {
		return TimeMachineSettings{}, err
	}
	if wire.Enable == nil {
		return TimeMachineSettings{}, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_time_machine_settings",
			Message: "Time Machine settings response missing required enable field: read rejected",
			Path:    timeMachineSettingsPath,
		}
	}
	return TimeMachineSettings{Enabled: *wire.Enable}, nil
}

// GetNFSServiceSettings reads global NFS enablement fail-closed from
// GET /v1/services/nfs/settings.
func (c *Client) GetNFSServiceSettings(ctx context.Context) (NFSServiceSettings, error) {
	var wire struct {
		Enable *bool `json:"enable"`
	}
	if err := c.callV1(ctx, http.MethodGet, nfsServiceSettingsPath, nil, &wire); err != nil {
		return NFSServiceSettings{}, err
	}
	if wire.Enable == nil {
		return NFSServiceSettings{}, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_nfs_settings",
			Message: "NFS service settings response missing required enable field: read rejected",
			Path:    nfsServiceSettingsPath,
		}
	}
	return NFSServiceSettings{Enabled: *wire.Enable}, nil
}

// GetFileSharingSettings reads global file sharing enablement from
// GET /v1/file-sharing/info and GET /v1/file-sharing/settings.
func (c *Client) GetFileSharingSettings(ctx context.Context) (FileSharingSettings, error) {
	var info struct {
		Enabled *bool `json:"enabled"`
	}
	if err := c.callV1(ctx, http.MethodGet, fileSharingInfoPath, nil, &info); err != nil {
		return FileSharingSettings{}, err
	}
	if info.Enabled == nil {
		return FileSharingSettings{}, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_file_sharing_info",
			Message: "file-sharing info response missing required enabled field: read rejected",
			Path:    fileSharingInfoPath,
		}
	}

	var settings struct {
		Enabled                           *bool `json:"enabled"`
		NonAdminPersonalDriveGuestUploads *bool `json:"nonAdminPersonalDriveGuestUploads"`
	}
	if err := c.callV1(ctx, http.MethodGet, fileSharingSettingsPath, nil, &settings); err != nil {
		return FileSharingSettings{}, err
	}
	if settings.Enabled == nil || settings.NonAdminPersonalDriveGuestUploads == nil {
		return FileSharingSettings{}, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_file_sharing_settings",
			Message: "file-sharing settings response missing required enabled or nonAdminPersonalDriveGuestUploads field: read rejected",
			Path:    fileSharingSettingsPath,
		}
	}

	return FileSharingSettings{
		InfoEnabled:                       *info.Enabled,
		Enabled:                           *settings.Enabled,
		NonAdminPersonalDriveGuestUploads: *settings.NonAdminPersonalDriveGuestUploads,
		Links:                             []FileSharingLink{},
	}, nil
}

// ListFileSharingLinks reads all public file sharing links fail-closed from
// GET /v1/file-sharing/links.
func (c *Client) ListFileSharingLinks(ctx context.Context) ([]FileSharingLink, error) {
	var raw []*FileSharingLink
	if err := c.callV1(ctx, http.MethodGet, fileSharingLinksPath, nil, &raw); err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_file_sharing_links",
			Message: "file-sharing links response missing data array: read rejected",
			Path:    fileSharingLinksPath,
		}
	}
	out := make([]FileSharingLink, 0, len(raw))
	seen := make(map[string]bool, len(raw))
	for _, lp := range raw {
		if lp == nil {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_file_sharing_links",
				Message: "file-sharing links response contains null entry: read rejected",
				Path:    fileSharingLinksPath,
			}
		}
		l := *lp
		if strings.TrimSpace(l.ID) == "" {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_file_sharing_links",
				Message: "file-sharing link entry has empty id: read rejected",
				Path:    fileSharingLinksPath,
			}
		}
		if seen[l.ID] {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_file_sharing_links",
				Message: fmt.Sprintf("duplicate file-sharing link id %q: read rejected", sanitizeDiagIdent(l.ID)),
				Path:    fileSharingLinksPath,
			}
		}
		seen[l.ID] = true
		out = append(out, l)
	}
	return out, nil
}

// GetACLSettings reads global Advanced ACL settings fail-closed from
// GET /proxy/drive/api/v2/acl/settings (session-only).
func (c *Client) GetACLSettings(ctx context.Context) (ACLSettings, error) {
	var wire struct {
		Enable    *bool `json:"enable"`
		DefaultOn *bool `json:"defaultOn"`
	}
	if err := c.callV2Session(ctx, http.MethodGet, aclSettingsPath, nil, &wire); err != nil {
		return ACLSettings{}, err
	}
	if wire.Enable == nil || wire.DefaultOn == nil {
		return ACLSettings{}, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_acl_settings",
			Message: "ACL settings response missing required enable or defaultOn field: read rejected",
			Path:    aclSettingsPath,
		}
	}
	return ACLSettings{
		Enabled:   *wire.Enable,
		DefaultOn: *wire.DefaultOn,
	}, nil
}

// GetServicesSummary reads SMB, Time Machine, NFS, File Sharing (info, settings,
// and links), and global Advanced ACL settings from Drive 4.6.4 under local
// session authentication. Fails closed on any unexpected error or contract drift.
func (c *Client) GetServicesSummary(ctx context.Context) (ServicesSummary, error) {
	smb, err := c.GetSMBSettings(ctx)
	if err != nil {
		return ServicesSummary{}, err
	}
	tm, err := c.GetTimeMachineSettings(ctx)
	if err != nil {
		return ServicesSummary{}, err
	}
	nfs, err := c.GetNFSServiceSettings(ctx)
	if err != nil {
		return ServicesSummary{}, err
	}
	fs, err := c.GetFileSharingSettings(ctx)
	if err != nil {
		return ServicesSummary{}, err
	}
	links, err := c.ListFileSharingLinks(ctx)
	if err != nil {
		return ServicesSummary{}, err
	}
	fs.LinksReadable = true
	fs.Links = links

	acl, err := c.GetACLSettings(ctx)
	if err != nil {
		return ServicesSummary{}, err
	}
	return ServicesSummary{
		SMB:         smb,
		TimeMachine: tm,
		NFS:         nfs,
		FileSharing: fs,
		ACL:         acl,
	}, nil
}
