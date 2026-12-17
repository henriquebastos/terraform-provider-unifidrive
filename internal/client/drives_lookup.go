package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// ListDrives returns every drive, including those in NFS isolated mode.
// Same request as the web UI: GET /drives?expand=...&includeNFSIsolated=true.
// A real NAS answers {"drives":[...]} WITHOUT the {err,type,data} envelope.
func (c *Client) ListDrives(ctx context.Context) ([]Drive, error) {
	q := url.Values{}
	q.Set("expand", "*,groups")
	q.Set("includeNFSIsolated", "true")
	var r drivesResponse
	if err := c.call(ctx, http.MethodGet, "/drives?"+q.Encode(), nil, &r); err != nil {
		return nil, err
	}
	// Missing or null: a failed read, never "no drives at all".
	if r.Drives == nil {
		return nil, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "read",
			Message: "response without drives: read rejected",
			Path:    "/drives",
		}
	}
	seenIDs := make(map[string]bool, len(r.Drives))
	for i := range r.Drives {
		d := &r.Drives[i]
		if strings.TrimSpace(d.ID) == "" || strings.TrimSpace(d.ID) != d.ID {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_inventory",
				Message: "drive inventory entry has empty or whitespace-padded id: read rejected",
				Path:    "/drives",
			}
		}
		if seenIDs[d.ID] {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_inventory",
				Message: fmt.Sprintf("duplicate drive id %q in inventory: read rejected", d.ID),
				Path:    "/drives",
			}
		}
		if d.Usage < 0 {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_inventory",
				Message: fmt.Sprintf("drive %q reported negative usage %d: read rejected", d.ID, d.Usage),
				Path:    "/drives",
			}
		}
		seenIDs[d.ID] = true
		normalizeDriveEncryptionFields(d)
	}
	return r.Drives, nil
}

// ListSharedDrives returns all shared drives from GET /proxy/drive/api/v1/shared
// (enveloped collection {data:[...]}), carrying Drive 4.6.4 rich fields
// (members, groups, quota, usage, sambaRecycleEnabled, security, snapshot,
// encryptionStatus, encryptionMigrating, nfsIsolated, storagePoolId).
//
// Authoritative /shared reads fail closed with KindContractDrift if members or
// groups arrays are missing/null, contain null entries, duplicate principal IDs,
// or invalid RBAC roles.
func (c *Client) ListSharedDrives(ctx context.Context) ([]Drive, error) {
	var raw []*sharedDriveWire
	if err := c.callV1(ctx, http.MethodGet, "/shared", nil, &raw); err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_shared_inventory",
			Message: "response without shared drives: read rejected",
			Path:    "/shared",
		}
	}
	out := make([]Drive, 0, len(raw))
	seenIDs := make(map[string]bool, len(raw))
	for _, wp := range raw {
		if wp == nil {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_shared_inventory",
				Message: "shared drive inventory contains null entry: read rejected",
				Path:    "/shared",
			}
		}
		d := wp.Drive
		if strings.TrimSpace(d.ID) == "" || strings.TrimSpace(d.ID) != d.ID {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_shared_inventory",
				Message: "shared drive entry has empty or whitespace-padded id: read rejected",
				Path:    "/shared",
			}
		}
		if seenIDs[d.ID] {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_shared_inventory",
				Message: fmt.Sprintf("duplicate shared drive id %q in inventory: read rejected", d.ID),
				Path:    "/shared",
			}
		}
		if d.UsageKnown && d.Usage < 0 {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_shared_inventory",
				Message: fmt.Sprintf("shared drive %q reported negative usage %d: read rejected", d.ID, d.Usage),
				Path:    "/shared",
			}
		}
		if wp.RawMembers == nil {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_shared_inventory",
				Message: fmt.Sprintf("shared drive %q missing explicit members array: read rejected", d.ID),
				Path:    "/shared",
			}
		}
		if wp.RawGroups == nil {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_shared_inventory",
				Message: fmt.Sprintf("shared drive %q missing explicit groups array: read rejected", d.ID),
				Path:    "/shared",
			}
		}
		members := make([]DriveMember, 0, len(wp.RawMembers))
		seenMembers := make(map[string]bool, len(wp.RawMembers))
		for _, mp := range wp.RawMembers {
			if mp == nil || strings.TrimSpace(mp.ID) == "" || strings.TrimSpace(mp.ID) != mp.ID {
				return nil, &Error{
					Kind:    KindContractDrift,
					Status:  http.StatusOK,
					Code:    "invalid_shared_inventory",
					Message: fmt.Sprintf("shared drive %q contains null, empty, or whitespace-padded member entry: read rejected", d.ID),
					Path:    "/shared",
				}
			}
			if seenMembers[mp.ID] {
				return nil, &Error{
					Kind:    KindContractDrift,
					Status:  http.StatusOK,
					Code:    "invalid_shared_inventory",
					Message: fmt.Sprintf("shared drive %q contains duplicate member id %q: read rejected", d.ID, sanitizeDiagIdent(mp.ID)),
					Path:    "/shared",
				}
			}
			if err := ValidateDriveRole(mp.Role); err != nil {
				return nil, &Error{
					Kind:    KindContractDrift,
					Status:  http.StatusOK,
					Code:    "invalid_shared_inventory",
					Message: fmt.Sprintf("shared drive %q contains member with invalid role %q: read rejected", d.ID, sanitizeDiagIdent(mp.Role)),
					Path:    "/shared",
				}
			}
			seenMembers[mp.ID] = true
			members = append(members, *mp)
		}
		groups := make([]DriveGroup, 0, len(wp.RawGroups))
		seenGroups := make(map[string]bool, len(wp.RawGroups))
		for _, gp := range wp.RawGroups {
			if gp == nil || strings.TrimSpace(gp.ID) == "" || strings.TrimSpace(gp.ID) != gp.ID {
				return nil, &Error{
					Kind:    KindContractDrift,
					Status:  http.StatusOK,
					Code:    "invalid_shared_inventory",
					Message: fmt.Sprintf("shared drive %q contains null, empty, or whitespace-padded group entry: read rejected", d.ID),
					Path:    "/shared",
				}
			}
			if seenGroups[gp.ID] {
				return nil, &Error{
					Kind:    KindContractDrift,
					Status:  http.StatusOK,
					Code:    "invalid_shared_inventory",
					Message: fmt.Sprintf("shared drive %q contains duplicate group id %q: read rejected", d.ID, sanitizeDiagIdent(gp.ID)),
					Path:    "/shared",
				}
			}
			if err := ValidateDriveRole(gp.Role); err != nil {
				return nil, &Error{
					Kind:    KindContractDrift,
					Status:  http.StatusOK,
					Code:    "invalid_shared_inventory",
					Message: fmt.Sprintf("shared drive %q contains group with invalid role %q: read rejected", d.ID, sanitizeDiagIdent(gp.Role)),
					Path:    "/shared",
				}
			}
			seenGroups[gp.ID] = true
			groups = append(groups, *gp)
		}
		if d.Type == "" {
			d.Type = "shared"
		} else if d.Type != "shared" {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_shared_inventory",
				Message: fmt.Sprintf("drive %q in /shared reported non-shared type %q: read rejected", d.ID, d.Type),
				Path:    "/shared",
			}
		}
		d.Members = members
		d.MembersKnown = true
		d.Groups = groups
		d.GroupsKnown = true
		normalizeDriveEncryptionFields(&d)
		if d.Protections.SnapshotEnabled == nil && d.Snapshot != nil {
			enabled := d.Snapshot.SettingID != nil || d.Snapshot.MaxCount > 0 || d.Snapshot.Schedule.Enable
			d.Protections.SnapshotEnabled = &enabled
		}
		seenIDs[d.ID] = true
		out = append(out, d)
	}
	return out, nil
}

// ListEnrichedDrives combines GET /v1/drives with GET /v1/shared while
// enforcing bidirectional inventory consistency (type, name, storagePoolId,
// and exact shared drive ID set) whenever /v1/shared is available.
//
// Only a confirmed route-absent response (HTTP 404/405) on /v1/shared falls
// back to returning the /v1/drives inventory alone with sharedAvailable=false.
// Any other error or inventory discrepancy fails closed.
func (c *Client) ListEnrichedDrives(ctx context.Context) ([]Drive, bool, error) {
	allDrives, err := c.ListDrives(ctx)
	if err != nil {
		return nil, false, err
	}
	sharedDrives, sharedErr := c.ListSharedDrives(ctx)
	if sharedErr != nil {
		if IsMissingRouteError(sharedErr, "/shared", apiV1Prefix+"/shared") {
			return allDrives, false, nil
		}
		return nil, false, sharedErr
	}

	sharedByID := make(map[string]Drive, len(sharedDrives))
	for _, sd := range sharedDrives {
		sharedByID[sd.ID] = sd
	}

	out := make([]Drive, 0, len(allDrives))
	seenShared := make(map[string]bool, len(sharedDrives))
	for _, d := range allDrives {
		sd, inShared := sharedByID[d.ID]
		if inShared {
			merged, mergeErr := mergeDriveWithShared(d, sd)
			if mergeErr != nil {
				return nil, false, mergeErr
			}
			seenShared[d.ID] = true
			out = append(out, merged)
			continue
		}
		if d.Type == "shared" {
			return nil, false, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "shared_inventory_mismatch",
				Path:    "/shared",
				Message: fmt.Sprintf("shared drive %q present in /drives but missing from /shared inventory", d.ID),
			}
		}
		out = append(out, d)
	}
	for _, sd := range sharedDrives {
		if !seenShared[sd.ID] {
			return nil, false, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "shared_inventory_mismatch",
				Path:    "/shared",
				Message: fmt.Sprintf("shared drive %q present in /shared but missing from /drives inventory", sd.ID),
			}
		}
	}
	return out, true, nil
}

// SharedDriveByID returns the enriched shared drive matching id by combining
// GET /v1/drives and GET /v1/shared.
func (c *Client) SharedDriveByID(ctx context.Context, id string) (Drive, error) {
	return c.LookupSharedDriveByID(ctx, id, "")
}

// LookupSharedDriveByID combines GET /v1/drives and GET /v1/shared for a
// single shared drive ID. If absent and expectedName matches another drive
// case-insensitively, returns KindIdentityMismatch with ConflictingID.
func (c *Client) LookupSharedDriveByID(ctx context.Context, id, expectedName string) (Drive, error) {
	d, _, err := c.lookupSharedDriveWithInventory(ctx, id, expectedName)
	return d, err
}

func (c *Client) lookupSharedDriveWithInventory(ctx context.Context, id, expectedName string) (Drive, []Drive, error) {
	allDrives, err := c.ListDrives(ctx)
	if err != nil {
		return Drive{}, nil, err
	}
	sharedDrives, err := c.ListSharedDrives(ctx)
	if err != nil {
		return Drive{}, nil, err
	}

	var fromAll *Drive
	for i := range allDrives {
		if allDrives[i].ID == id {
			fromAll = &allDrives[i]
			break
		}
	}
	var fromShared *Drive
	for i := range sharedDrives {
		if sharedDrives[i].ID == id {
			fromShared = &sharedDrives[i]
			break
		}
	}

	if fromAll != nil && fromAll.Type != "shared" && fromShared == nil {
		return Drive{}, allDrives, &Error{
			Kind:    KindUnsupported,
			Code:    "not_shared",
			Path:    "/shared",
			Message: fmt.Sprintf("%s is not a shared drive (type %q)", id, fromAll.Type),
		}
	}
	if fromAll != nil && fromShared != nil {
		merged, mergeErr := mergeDriveWithShared(*fromAll, *fromShared)
		if mergeErr != nil {
			return Drive{}, allDrives, mergeErr
		}
		return merged, allDrives, nil
	}
	if fromShared != nil {
		return Drive{}, allDrives, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "shared_inventory_mismatch",
			Path:    "/shared",
			Message: fmt.Sprintf("shared drive %q present in /shared but missing from /drives inventory", id),
		}
	}
	if fromAll != nil {
		return Drive{}, allDrives, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "shared_inventory_mismatch",
			Path:    "/shared",
			Message: fmt.Sprintf("shared drive %q present in /drives but missing from /shared inventory", id),
		}
	}

	if expectedName != "" {
		for _, other := range allDrives {
			if strings.EqualFold(other.Name, expectedName) {
				return Drive{}, allDrives, &Error{
					Kind:          KindIdentityMismatch,
					Code:          "identity_mismatch",
					Path:          "/shared",
					ConflictingID: other.ID,
					Message:       fmt.Sprintf("drive id %q not found, but another drive named %q exists with id %q", id, other.Name, other.ID),
					Detail:        fmt.Sprintf("Another drive with the same name exists under id %q; refusing to adopt it automatically.", other.ID),
				}
			}
		}
		for _, other := range sharedDrives {
			if strings.EqualFold(other.Name, expectedName) {
				return Drive{}, allDrives, &Error{
					Kind:          KindIdentityMismatch,
					Code:          "identity_mismatch",
					Path:          "/shared",
					ConflictingID: other.ID,
					Message:       fmt.Sprintf("drive id %q not found, but another drive named %q exists with id %q", id, other.Name, other.ID),
					Detail:        fmt.Sprintf("Another drive with the same name exists under id %q; refusing to adopt it automatically.", other.ID),
				}
			}
		}
	}

	return Drive{}, allDrives, &Error{
		Kind:    KindNotFound,
		Code:    "not_found",
		Path:    "/shared",
		Message: fmt.Sprintf("shared drive id %q not found", id),
		Cause:   ErrDriveNotFound,
	}
}

// GetBlacklist fetches the list of OS/service-reserved share names from
// GET /proxy/drive/api/v1/blacklist. Hardware verification on UNAS Pro
// (UniFi OS 6.0.20 / Drive 4.6.4) confirmed this route succeeds under both
// API key and local session authentication. Rejects missing/null data or any
// null/blank entry with KindContractDrift.
func (c *Client) GetBlacklist(ctx context.Context) ([]string, error) {
	var rawNames []*string
	if err := c.callV1AllowAPIKey(ctx, http.MethodGet, "/blacklist", nil, &rawNames); err != nil {
		return nil, err
	}
	if rawNames == nil {
		return nil, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_blacklist",
			Message: "response without blacklist entries: read rejected",
			Path:    "/blacklist",
		}
	}
	names := make([]string, 0, len(rawNames))
	for _, entry := range rawNames {
		if entry == nil || strings.TrimSpace(*entry) == "" {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_blacklist",
				Message: "blacklist contains null or blank entry: read rejected",
				Path:    "/blacklist",
			}
		}
		names = append(names, *entry)
	}
	return names, nil
}

// DriveByName returns the drive with this name, or an error if there is
// none or more than one.
func (c *Client) DriveByName(ctx context.Context, name string) (Drive, error) {
	ds, err := c.ListDrives(ctx)
	if err != nil {
		return Drive{}, err
	}
	var found []Drive
	for _, d := range ds {
		if d.Name == name {
			found = append(found, d)
		}
	}
	switch len(found) {
	case 0:
		return Drive{}, &Error{
			Kind:    KindNotFound,
			Code:    "not_found",
			Message: fmt.Sprintf("no drive named %q", name),
			Path:    "/drives",
			Cause:   ErrDriveNotFound,
		}
	case 1:
		return found[0], nil
	default:
		return Drive{}, &Error{
			Kind:    KindConflict,
			Code:    "ambiguous_name",
			Message: fmt.Sprintf("%d drives named %q", len(found), name),
			Path:    "/drives",
		}
	}
}

// DriveByID returns the drive with this id, or a *Error with KindNotFound
// (matching ErrDriveNotFound via errors.Is).
func (c *Client) DriveByID(ctx context.Context, id string) (Drive, error) {
	return c.LookupDriveByID(ctx, id, "")
}

// LookupDriveByID looks up a drive by ID in a fresh NAS inventory. If id is
// absent and expectedName is non-empty and matches another drive
// case-insensitively, it returns *Error{Kind: KindIdentityMismatch,
// ConflictingID: other.ID} so callers can distinguish replacement from simple
// disappearance. Otherwise it returns *Error{Kind: KindNotFound} wrapping
// ErrDriveNotFound.
func (c *Client) LookupDriveByID(ctx context.Context, id, expectedName string) (Drive, error) {
	ds, err := c.ListDrives(ctx)
	if err != nil {
		return Drive{}, err
	}
	for _, d := range ds {
		if d.ID == id {
			return d, nil
		}
	}
	if expectedName != "" {
		for _, other := range ds {
			if strings.EqualFold(other.Name, expectedName) {
				return Drive{}, &Error{
					Kind:          KindIdentityMismatch,
					Code:          "identity_mismatch",
					Path:          "/drives",
					ConflictingID: other.ID,
					Message:       fmt.Sprintf("drive id %q not found, but another drive named %q exists with id %q", id, other.Name, other.ID),
					Detail:        fmt.Sprintf("Another drive with the same name exists under id %q; refusing to adopt it automatically.", other.ID),
				}
			}
		}
	}
	return Drive{}, &Error{
		Kind:    KindNotFound,
		Code:    "not_found",
		Path:    "/drives",
		Message: fmt.Sprintf("drive id %q not found", id),
		Cause:   ErrDriveNotFound,
	}
}

// IsMissingRouteError reports whether err is a confirmed route-absent response
// (HTTP 404 with KindNotFound or HTTP 405 with KindUnsupported) originating
// specifically from one of allowedPaths. Mid-body read errors (KindUnavailable),
// oversized/malformed responses (KindContractDrift), 5xx, auth failures, and
// errors from other paths (such as /api/auth/login) always return false.
func IsMissingRouteError(err error, allowedPaths ...string) bool {
	if err == nil {
		return false
	}
	var ce *Error
	if !errors.As(err, &ce) {
		return false
	}
	validMissing := (ce.Status == http.StatusNotFound && ce.Kind == KindNotFound) ||
		(ce.Status == http.StatusMethodNotAllowed && ce.Kind == KindUnsupported)
	if !validMissing {
		return false
	}
	for _, p := range allowedPaths {
		if ce.Path == p {
			return true
		}
	}
	return false
}

// isMissingStorageRouteError reports whether err is a confirmed route-absent
// response (HTTP 404 or 405) originating specifically from the v2/storage
// endpoint. Login errors, mid-body read failures, oversized responses, 5xx
// errors (including 501), auth failures, and contract drift never trigger
// legacy fallback.
func isMissingStorageRouteError(err error) bool {
	return IsMissingRouteError(err, storagePath, apiV2Prefix+storagePath)
}

func (c *Client) checkLiveBlacklist(ctx context.Context, name, actionPath string) error {
	blacklist, err := c.GetBlacklist(ctx)
	if err != nil {
		if IsMissingRouteError(err, "/blacklist", apiV1Prefix+"/blacklist") {
			return nil
		}
		return err
	}
	for _, reserved := range blacklist {
		if strings.EqualFold(reserved, name) {
			return &Error{
				Kind:    KindConflict,
				Code:    "blacklisted_name",
				Path:    actionPath,
				Message: "proposed shared drive name is reserved by the NAS blacklist (GET /proxy/drive/api/v1/blacklist)",
			}
		}
	}
	return nil
}
