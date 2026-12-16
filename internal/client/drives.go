package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
)

// Drive is a UniFi Drive shared or personal drive.
//
// Fields as returned by GET /drives on a real NAS. Only the ones useful to
// infrastructure as code are kept.
type Drive struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Type   string `json:"type,omitempty"`   // "shared" or "personal"
	Status string `json:"status,omitempty"` // "active"...
	Quota  int64  `json:"quota,omitempty"`
	// NFSIsolated: NFS "Isolated" mode. PERMANENT on the NAS: it cannot be
	// turned off again. This client never writes it. Absent (nil) on a
	// personal drive: such a drive is never offered to NFS.
	NFSIsolated *bool       `json:"nfsIsolated,omitempty"`
	Protections Protections `json:"protections"`
	// Storage pool settings, copied from an existing shared drive on
	// creation (string values as returned by a real NAS).
	StoragePoolID    string `json:"storagePoolId,omitempty"`
	DataSync         string `json:"dataSync,omitempty"`
	RecordSize       string `json:"recordSize,omitempty"`
	CompressionLevel string `json:"compressionLevel,omitempty"`
	Deduplication    string `json:"deduplication,omitempty"`
}

// Protections: encryption, snapshots, remote backup.
type Protections struct {
	EncryptionStatus    string `json:"encryptionStatus,omitempty"`
	SnapshotEnabled     *bool  `json:"snapshotEnabled,omitempty"`
	RemoteBackupEnabled *bool  `json:"remoteBackupEnabled,omitempty"`
}

type drivesResponse struct {
	Drives []Drive `json:"drives"`
}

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
	for _, d := range r.Drives {
		if strings.TrimSpace(d.ID) == "" {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_inventory",
				Message: "drive inventory entry has empty id: read rejected",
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
		seenIDs[d.ID] = true
	}
	return r.Drives, nil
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
					Detail:        fmt.Sprintf("Remove the stale state entry (`tofu state rm` or a `removed` block) or import drive %q.", other.ID),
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

// Name rules of the Drive web UI (the NAS itself answers HTTP 400 to a name
// with a hyphen; the UI forbids it up front):
//   - forbidden characters: PTN_INVALID_CHARS = [`~!@#$%^&*()\-=+[{\]}\\|;:'",<>\/?\s]
//   - no leading dot, no "..", at most 63 bytes (MAX_LEN);
//   - not a reserved name (GET /api/v1/blacklist, compared in lower case).
const (
	forbiddenChars = "`~!@#$%^&*()-=+[{]}\\|;:'\",<>/?"
	maxNameLen     = 63
)

// reservedNames: system user and group names returned by GET /api/v1/blacklist.
var reservedNames = map[string]bool{
	"_apt":                    true,
	"_chrony":                 true,
	"_dnscrypt-proxy":         true,
	"_lldpd":                  true,
	"_rpc":                    true,
	"_ssh":                    true,
	"adm":                     true,
	"apollo":                  true,
	"audio":                   true,
	"audit":                   true,
	"audit-shipper":           true,
	"avahi":                   true,
	"backup":                  true,
	"bin":                     true,
	"bluetooth":               true,
	"cdrom":                   true,
	"clock":                   true,
	"crontab":                 true,
	"daemon":                  true,
	"debian-inadyn":           true,
	"debian-snmp":             true,
	"dialout":                 true,
	"dip":                     true,
	"disk":                    true,
	"dnsmasq":                 true,
	"ds":                      true,
	"epmd":                    true,
	"fabric-agent":            true,
	"fax":                     true,
	"floppy":                  true,
	"freerad":                 true,
	"freeswitch":              true,
	"frr":                     true,
	"frrvty":                  true,
	"games":                   true,
	"global":                  true,
	"home":                    true,
	"homes":                   true,
	"i2c":                     true,
	"input":                   true,
	"iperf3":                  true,
	"irc":                     true,
	"kmem":                    true,
	"kvm":                     true,
	"list":                    true,
	"lp":                      true,
	"mail":                    true,
	"man":                     true,
	"messagebus":              true,
	"mongodb":                 true,
	"mosquitto":               true, //nolint:misspell // System user name of the MQTT broker.
	"ms":                      true,
	"netdev":                  true,
	"news":                    true,
	"nginx":                   true,
	"nobody":                  true,
	"nogroup":                 true,
	"ntp":                     true,
	"openvpn":                 true,
	"operator":                true,
	"personal-drive":          true,
	"plugdev":                 true,
	"postgres":                true,
	"printers":                true,
	"proxy":                   true,
	"rabbitmq":                true,
	"rdma":                    true,
	"render":                  true,
	"root":                    true,
	"sambashare":              true,
	"sasl":                    true,
	"sgx":                     true,
	"shadow":                  true,
	"src":                     true,
	"ssh":                     true,
	"sshd":                    true,
	"ssl-cert":                true,
	"staff":                   true,
	"statd":                   true,
	"strongswan":              true,
	"stunnel4":                true,
	"sudo":                    true,
	"sync":                    true,
	"sys":                     true,
	"systemd-bus-proxy":       true,
	"systemd-coredump":        true,
	"systemd-journal":         true,
	"systemd-network":         true,
	"systemd-oom":             true,
	"systemd-resolve":         true,
	"systemd-timesync":        true,
	"tape":                    true,
	"tcpdump":                 true,
	"tty":                     true,
	"ucs-agent":               true,
	"ucs-update":              true,
	"ui":                      true,
	"uid":                     true,
	"ulog":                    true,
	"ulp-go":                  true,
	"unifi":                   true,
	"unifi-access":            true,
	"unifi-base":              true,
	"unifi-connect":           true,
	"unifi-core":              true,
	"unifi-credential-server": true,
	"unifi-directory":         true,
	"unifi-drive":             true,
	"unifi-drive-admin":       true,
	"unifi-drive-backup":      true,
	"unifi-drive-nfs":         true,
	"unifi-drive-no-policy":   true,
	"unifi-drive-no-samba":    true,
	"unifi-drive-rsync":       true,
	"unifi-drive-samba-admin": true,
	"unifi-drive-ssh":         true,
	"unifi-homekit":           true,
	"unifi-innerspace":        true,
	"unifi-protect":           true,
	"unifi-protect-ai":        true,
	"unifi-streaming":         true,
	"unifi-talk":              true,
	"unifi-user-assets":       true,
	"uos-go":                  true,
	"users":                   true,
	"utmp":                    true,
	"uucp":                    true,
	"uuidd":                   true,
	"video":                   true,
	"voice":                   true,
	"winbindd_priv":           true,
	"www-data":                true,
}

// ValidateSharedDriveName applies the name rules of the Drive web UI, plus:
// no control character (the name ends up in a URL path,
// PATCH /shared/<name>, and in the NFS export path).
func ValidateSharedDriveName(name string) error {
	invalid := func(why string) error {
		return fmt.Errorf("unifidrive: invalid shared drive name %q: %s", name, why)
	}
	switch {
	case strings.TrimSpace(name) == "":
		return invalid("empty")
	case strings.HasPrefix(name, "."):
		return invalid("starts with a dot")
	case strings.Contains(name, ".."):
		return invalid(`contains ".."`)
	case len(name) > maxNameLen:
		return invalid(fmt.Sprintf("longer than %d bytes", maxNameLen))
	case strings.IndexFunc(name, unicode.IsSpace) >= 0:
		return invalid("contains a space")
	case strings.IndexFunc(name, unicode.IsControl) >= 0:
		return invalid("contains a control character")
	case strings.ContainsAny(name, forbiddenChars):
		i := strings.IndexAny(name, forbiddenChars)
		return invalid(fmt.Sprintf("character %q forbidden by Drive (letters, digits, _ and . only are recommended)", name[i]))
	case reservedNames[strings.ToLower(name)]:
		return invalid("name reserved by the NAS operating system")
	}
	return nil
}

// isSafeRenamePathSegment verifies that a drive's current name can safely be
// addressed as a single path segment in PATCH /shared/<current.Name>. Spaces
// are preserved (pre-existing NAS drives may contain spaces such as "My Docs").
func isSafeRenamePathSegment(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, `/\`) {
		return false
	}
	if strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return false
	}
	return true
}

// RenameSharedDrive renames a shared drive without a digest precondition.
//
// Route used by the web UI: PATCH /api/v1/shared/<current name>
// {"name":"<new name>"}. The drive is addressed by its NAME, so it is read
// again by id right before, and the rename is rejected if it is not a shared
// drive or if the new name already exists.
//
// Warning: the NFS export path (/var/nfs/shared/<Name>) changes with the name.
func (c *Client) RenameSharedDrive(ctx context.Context, id, newName string) error {
	return c.RenameSharedDriveWithOptions(ctx, id, newName, "")
}

// RenameSharedDriveWithOptions renames a shared drive under a per-drive lock.
// When expectedDigest is non-empty, it verifies DriveDigest(current) before
// sending the PATCH and aborts with KindPreconditionFailed if the drive drifted
// on the NAS. If the PATCH fails with a confirmed pre-execution auth rejection
// (401 or 403 ErrCSRF), it refreshes the session and re-runs the full guarded
// read + digest/safety check + write under the drive lock. After PATCH
// succeeds, it re-reads the NAS inventory to confirm the rename converged.
func (c *Client) RenameSharedDriveWithOptions(ctx context.Context, id, newName, expectedDigest string) error {
	if err := ValidateSharedDriveName(newName); err != nil {
		return err
	}
	mu := c.driveMu(id)
	mu.Lock()
	defer mu.Unlock()

	const maxGuardedAuthAttempts = 4
	for attempt := 0; attempt < maxGuardedAuthAttempts; attempt++ {
		ds, err := c.ListDrives(ctx)
		if err != nil {
			return err
		}
		var current *Drive
		for i := range ds {
			if ds[i].ID == id {
				current = &ds[i]
				break
			}
		}
		if current == nil {
			return &Error{
				Kind:    KindNotFound,
				Code:    "not_found",
				Path:    "/drives",
				Message: fmt.Sprintf("drive id %q not found", id),
				Cause:   ErrDriveNotFound,
			}
		}
		if expectedDigest != "" {
			actual := DriveDigest(*current)
			if actual != expectedDigest {
				return &Error{
					Kind:    KindPreconditionFailed,
					Code:    "precondition_failed",
					Path:    "/shared/" + url.PathEscape(current.Name),
					Message: fmt.Sprintf("drive %q (%s) changed on the NAS since plan (expected digest %s, got %s)", current.Name, id, expectedDigest, actual),
					Detail:  "Re-run plan to refresh state before applying.",
				}
			}
		}
		if current.Type != "shared" {
			return &Error{
				Kind:    KindUnsupported,
				Code:    "not_shared",
				Path:    "/shared",
				Message: fmt.Sprintf("%s is not a shared drive (type %q): rename rejected", id, current.Type),
			}
		}
		if current.Name == newName {
			return nil
		}
		if !isSafeRenamePathSegment(current.Name) {
			return &Error{
				Kind:    KindContractDrift,
				Code:    "unsafe_drive_name",
				Path:    "/shared",
				Message: fmt.Sprintf("drive %s has unsafe current name %q for path-addressed rename", id, current.Name),
			}
		}
		for _, d := range ds {
			if d.ID != id && d.Type == "shared" && strings.EqualFold(d.Name, current.Name) {
				return &Error{
					Kind:          KindConflict,
					Code:          "ambiguous_current_name",
					Path:          "/shared",
					ConflictingID: d.ID,
					Message:       fmt.Sprintf("cannot safely rename drive %s: another shared drive (%s) also has name %q", id, d.ID, d.Name),
				}
			}
			if d.ID != id && strings.EqualFold(d.Name, newName) {
				return &Error{
					Kind:          KindConflict,
					Code:          "already_exists",
					Path:          "/shared",
					ConflictingID: d.ID,
					Message:       fmt.Sprintf("a drive named %q already exists", d.Name),
				}
			}
		}

		seenGen := c.currentSessionGen()
		if blErr := c.checkLiveBlacklist(ctx, newName, "/shared"); blErr != nil {
			if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(blErr) {
				if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
					return loginErr
				}
				continue
			}
			return blErr
		}

		patchPath := "/shared/" + url.PathEscape(current.Name)
		if err := c.call(ctx, http.MethodPatch, patchPath, map[string]string{"name": newName}, nil); err != nil {
			if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(err) {
				if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
					return loginErr
				}
				continue
			}
			return err
		}

		// Confirm the rename converged on the NAS.
		after, err := c.ListDrives(ctx)
		if err != nil {
			return &Error{
				Kind:    KindAmbiguousWrite,
				Code:    "rename_readback_failed",
				Path:    patchPath,
				Message: fmt.Sprintf("rename of drive %s to %q sent, but confirming the new name failed", id, newName),
				Cause:   err,
			}
		}
		for _, d := range after {
			if d.ID == id {
				if d.Name == newName {
					return nil
				}
				return &Error{
					Kind:    KindContractDrift,
					Code:    "rename_not_converged",
					Path:    patchPath,
					Message: fmt.Sprintf("rename of drive %s to %q did not converge (observed name %q)", id, newName, d.Name),
				}
			}
		}
		return &Error{
			Kind:    KindContractDrift,
			Code:    "rename_not_converged",
			Path:    patchPath,
			Message: fmt.Sprintf("drive %s disappeared after rename to %q", id, newName),
		}
	}
	return nil
}

// createBody: ALLOW LIST of the POST /shared body, as sent by the creation
// screen of the Drive web UI. No encryption, no quota (-1 = pool size), no
// member or group, no WORM.
type createBody struct {
	Name                string   `json:"name"`
	StoragePoolID       string   `json:"storagePoolId"`
	Quota               int64    `json:"quota"`
	Members             []string `json:"members"`
	Groups              []string `json:"groups"`
	Security            string   `json:"security"`
	DataSync            string   `json:"dataSync,omitempty"`
	RecordSize          string   `json:"recordSize,omitempty"`
	CompressionLevel    string   `json:"compressionLevel,omitempty"`
	Deduplication       string   `json:"deduplication,omitempty"`
	SambaRecycleEnabled bool     `json:"sambaRecycleEnabled"`
	IsDuplicate         bool     `json:"isDuplicate"`
}

// PlanCreateSharedDrive checks that a shared drive can be created, without
// writing anything, using existing shared drives to discover storage pools.
// Prefer PlanCreateSharedDriveWithPools when storage inventory from
// GET /proxy/drive/api/v2/storage is available.
func PlanCreateSharedDrive(ds []Drive, name, pool string) (string, Drive, error) {
	return PlanCreateSharedDriveWithPools(ds, nil, name, pool)
}

// PlanCreateSharedDriveWithPools checks that a shared drive can be created,
// without writing anything, and returns the chosen storage pool and an optional
// legacy template drive.
//
// When pools is non-nil (an authoritative storage inventory from
// GET /proxy/drive/api/v2/storage, even if empty), pool resolution uses that
// inventory directly (supporting creation of the first shared drive on a NAS
// with zero existing shared drives), requires the chosen pool to be
// operational, and returns an empty template Drive so POST /shared omits
// template-copied storage options unless explicitly provided.
//
// When pools is nil (legacy mocks or older firmware where GET /v2/storage is
// absent), it falls back to discovering pools from existing shared drives in ds.
func PlanCreateSharedDriveWithPools(ds []Drive, pools []StoragePool, name, pool string) (string, Drive, error) {
	if err := ValidateSharedDriveName(name); err != nil {
		return "", Drive{}, err
	}
	drivePools := map[string]Drive{}
	var order []string
	for _, d := range ds {
		if strings.EqualFold(d.Name, name) {
			return "", Drive{}, &Error{
				Kind:          KindConflict,
				Code:          "already_exists",
				Path:          "/shared",
				ConflictingID: d.ID,
				Message:       fmt.Sprintf("a drive named %q already exists (id %s): import it instead of creating it", d.Name, d.ID),
			}
		}
		if d.Type == "shared" && d.StoragePoolID != "" {
			if _, seen := drivePools[d.StoragePoolID]; !seen {
				drivePools[d.StoragePoolID] = d
				order = append(order, d.StoragePoolID)
			}
		}
	}

	if pools != nil {
		if len(pools) == 0 {
			if pool == "" {
				return "", Drive{}, fmt.Errorf("unifidrive: no storage pools found in storage inventory")
			}
			return "", Drive{}, fmt.Errorf("unifidrive: storage pool %q not found in storage inventory: unknown pool", sanitizeDiagIdent(pool))
		}
		byID := make(map[string]StoragePool, len(pools))
		var operationalIDs []string
		var allIDs []string
		for _, p := range pools {
			if strings.TrimSpace(p.ID) == "" {
				continue
			}
			if _, seen := byID[p.ID]; seen {
				continue
			}
			byID[p.ID] = p
			allIDs = append(allIDs, sanitizeDiagIdent(p.ID))
			if p.IsOperational() {
				operationalIDs = append(operationalIDs, p.ID)
			}
		}
		if pool == "" {
			switch len(operationalIDs) {
			case 1:
				return operationalIDs[0], Drive{}, nil
			case 0:
				return "", Drive{}, fmt.Errorf("unifidrive: no operational storage pool found among [%s]: check pool health", strings.Join(allIDs, ", "))
			default:
				sanitizedOp := make([]string, len(operationalIDs))
				for i, id := range operationalIDs {
					sanitizedOp[i] = sanitizeDiagIdent(id)
				}
				return "", Drive{}, fmt.Errorf("unifidrive: %d operational storage pools found (%s): set storage_pool_id", len(operationalIDs), strings.Join(sanitizedOp, ", "))
			}
		}
		selected, ok := byID[pool]
		if !ok {
			return "", Drive{}, fmt.Errorf("unifidrive: storage pool %q not found in storage inventory: unknown pool", sanitizeDiagIdent(pool))
		}
		if !selected.IsOperational() {
			return "", Drive{}, &Error{
				Kind:    KindPreconditionFailed,
				Code:    "pool_not_operational",
				Path:    "/shared",
				Message: fmt.Sprintf("storage pool %q is not operational (status %q): cannot create shared drive on a non-operational pool", sanitizeDiagIdent(pool), sanitizeDiagIdent(selected.Status)),
			}
		}
		return pool, Drive{}, nil
	}

	if pool == "" {
		if len(order) != 1 {
			sanitizedOrder := make([]string, len(order))
			for i, id := range order {
				sanitizedOrder[i] = sanitizeDiagIdent(id)
			}
			return "", Drive{}, fmt.Errorf("unifidrive: %d storage pools found (%s): set storage_pool_id", len(order), strings.Join(sanitizedOrder, ", "))
		}
		pool = order[0]
	}
	template, ok := drivePools[pool]
	if !ok {
		return "", Drive{}, fmt.Errorf("unifidrive: no shared drive on pool %q: unknown pool", sanitizeDiagIdent(pool))
	}
	return pool, template, nil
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

// CreateSharedDrive creates an empty shared drive under createDriveMu, then
// reads it back and verifies the created drive's ID is new, on the selected
// pool, and unique. Route used by the web UI: POST /api/v1/shared.
//
// If POST /shared fails with a confirmed pre-execution auth rejection (401 or
// 403 ErrCSRF), CreateSharedDrive refreshes the session and re-runs the full
// guarded live-read + plan + write under createDriveMu.
//
// If POST /shared fails with an ambiguous transport/timeout/5xx/EOF error
// (never 4xx, including 429), CreateSharedDrive performs ONE reconciliation
// ListDrives call: if a new shared drive matching name and pool now exists, it
// returns *Error{Kind: KindAmbiguousWrite, CreatedID: d.ID} with import
// guidance; if the reconciliation read itself fails, it returns
// *Error{Kind: KindAmbiguousWrite} to preserve the unknown write outcome.
func (c *Client) CreateSharedDrive(ctx context.Context, name, pool string) (Drive, error) {
	c.createDriveMu.Lock()
	defer c.createDriveMu.Unlock()

	const maxGuardedAuthAttempts = 4
	for attempt := 0; attempt < maxGuardedAuthAttempts; attempt++ {
		ds, err := c.ListDrives(ctx)
		if err != nil {
			return Drive{}, err
		}
		preflightIDs := make(map[string]bool, len(ds))
		for _, d := range ds {
			preflightIDs[d.ID] = true
		}

		var pools []StoragePool
		if storageInv, storageErr := c.GetStorage(ctx); storageErr == nil {
			pools = storageInv.Pools
		} else if !isMissingStorageRouteError(storageErr) {
			return Drive{}, storageErr
		}

		chosenPool, template, err := PlanCreateSharedDriveWithPools(ds, pools, name, pool)
		if err != nil {
			return Drive{}, err
		}
		seenGen := c.currentSessionGen()
		if blErr := c.checkLiveBlacklist(ctx, name, "/shared"); blErr != nil {
			if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(blErr) {
				if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
					return Drive{}, loginErr
				}
				continue
			}
			return Drive{}, blErr
		}
		body := createBody{
			Name: name, StoragePoolID: chosenPool, Quota: -1,
			Members: []string{}, Groups: []string{}, Security: "none",
			DataSync: template.DataSync, RecordSize: template.RecordSize,
			CompressionLevel: template.CompressionLevel, Deduplication: template.Deduplication,
		}
		if err := c.call(ctx, http.MethodPost, "/shared", body, nil); err != nil {
			if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(err) {
				if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
					return Drive{}, loginErr
				}
				continue
			}
			if isAmbiguousWriteError(err) {
				checkCtx := ctx
				var cancel context.CancelFunc
				if ctx.Err() != nil {
					checkCtx, cancel = context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
					defer cancel()
				}
				after, listErr := c.ListDrives(checkCtx)
				if listErr != nil {
					return Drive{}, &Error{
						Kind:    KindAmbiguousWrite,
						Code:    "ambiguous_write_unverified",
						Path:    "/shared",
						Message: fmt.Sprintf("POST /shared for %q failed ambiguously and reconciling NAS inventory also failed", name),
						Detail:  "Inspect the NAS before retrying creation to avoid creating a duplicate drive.",
						Cause:   errors.Join(err, listErr),
					}
				}
				created, found, matchErr := matchCreatedDrive(after, preflightIDs, name, chosenPool)
				if matchErr != nil {
					return Drive{}, matchErr
				}
				if found {
					return Drive{}, &Error{
						Kind:      KindAmbiguousWrite,
						Code:      "ambiguous_write",
						Path:      "/shared",
						CreatedID: created.ID,
						Message:   fmt.Sprintf("shared drive %q was created (id %s) despite an ambiguous POST /shared error", created.Name, created.ID),
						Detail:    fmt.Sprintf("Do not retry creation; import the created drive with id %q.", created.ID),
						Cause:     err,
					}
				}
			}
			return Drive{}, err
		}

		after, err := c.ListDrives(ctx)
		if err != nil {
			return Drive{}, &Error{
				Kind:    KindAmbiguousWrite,
				Code:    "readback_failed",
				Path:    "/shared",
				Message: fmt.Sprintf("shared drive %q created, but reading it back failed", name),
				Cause:   err,
			}
		}
		created, found, matchErr := matchCreatedDrive(after, preflightIDs, name, chosenPool)
		if matchErr != nil {
			return Drive{}, matchErr
		}
		if found {
			return created, nil
		}
		return Drive{}, &Error{
			Kind:    KindContractDrift,
			Code:    "readback_missing",
			Path:    "/shared",
			Message: fmt.Sprintf("shared drive %q created on pool %q but not found as a new drive when reading it back", name, chosenPool),
		}
	}
	return Drive{}, nil
}

// matchCreatedDrive locates the unique newly created shared drive in after
// whose ID did not exist in preflightIDs and whose name and storage pool match
// the creation request.
func matchCreatedDrive(after []Drive, preflightIDs map[string]bool, name, pool string) (Drive, bool, error) {
	var matches []Drive
	for _, d := range after {
		if d.Type != "shared" {
			continue
		}
		if preflightIDs[d.ID] {
			continue
		}
		if !strings.EqualFold(d.Name, name) {
			continue
		}
		if d.StoragePoolID != pool {
			continue
		}
		matches = append(matches, d)
	}
	switch len(matches) {
	case 0:
		return Drive{}, false, nil
	case 1:
		return matches[0], true, nil
	default:
		return Drive{}, false, &Error{
			Kind:    KindContractDrift,
			Code:    "ambiguous_readback",
			Path:    "/shared",
			Message: fmt.Sprintf("found %d newly created shared drives named %q on pool %q", len(matches), name, pool),
		}
	}
}

func isAmbiguousWriteError(err error) bool {
	if err == nil {
		return false
	}
	var e *Error
	if errors.As(err, &e) {
		// Any known 4xx HTTP response (including 429) means the NAS rejected
		// the request prior to creating the resource; never reconcile as ambiguous.
		if e.Status >= 400 && e.Status < 500 {
			return false
		}
		if e.Status >= 500 {
			return true
		}
	}
	if IsKind(err, KindUnavailable) {
		return true
	}
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}
