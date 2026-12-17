package client

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"unicode"
)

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
				return "", Drive{}, fmt.Errorf("unifidrive: %d operational storage pools found (%s): specify a storage pool ID", len(operationalIDs), strings.Join(sanitizedOp, ", "))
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
			return "", Drive{}, fmt.Errorf("unifidrive: %d storage pools found (%s): specify a storage pool ID", len(order), strings.Join(sanitizedOrder, ", "))
		}
		pool = order[0]
	}
	template, ok := drivePools[pool]
	if !ok {
		return "", Drive{}, fmt.Errorf("unifidrive: no shared drive on pool %q: unknown pool", sanitizeDiagIdent(pool))
	}
	return pool, template, nil
}

func validateQuotaGB(quotaGB int64, path string) error {
	if quotaGB == -1 {
		return nil
	}
	if quotaGB <= 0 {
		return &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_quota",
			Path:    path,
			Message: fmt.Sprintf("quota must be -1 (unlimited) or a positive SI GB integer, got %d", quotaGB),
		}
	}
	if quotaGB > math.MaxInt64/siBytesPerGB {
		return &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_quota",
			Path:    path,
			Message: fmt.Sprintf("quota %d GB exceeds supported byte range", quotaGB),
		}
	}
	return nil
}

func validateCreateOptions(opts CreateSharedDriveOptions) (security string, members []DriveMember, groups []DriveGroup, err error) {
	if err := ValidateSharedDriveName(opts.Name); err != nil {
		return "", nil, nil, err
	}
	if err := validateQuotaGB(opts.QuotaGB, "/shared"); err != nil {
		return "", nil, nil, err
	}
	members, err = canonicalizeDriveMembers(opts.Members, "/shared")
	if err != nil {
		return "", nil, nil, err
	}
	groups, err = canonicalizeDriveGroups(opts.Groups, "/shared")
	if err != nil {
		return "", nil, nil, err
	}
	security = opts.Security
	if security == "" {
		security = SecurityNone
	}
	switch security {
	case SecurityNone:
	case SecurityEncryption:
		if opts.EncryptionPoolPassword == "" {
			return "", nil, nil, &Error{
				Kind:    KindUnsupported,
				Code:    "missing_encryption_password",
				Path:    "/shared",
				Message: "encryption pool password is required when creating an encrypted shared drive",
			}
		}
	default:
		return "", nil, nil, &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_security",
			Path:    "/shared",
			Message: fmt.Sprintf("security must be %q or %q, got %q", SecurityNone, SecurityEncryption, opts.Security),
		}
	}
	return security, members, groups, nil
}

func canonicalizeDriveMembers(in []DriveMember, path string) ([]DriveMember, error) {
	out := make([]DriveMember, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, m := range in {
		if strings.TrimSpace(m.ID) == "" || strings.TrimSpace(m.ID) != m.ID {
			return nil, &Error{
				Kind:    KindUnsupported,
				Code:    "invalid_member",
				Path:    path,
				Message: "member id must be non-empty without leading or trailing whitespace",
			}
		}
		id := m.ID
		if seen[id] {
			return nil, &Error{
				Kind:    KindConflict,
				Code:    "duplicate_member",
				Path:    path,
				Message: fmt.Sprintf("duplicate member id %q", sanitizeDiagIdent(id)),
			}
		}
		if err := ValidateDriveRole(m.Role); err != nil {
			return nil, err
		}
		seen[id] = true
		out = append(out, DriveMember{ID: id, Role: m.Role})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func canonicalizeDriveGroups(in []DriveGroup, path string) ([]DriveGroup, error) {
	out := make([]DriveGroup, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, g := range in {
		if strings.TrimSpace(g.ID) == "" || strings.TrimSpace(g.ID) != g.ID {
			return nil, &Error{
				Kind:    KindUnsupported,
				Code:    "invalid_group",
				Path:    path,
				Message: "group id must be non-empty without leading or trailing whitespace",
			}
		}
		id := g.ID
		if seen[id] {
			return nil, &Error{
				Kind:    KindConflict,
				Code:    "duplicate_group",
				Path:    path,
				Message: fmt.Sprintf("duplicate group id %q", sanitizeDiagIdent(id)),
			}
		}
		if err := ValidateDriveRole(g.Role); err != nil {
			return nil, err
		}
		seen[id] = true
		out = append(out, DriveGroup{ID: id, Role: g.Role})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
