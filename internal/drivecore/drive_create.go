package drivecore

import (
	"fmt"
	"sort"
	"strings"
)

// CreateSharedDriveOptions configures atomic Drive 4.6.4 shared drive creation.
type CreateSharedDriveOptions struct {
	Name                   string
	StoragePoolID          string
	QuotaGB                int64
	Members                []DriveMember
	Groups                 []DriveGroup
	Security               string
	EncryptionPoolPassword string
	SambaRecycleEnabled    bool
}

// PlanCreateSharedDrive checks that a shared drive can be created using
// existing shared drives to discover storage pools. Prefer
// PlanCreateSharedDriveWithPools when storage inventory is available.
func PlanCreateSharedDrive(ds []Drive, name, pool string) (string, Drive, error) {
	return PlanCreateSharedDriveWithPools(ds, nil, name, pool)
}

// PlanCreateSharedDriveWithPools checks that a shared drive can be created and
// returns the chosen storage pool ID and an optional legacy template drive.
//
// When pools is non-nil (even if empty), pool resolution uses that
// authoritative storage inventory directly and requires the chosen pool to be
// operational. When pools is nil, it falls back to discovering pools from
// existing shared drives in ds.
func PlanCreateSharedDriveWithPools(ds []Drive, pools []StoragePool, name, pool string) (string, Drive, error) {
	if err := ValidateSharedDriveName(name); err != nil {
		return "", Drive{}, err
	}
	drivePools := map[string]Drive{}
	var order []string
	for _, d := range ds {
		if strings.EqualFold(d.Name, name) {
			return "", Drive{}, &Violation{
				Reason:  ReasonNameCollision,
				ID:      d.ID,
				Message: fmt.Sprintf("a drive named %q already exists (id %s): import it instead of creating it", d.Name, d.ID),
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
				return "", Drive{}, &Violation{
					Reason:  ReasonNoPools,
					Message: "unifidrive: no storage pools found in storage inventory",
				}
			}
			return "", Drive{}, &Violation{
				Reason:  ReasonPoolUnknown,
				ID:      pool,
				Message: fmt.Sprintf("unifidrive: storage pool %q not found in storage inventory: unknown pool", safeIdent(pool)),
			}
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
			allIDs = append(allIDs, safeIdent(p.ID))
			if p.IsOperational() {
				operationalIDs = append(operationalIDs, p.ID)
			}
		}
		if pool == "" {
			switch len(operationalIDs) {
			case 1:
				return operationalIDs[0], Drive{}, nil
			case 0:
				return "", Drive{}, &Violation{
					Reason:  ReasonPoolNotOperational,
					IDs:     allIDs,
					Message: fmt.Sprintf("unifidrive: no operational storage pool found among [%s]: check pool health", strings.Join(allIDs, ", ")),
				}
			default:
				sanitizedOp := make([]string, len(operationalIDs))
				for i, id := range operationalIDs {
					sanitizedOp[i] = safeIdent(id)
				}
				return "", Drive{}, &Violation{
					Reason:  ReasonPoolAmbiguous,
					IDs:     operationalIDs,
					Actual:  int64(len(operationalIDs)),
					Message: fmt.Sprintf("unifidrive: %d operational storage pools found (%s): specify a storage pool ID", len(operationalIDs), strings.Join(sanitizedOp, ", ")),
				}
			}
		}
		selected, ok := byID[pool]
		if !ok {
			return "", Drive{}, &Violation{
				Reason:  ReasonPoolUnknown,
				ID:      pool,
				Message: fmt.Sprintf("unifidrive: storage pool %q not found in storage inventory: unknown pool", safeIdent(pool)),
			}
		}
		if !selected.IsOperational() {
			return "", Drive{}, &Violation{
				Reason:  ReasonPoolNotOperational,
				ID:      pool,
				Status:  selected.Status,
				Message: fmt.Sprintf("storage pool %q is not operational (status %q): cannot create shared drive on a non-operational pool", safeIdent(pool), safeIdent(selected.Status)),
			}
		}
		return pool, Drive{}, nil
	}

	if pool == "" {
		if len(order) != 1 {
			sanitizedOrder := make([]string, len(order))
			for i, id := range order {
				sanitizedOrder[i] = safeIdent(id)
			}
			return "", Drive{}, &Violation{
				Reason:  ReasonPoolAmbiguous,
				IDs:     order,
				Actual:  int64(len(order)),
				Message: fmt.Sprintf("unifidrive: %d storage pools found (%s): specify a storage pool ID", len(order), strings.Join(sanitizedOrder, ", ")),
			}
		}
		pool = order[0]
	}
	template, ok := drivePools[pool]
	if !ok {
		return "", Drive{}, &Violation{
			Reason:  ReasonPoolUnknown,
			ID:      pool,
			Message: fmt.Sprintf("unifidrive: no shared drive on pool %q: unknown pool", safeIdent(pool)),
		}
	}
	return pool, template, nil
}

// ValidateCreateOptions validates and canonicalizes shared drive creation
// options (name, quota, initial members/groups, security mode, and encryption
// pool password presence).
func ValidateCreateOptions(opts CreateSharedDriveOptions) (security string, members []DriveMember, groups []DriveGroup, err error) {
	if err := ValidateSharedDriveName(opts.Name); err != nil {
		return "", nil, nil, err
	}
	if err := ValidateQuotaGB(opts.QuotaGB); err != nil {
		return "", nil, nil, err
	}
	members, err = canonicalizeCreateMembers(opts.Members)
	if err != nil {
		return "", nil, nil, err
	}
	groups, err = canonicalizeCreateGroups(opts.Groups)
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
			return "", nil, nil, &Violation{
				Reason:  ReasonMissingEncryptionPassword,
				Message: "encryption pool password is required when creating an encrypted shared drive",
			}
		}
	default:
		return "", nil, nil, &Violation{
			Reason:  ReasonInvalidSecurity,
			Message: fmt.Sprintf("security must be %q or %q, got %q", SecurityNone, SecurityEncryption, opts.Security),
		}
	}
	return security, members, groups, nil
}

func isValidCreateRole(role string) bool {
	switch role {
	case "admin", "owner", "editor", "viewer":
		return true
	default:
		return false
	}
}

func canonicalizeCreateMembers(in []DriveMember) ([]DriveMember, error) {
	out := make([]DriveMember, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, m := range in {
		if strings.TrimSpace(m.ID) == "" || strings.TrimSpace(m.ID) != m.ID {
			return nil, &Violation{
				Reason:  ReasonInvalidMember,
				Message: "member id must be non-empty without leading or trailing whitespace",
			}
		}
		if seen[m.ID] {
			return nil, &Violation{
				Reason:  ReasonDuplicateMember,
				ID:      m.ID,
				Message: fmt.Sprintf("duplicate member id %q", safeIdent(m.ID)),
			}
		}
		if !isValidCreateRole(m.Role) {
			return nil, &Violation{
				Reason:  ReasonInvalidRole,
				Message: fmt.Sprintf("invalid drive role %q (expected admin, owner, editor, or viewer)", m.Role),
			}
		}
		seen[m.ID] = true
		out = append(out, DriveMember{ID: m.ID, Role: m.Role})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func canonicalizeCreateGroups(in []DriveGroup) ([]DriveGroup, error) {
	out := make([]DriveGroup, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, g := range in {
		if strings.TrimSpace(g.ID) == "" || strings.TrimSpace(g.ID) != g.ID {
			return nil, &Violation{
				Reason:  ReasonInvalidGroup,
				Message: "group id must be non-empty without leading or trailing whitespace",
			}
		}
		if seen[g.ID] {
			return nil, &Violation{
				Reason:  ReasonDuplicateGroup,
				ID:      g.ID,
				Message: fmt.Sprintf("duplicate group id %q", safeIdent(g.ID)),
			}
		}
		if !isValidCreateRole(g.Role) {
			return nil, &Violation{
				Reason:  ReasonInvalidRole,
				Message: fmt.Sprintf("invalid drive role %q (expected admin, owner, editor, or viewer)", g.Role),
			}
		}
		seen[g.ID] = true
		out = append(out, DriveGroup{ID: g.ID, Role: g.Role})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// MatchCreatedDrive locates the unique newly created shared drive in after
// whose ID was absent from preflightIDs and whose name and storage pool match
// the creation request.
func MatchCreatedDrive(after []Drive, preflightIDs map[string]bool, name, pool string) (Drive, bool, error) {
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
		return Drive{}, false, &Violation{
			Reason:  ReasonAmbiguousReadback,
			Actual:  int64(len(matches)),
			Message: fmt.Sprintf("found %d newly created shared drives named %q on pool %q", len(matches), name, pool),
		}
	}
}

// VerifyCreatedDriveConvergence checks that a newly created shared drive
// converged to the requested security mode, encryption status, quota, SMB
// recycle bin setting, and initial member/group assignments.
func VerifyCreatedDriveConvergence(created Drive, wantSecurity string, wantQuota int64, wantRecycle bool, wantMembers []DriveMember, wantGroups []DriveGroup) error {
	if created.EffectiveSecurity() != wantSecurity {
		return &Violation{
			Reason:  ReasonCreateNotConverged,
			ID:      created.ID,
			Message: fmt.Sprintf("shared drive %q created (id %s) with security %q instead of requested %q", created.Name, created.ID, created.EffectiveSecurity(), wantSecurity),
		}
	}
	if wantSecurity == SecurityEncryption && !strings.EqualFold(created.EffectiveEncryptionStatus(), "encrypted") {
		return &Violation{
			Reason:  ReasonCreateNotConverged,
			ID:      created.ID,
			Message: fmt.Sprintf("encrypted shared drive %q created (id %s) with encryptionStatus %q instead of encrypted", created.Name, created.ID, created.EffectiveEncryptionStatus()),
		}
	}
	if wantSecurity == SecurityNone && strings.EqualFold(created.EffectiveEncryptionStatus(), "encrypted") {
		return &Violation{
			Reason:  ReasonCreateNotConverged,
			ID:      created.ID,
			Message: fmt.Sprintf("unencrypted shared drive %q created (id %s) with unexpected encryptionStatus %q", created.Name, created.ID, created.EffectiveEncryptionStatus()),
		}
	}
	if created.Quota != wantQuota {
		return &Violation{
			Reason:  ReasonCreateNotConverged,
			ID:      created.ID,
			Message: fmt.Sprintf("shared drive %q created (id %s) with quota %d GB instead of requested %d GB", created.Name, created.ID, created.Quota, wantQuota),
		}
	}
	if created.SambaRecycleEnabled == nil || *created.SambaRecycleEnabled != wantRecycle {
		return &Violation{
			Reason:  ReasonCreateNotConverged,
			ID:      created.ID,
			Message: fmt.Sprintf("shared drive %q created (id %s) with sambaRecycleEnabled not matching requested %t", created.Name, created.ID, wantRecycle),
		}
	}
	gotMembers := make([]DriveMember, len(created.Members))
	copy(gotMembers, created.Members)
	sort.Slice(gotMembers, func(i, j int) bool { return gotMembers[i].ID < gotMembers[j].ID })

	gotGroups := make([]DriveGroup, len(created.Groups))
	copy(gotGroups, created.Groups)
	sort.Slice(gotGroups, func(i, j int) bool { return gotGroups[i].ID < gotGroups[j].ID })

	if !membersSliceEqual(gotMembers, wantMembers) || !groupsSliceEqual(gotGroups, wantGroups) {
		return &Violation{
			Reason:  ReasonCreateNotConverged,
			ID:      created.ID,
			Message: fmt.Sprintf("shared drive %q created (id %s), but initial members/groups did not match requested atomic grants", created.Name, created.ID),
		}
	}
	return nil
}

func membersSliceEqual(a, b []DriveMember) bool {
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

func groupsSliceEqual(a, b []DriveGroup) bool {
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
