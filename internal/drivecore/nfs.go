package drivecore

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Permission of an NFS client on a shared drive.
const (
	PermissionRW = "rw"
	PermissionRO = "ro"
)

// NFSSharedDrive is a shared drive as seen by an NFS client. MarshalJSON
// enforces the PATCH allow list (id, permission, noRootSquash) so read-only
// fields are never sent.
type NFSSharedDrive struct {
	ID           string `json:"id"`
	Permission   string `json:"permission"`
	NoRootSquash bool   `json:"noRootSquash"`
	// Read-only, never sent.
	Name   string `json:"name,omitempty"`
	Status string `json:"status,omitempty"`
}

// MarshalJSON encodes strictly the PATCH allow list (id, permission, noRootSquash).
func (p NFSSharedDrive) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ID           string `json:"id"`
		Permission   string `json:"permission"`
		NoRootSquash bool   `json:"noRootSquash"`
	}{p.ID, p.Permission, p.NoRootSquash})
}

// NFSConnection is an NFS client (IP address or host name) and its exported drives.
type NFSConnection struct {
	Client       string           `json:"client"`
	Async        bool             `json:"async"`
	SharedDrives []NFSSharedDrive `json:"sharedDrives"`
}

// MarshalJSON encodes strictly the PATCH allow list (client, async, sharedDrives).
func (c NFSConnection) MarshalJSON() ([]byte, error) {
	sd := c.SharedDrives
	if sd == nil {
		sd = []NFSSharedDrive{}
	}
	return json.Marshal(struct {
		Client       string           `json:"client"`
		Async        bool             `json:"async"`
		SharedDrives []NFSSharedDrive `json:"sharedDrives"`
	}{c.Client, c.Async, sd})
}

// NFSSettings is the complete list of NFS client connections on the NAS.
type NFSSettings struct {
	Connections []NFSConnection `json:"connections"`
}

// NFSApplyOptions configures intentional client removals and TOCTOU digest
// verification for NFS planning and applying.
type NFSApplyOptions struct {
	AllowRemoveClients []string
	ExpectedDigest     string
}

// DeclaredClient is what the caller declares for one NFS client.
// NoRootSquash is deliberately absent.
type DeclaredClient struct {
	Client       string
	Async        bool
	SharedDrives map[string]string // drive id -> "rw" or "ro"
}

// RemovedExport identifies an export currently present on an existing NFS
// client that will be removed by the planned configuration.
type RemovedExport struct {
	Client     string
	DriveID    string
	DriveName  string
	Permission string
}

// NFSPlanResult holds the planned PATCH payload and any exports removed from
// existing clients.
type NFSPlanResult struct {
	Payload        NFSSettings
	RemovedExports []RemovedExport
}

// NormalizeClient normalizes an NFS client identifier for case-insensitive,
// whitespace-trimmed matching.
func NormalizeClient(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// CheckForgottenClients checks that every NFS client currently present on the
// NAS appears in declaredClientNames.
func CheckForgottenClients(current NFSSettings, declaredClientNames []string) error {
	return CheckForgottenClientsWithAllowed(current, declaredClientNames, nil)
}

// CheckForgottenClientsWithAllowed checks that every NFS client currently
// present on the NAS is either declared in declaredClientNames or explicitly
// permitted for removal in allowRemoveClients.
func CheckForgottenClientsWithAllowed(current NFSSettings, declaredClientNames, allowRemoveClients []string) error {
	allowed := make(map[string]bool, len(declaredClientNames)+len(allowRemoveClients))
	for _, name := range declaredClientNames {
		if k := NormalizeClient(name); k != "" {
			allowed[k] = true
		}
	}
	for _, name := range allowRemoveClients {
		if k := NormalizeClient(name); k != "" {
			allowed[k] = true
		}
	}
	var problems []string
	for _, c := range current.Connections {
		if !allowed[NormalizeClient(c.Client)] {
			problems = append(problems, fmt.Sprintf("client %s exists on the NAS but is not declared: it would lose its access", c.Client))
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return &NFSPlanError{Problems: problems}
	}
	return nil
}

// FindRemovedClients returns the sorted client names present in current that
// are absent from declaredNames (matched via NormalizeClient).
func FindRemovedClients(current NFSSettings, declaredNames []string) []string {
	declared := make(map[string]bool, len(declaredNames))
	for _, name := range declaredNames {
		if k := NormalizeClient(name); k != "" {
			declared[k] = true
		}
	}
	var removed []string
	for _, conn := range current.Connections {
		if !declared[NormalizeClient(conn.Client)] {
			removed = append(removed, conn.Client)
		}
	}
	sort.Strings(removed)
	return removed
}

// PlanNFS is a strict wrapper around PlanNFSWithOptions with default options.
func PlanNFS(current NFSSettings, drives []Drive, declared []DeclaredClient) (NFSSettings, error) {
	res, err := PlanNFSWithOptions(current, drives, declared, NFSApplyOptions{})
	if err != nil {
		return NFSSettings{}, err
	}
	return res.Payload, nil
}

// PlanNFSWithOptions builds the complete NFS PATCH payload from the current
// state and declaration, enforcing forgotten-client protection, drive/permission
// validation, and CheckNoIsolation as the final lock.
func PlanNFSWithOptions(current NFSSettings, drives []Drive, declared []DeclaredClient, opts NFSApplyOptions) (NFSPlanResult, error) {
	var problems []string
	isolated := isolationStates(drives)
	seen := map[string]bool{}
	declaredShares := map[string]map[string]bool{}
	for _, dc := range declared {
		key := NormalizeClient(dc.Client)
		if key == "" {
			problems = append(problems, "empty client")
			continue
		}
		if seen[key] {
			problems = append(problems, fmt.Sprintf("client %s declared twice", dc.Client))
		}
		seen[key] = true
		shares := make(map[string]bool, len(dc.SharedDrives))
		for id, perm := range dc.SharedDrives {
			shares[id] = true
			if _, ok := isolated[id]; !ok {
				problems = append(problems, fmt.Sprintf("client %s: drive %s unknown on the NAS, or without an nfsIsolated state (personal drive?)", dc.Client, id))
			}
			if perm != PermissionRW && perm != PermissionRO {
				problems = append(problems, fmt.Sprintf("client %s: permission %q (expected rw or ro)", dc.Client, perm))
			}
		}
		declaredShares[key] = shares
	}

	allowRemove := make(map[string]bool, len(opts.AllowRemoveClients))
	for _, c := range opts.AllowRemoveClients {
		if k := NormalizeClient(c); k != "" {
			allowRemove[k] = true
		}
	}
	seenCurrent := map[string]bool{}
	for _, c := range current.Connections {
		key := NormalizeClient(c.Client)
		if key == "" {
			return NFSPlanResult{}, &Violation{
				Reason:  ReasonInvalidNFSInventory,
				Message: "current NFS state contains empty client name",
			}
		}
		if seenCurrent[key] {
			return NFSPlanResult{}, &Violation{
				Reason:  ReasonInvalidNFSInventory,
				ID:      c.Client,
				Message: fmt.Sprintf("current NFS state contains duplicate client %q", c.Client),
			}
		}
		seenCurrent[key] = true
		if !seen[key] && !allowRemove[key] {
			problems = append(problems, fmt.Sprintf("client %s exists on the NAS but is not declared: it would lose its access", c.Client))
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return NFSPlanResult{}, &NFSPlanError{Problems: problems}
	}

	out := NFSSettings{Connections: make([]NFSConnection, 0, len(declared))}
	for _, dc := range declared {
		conn := NFSConnection{Client: strings.TrimSpace(dc.Client), Async: dc.Async, SharedDrives: []NFSSharedDrive{}}
		ids := make([]string, 0, len(dc.SharedDrives))
		for id := range dc.SharedDrives {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			conn.SharedDrives = append(conn.SharedDrives, NFSSharedDrive{ID: id, Permission: dc.SharedDrives[id], NoRootSquash: isolated[id]})
		}
		out.Connections = append(out.Connections, conn)
	}

	if err := CheckNoIsolation(current, drives, out); err != nil {
		return NFSPlanResult{}, err
	}

	driveNames := make(map[string]string, len(drives))
	for _, d := range drives {
		driveNames[d.ID] = d.Name
	}

	var removed []RemovedExport
	for _, c := range current.Connections {
		key := NormalizeClient(c.Client)
		if !seen[key] {
			continue
		}
		kept := declaredShares[key]
		for _, sd := range c.SharedDrives {
			if !kept[sd.ID] {
				name := driveNames[sd.ID]
				if name == "" {
					name = sd.Name
				}
				removed = append(removed, RemovedExport{
					Client:     c.Client,
					DriveID:    sd.ID,
					DriveName:  name,
					Permission: sd.Permission,
				})
			}
		}
	}
	sort.Slice(removed, func(i, j int) bool {
		if removed[i].Client != removed[j].Client {
			return removed[i].Client < removed[j].Client
		}
		return removed[i].DriveID < removed[j].DriveID
	})

	return NFSPlanResult{Payload: out, RemovedExports: removed}, nil
}

// CheckNoIsolation is the last lock before any write: no drive that is not
// already isolated may receive noRootSquash = true.
func CheckNoIsolation(_ NFSSettings, drives []Drive, payload NFSSettings) error {
	isolated := isolationStates(drives)
	for _, c := range payload.Connections {
		for _, p := range c.SharedDrives {
			if p.NoRootSquash && !isolated[p.ID] {
				return &Violation{
					Reason:  ReasonNFSIsolationBlocked,
					ID:      p.ID,
					Message: "rejected: noRootSquash=true on drive " + p.ID + " would switch it to NFS Isolated mode PERMANENTLY",
				}
			}
		}
	}
	return nil
}

func isolationStates(drives []Drive) map[string]bool {
	isolated := map[string]bool{}
	for _, d := range drives {
		if d.Type == "shared" && d.NFSIsolated != nil {
			isolated[d.ID] = *d.NFSIsolated
		}
	}
	return isolated
}
