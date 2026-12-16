package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// NFS permissions of UniFi Drive.
//
// Format used by the "Services > NFS" screen of the Drive web UI:
//
//	PATCH /services/nfs/advanced-settings
//	{"connections":[{"client":"192.0.2.20","async":false,
//	   "sharedDrives":[{"id":"<driveId>","permission":"rw","noRootSquash":false}]}]}
//
// The list sent REPLACES the whole list on the NAS: a forgotten client loses
// its access. The web UI always sends the whole list.
//
// noRootSquash = true is the "Isolated" choice of the web UI. On a drive that
// is not isolated yet, it triggers the PERMANENT switch to Isolated mode
// (dialog "This change is permanent and cannot be undone"). This client
// therefore never lets anyone choose noRootSquash: it copies the current
// nfsIsolated state of the drive.

// Permission of a client on a shared drive.
const (
	PermissionRW = "rw"
	PermissionRO = "ro"
)

// NFSSharedDrive is a shared drive as seen by an NFS client.
//
// A real NAS returns id, name, permission, status, encryptionStatus and
// errorCodes, and NOT noRootSquash. The extra fields are read-only: the PATCH
// only sends the allow list id, permission, noRootSquash (see MarshalJSON).
type NFSSharedDrive struct {
	ID           string `json:"id"`
	Permission   string `json:"permission"`
	NoRootSquash bool   `json:"noRootSquash"`
	// Read-only, never sent.
	Name   string `json:"name,omitempty"`
	Status string `json:"status,omitempty"`
}

// NFSConnection is an NFS client (IP address or host name) and its drives.
// Also returned, and ignored: errorCodes (read-only).
type NFSConnection struct {
	Client       string           `json:"client"`
	Async        bool             `json:"async"`
	SharedDrives []NFSSharedDrive `json:"sharedDrives"`
}

// MarshalJSON: allow list of the PATCH, nothing else is sent.
func (p NFSSharedDrive) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ID           string `json:"id"`
		Permission   string `json:"permission"`
		NoRootSquash bool   `json:"noRootSquash"`
	}{p.ID, p.Permission, p.NoRootSquash})
}

// MarshalJSON: allow list of the PATCH, nothing else is sent.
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

// NFSSettings is the complete list of NFS clients of the NAS.
// The NAS also returns domainName, maxProtocolVersion and security: they are
// neither read nor sent (the PATCH only carries connections).
type NFSSettings struct {
	Connections []NFSConnection `json:"connections"`
}

// NFSApplyOptions configures intentional client removals and TOCTOU digest
// verification for PlanNFSWithOptions and ApplyNFSWithOptions.
type NFSApplyOptions struct {
	// AllowRemoveClients lists existing NAS clients that may intentionally be
	// omitted from the declaration (matched case-insensitively and trimmed).
	AllowRemoveClients []string
	// ExpectedDigest, when non-empty, must match NFSDigest(current) immediately
	// before applying; otherwise ApplyNFSWithOptions fails with
	// KindPreconditionFailed.
	ExpectedDigest string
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

const nfsPath = "/services/nfs/advanced-settings"

// ReadNFS returns the complete list of NFS clients, validating every inventory
// entry fail-closed so malformed or partial reads never wipe NAS NFS rules.
func (c *Client) ReadNFS(ctx context.Context) (NFSSettings, error) {
	var r NFSSettings
	if err := c.call(ctx, http.MethodGet, nfsPath, nil, &r); err != nil {
		return NFSSettings{}, err
	}
	if err := validateNFSInventory(r); err != nil {
		return NFSSettings{}, err
	}
	return r, nil
}

func validateNFSInventory(r NFSSettings) error {
	// A truly empty list is []; missing or null is a failed read. Taking it
	// for "no clients" would wipe the whole NAS list on the next PATCH.
	if r.Connections == nil {
		return &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "read",
			Message: "response without connections: read rejected (protects the NFS list)",
			Path:    nfsPath,
		}
	}
	seenClients := make(map[string]bool, len(r.Connections))
	for _, conn := range r.Connections {
		key := normalize(conn.Client)
		if key == "" {
			return &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_inventory",
				Message: "NFS connection has empty client name: read rejected",
				Path:    nfsPath,
			}
		}
		if seenClients[key] {
			return &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_inventory",
				Message: fmt.Sprintf("duplicate NFS client %q in inventory: read rejected", conn.Client),
				Path:    nfsPath,
			}
		}
		seenClients[key] = true
		if conn.SharedDrives == nil {
			return &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_inventory",
				Message: fmt.Sprintf("NFS client %q missing sharedDrives list: read rejected", conn.Client),
				Path:    nfsPath,
			}
		}
		for _, sd := range conn.SharedDrives {
			if strings.TrimSpace(sd.ID) == "" {
				return &Error{
					Kind:    KindContractDrift,
					Status:  http.StatusOK,
					Code:    "invalid_inventory",
					Message: fmt.Sprintf("NFS client %q has share entry with empty drive id: read rejected", conn.Client),
					Path:    nfsPath,
				}
			}
			if sd.Permission != PermissionRW && sd.Permission != PermissionRO {
				return &Error{
					Kind:    KindContractDrift,
					Status:  http.StatusOK,
					Code:    "invalid_inventory",
					Message: fmt.Sprintf("NFS client %q share %q has invalid permission %q: read rejected", conn.Client, sd.ID, sd.Permission),
					Path:    nfsPath,
				}
			}
		}
	}
	return nil
}

// ApplyNFS is a backward-compatible wrapper around ApplyNFSWithOptions with
// default (strict) options.
func (c *Client) ApplyNFS(ctx context.Context, declared []DeclaredClient) (NFSSettings, error) {
	res, err := c.ApplyNFSWithOptions(ctx, declared, NFSApplyOptions{})
	if err != nil {
		return NFSSettings{}, err
	}
	return res.Payload, nil
}

// ApplyNFSWithOptions is the serialized NFS write path. Under nfsMu, it reads
// the live NAS state (NFS clients and drives), checks ExpectedDigest if set,
// builds and validates the plan via PlanNFSWithOptions, enforces
// CheckNoIsolation as the final lock, and PATCHes the NAS list. If the PATCH
// fails with a confirmed pre-execution auth rejection (401 or 403 ErrCSRF), it
// refreshes the session and re-runs the full guarded read + digest + plan +
// write under nfsMu.
func (c *Client) ApplyNFSWithOptions(ctx context.Context, declared []DeclaredClient, opts NFSApplyOptions) (NFSPlanResult, error) {
	c.nfsMu.Lock()
	defer c.nfsMu.Unlock()

	const maxGuardedAuthAttempts = 4
	for attempt := 0; attempt < maxGuardedAuthAttempts; attempt++ {
		current, err := c.ReadNFS(ctx)
		if err != nil {
			return NFSPlanResult{}, err
		}
		if opts.ExpectedDigest != "" {
			actual := NFSDigest(current)
			if actual != opts.ExpectedDigest {
				return NFSPlanResult{}, &Error{
					Kind:    KindPreconditionFailed,
					Code:    "precondition_failed",
					Path:    nfsPath,
					Message: fmt.Sprintf("NFS settings changed on the NAS since plan (expected digest %s, got %s)", opts.ExpectedDigest, actual),
					Detail:  "Re-run plan to refresh state before applying.",
				}
			}
		}
		drives, err := c.ListDrives(ctx)
		if err != nil {
			return NFSPlanResult{}, err
		}
		res, err := PlanNFSWithOptions(current, drives, declared, opts)
		if err != nil {
			return NFSPlanResult{}, err
		}
		if err := CheckNoIsolation(current, drives, res.Payload); err != nil {
			return NFSPlanResult{}, err
		}
		seenGen := c.currentSessionGen()
		if err := c.call(ctx, http.MethodPatch, nfsPath, res.Payload, nil); err != nil {
			if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(err) {
				if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
					return NFSPlanResult{}, loginErr
				}
				continue
			}
			return NFSPlanResult{}, err
		}
		return res, nil
	}
	return NFSPlanResult{}, nil
}

// DeclaredClient is what the user declares for one NFS client.
// noRootSquash is deliberately absent.
type DeclaredClient struct {
	Client       string
	Async        bool
	SharedDrives map[string]string // drive id -> "rw" or "ro"
}

// NFSPlanError lists what makes an NFS plan unsafe.
type NFSPlanError struct {
	Problems []string
}

func (e *NFSPlanError) Error() string {
	return "unifidrive: NFS plan rejected:\n  - " + strings.Join(e.Problems, "\n  - ")
}

// CheckForgottenClients checks that every NFS client currently present on the
// NAS appears in declaredClientNames (matched case-insensitively and trimmed).
// This allows plan-time checks even when share IDs are not yet known.
func CheckForgottenClients(current NFSSettings, declaredClientNames []string) error {
	return CheckForgottenClientsWithAllowed(current, declaredClientNames, nil)
}

// CheckForgottenClientsWithAllowed checks that every NFS client currently
// present on the NAS is either declared in declaredClientNames or explicitly
// permitted for removal in allowRemoveClients.
func CheckForgottenClientsWithAllowed(current NFSSettings, declaredClientNames, allowRemoveClients []string) error {
	allowed := make(map[string]bool, len(declaredClientNames)+len(allowRemoveClients))
	for _, name := range declaredClientNames {
		if k := normalize(name); k != "" {
			allowed[k] = true
		}
	}
	for _, name := range allowRemoveClients {
		if k := normalize(name); k != "" {
			allowed[k] = true
		}
	}
	var problems []string
	for _, c := range current.Connections {
		if !allowed[normalize(c.Client)] {
			problems = append(problems, fmt.Sprintf("client %s exists on the NAS but is not declared: it would lose its access", c.Client))
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return &NFSPlanError{Problems: problems}
	}
	return nil
}

// PlanNFS is a backward-compatible wrapper around PlanNFSWithOptions with
// default (strict) options.
func PlanNFS(current NFSSettings, drives []Drive, declared []DeclaredClient) (NFSSettings, error) {
	res, err := PlanNFSWithOptions(current, drives, declared, NFSApplyOptions{})
	if err != nil {
		return NFSSettings{}, err
	}
	return res.Payload, nil
}

// PlanNFSWithOptions builds the list to send to the NAS from the current state
// and the COMPLETE declaration. It fails (*NFSPlanError) when:
//   - a client present on the NAS is not declared and not in opts.AllowRemoveClients;
//   - a declared drive does not exist or has no known nfsIsolated state;
//   - a permission is neither "rw" nor "ro";
//   - a client is declared twice or empty.
//
// It also reports RemovedExports for existing clients that remain declared but
// lose one or more share exports. noRootSquash is copied from the nfsIsolated
// state of each drive, and CheckNoIsolation is enforced as the final lock.
func PlanNFSWithOptions(current NFSSettings, drives []Drive, declared []DeclaredClient, opts NFSApplyOptions) (NFSPlanResult, error) {
	var problems []string
	isolated := isolationStates(drives)
	seen := map[string]bool{}
	declaredShares := map[string]map[string]bool{}
	for _, dc := range declared {
		key := normalize(dc.Client)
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
		if k := normalize(c); k != "" {
			allowRemove[k] = true
		}
	}
	seenCurrent := map[string]bool{}
	for _, c := range current.Connections {
		key := normalize(c.Client)
		if key == "" {
			return NFSPlanResult{}, &Error{
				Kind:    KindContractDrift,
				Code:    "invalid_inventory",
				Path:    nfsPath,
				Message: "current NFS state contains empty client name",
			}
		}
		if seenCurrent[key] {
			return NFSPlanResult{}, &Error{
				Kind:    KindContractDrift,
				Code:    "invalid_inventory",
				Path:    nfsPath,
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
		key := normalize(c.Client)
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
// isolated yet may receive noRootSquash = true.
func CheckNoIsolation(_ NFSSettings, drives []Drive, payload NFSSettings) error {
	isolated := isolationStates(drives)
	for _, c := range payload.Connections {
		for _, p := range c.SharedDrives {
			if p.NoRootSquash && !isolated[p.ID] {
				return &Error{
					Kind:    KindUnsupported,
					Code:    "nfs_isolation_blocked",
					Path:    nfsPath,
					Message: "rejected: noRootSquash=true on drive " + p.ID + " would switch it to NFS Isolated mode PERMANENTLY",
				}
			}
		}
	}
	return nil
}

// isolationStates: drive id -> nfsIsolated, only for shared drives whose
// state the NAS reports. A drive missing from the map is rejected by PlanNFS
// and can never receive noRootSquash = true.
func isolationStates(drives []Drive) map[string]bool {
	isolated := map[string]bool{}
	for _, d := range drives {
		if d.Type == "shared" && d.NFSIsolated != nil {
			isolated[d.ID] = *d.NFSIsolated
		}
	}
	return isolated
}

func normalize(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
