package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/drivecore"
)

// Permission of a client on a shared drive.
const (
	PermissionRW = drivecore.PermissionRW
	PermissionRO = drivecore.PermissionRO
)

// NFS domain types re-exported from internal/drivecore as aliases.
type (
	NFSSharedDrive  = drivecore.NFSSharedDrive
	NFSConnection   = drivecore.NFSConnection
	NFSSettings     = drivecore.NFSSettings
	NFSApplyOptions = drivecore.NFSApplyOptions
	RemovedExport   = drivecore.RemovedExport
	NFSPlanResult   = drivecore.NFSPlanResult
	DeclaredClient  = drivecore.DeclaredClient
	NFSPlanError    = drivecore.NFSPlanError
)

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
		key := drivecore.NormalizeClient(conn.Client)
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
					Detail:  "Refresh the live NAS baseline before retrying.",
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

// CheckForgottenClients checks that every NFS client currently present on the
// NAS appears in declaredClientNames.
func CheckForgottenClients(current NFSSettings, declaredClientNames []string) error {
	return drivecore.CheckForgottenClients(current, declaredClientNames)
}

// CheckForgottenClientsWithAllowed checks that every NFS client currently
// present on the NAS is either declared in declaredClientNames or explicitly
// permitted for removal in allowRemoveClients.
func CheckForgottenClientsWithAllowed(current NFSSettings, declaredClientNames, allowRemoveClients []string) error {
	return drivecore.CheckForgottenClientsWithAllowed(current, declaredClientNames, allowRemoveClients)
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

// PlanNFSWithOptions delegates planning to drivecore.PlanNFSWithOptions and
// maps domain violations into structured client errors.
func PlanNFSWithOptions(current NFSSettings, drives []Drive, declared []DeclaredClient, opts NFSApplyOptions) (NFSPlanResult, error) {
	res, err := drivecore.PlanNFSWithOptions(current, drives, declared, opts)
	if err != nil {
		return NFSPlanResult{}, translateNFSViolation(err)
	}
	return res, nil
}

// CheckNoIsolation delegates to drivecore.CheckNoIsolation and maps domain
// isolation violations into structured client errors.
func CheckNoIsolation(current NFSSettings, drives []Drive, payload NFSSettings) error {
	return translateNFSViolation(drivecore.CheckNoIsolation(current, drives, payload))
}

func translateNFSViolation(err error) error {
	if err == nil {
		return nil
	}
	var v *drivecore.Violation
	if !errors.As(err, &v) {
		return err
	}
	switch v.Reason {
	case drivecore.ReasonInvalidNFSInventory:
		return &Error{
			Kind:    KindContractDrift,
			Code:    "invalid_inventory",
			Path:    nfsPath,
			Message: v.Message,
			Cause:   v,
		}
	case drivecore.ReasonNFSIsolationBlocked:
		return &Error{
			Kind:    KindUnsupported,
			Code:    "nfs_isolation_blocked",
			Path:    nfsPath,
			Message: v.Message,
			Cause:   v,
		}
	default:
		return err
	}
}
