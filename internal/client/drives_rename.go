package client

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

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
					Detail:  "Refresh the live NAS baseline before retrying.",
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
