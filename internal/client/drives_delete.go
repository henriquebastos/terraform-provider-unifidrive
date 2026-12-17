package client

import (
	"context"
	"fmt"
	"net/http"
	"strings"
)

// DeleteDisposableSharedDrive deletes a disposable shared drive (such as a
// "tfacc_*" hardware acceptance test fixture) via Drive 4.6.4's
// POST /proxy/drive/api/v1/systems/storage/shared/batch-operation.
//
// Safety lock: expectedNamePrefix AND exact expectedName MUST both be non-empty,
// expectedName MUST start with expectedNamePrefix, and the live drive name read
// inside the locked delete MUST equal expectedName; otherwise the delete is
// rejected before any write is sent. Never wire this into production resource
// Delete.
func (c *Client) DeleteDisposableSharedDrive(ctx context.Context, id, expectedNamePrefix, expectedName string) error {
	if strings.TrimSpace(id) == "" || strings.TrimSpace(id) != id {
		return &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_drive_id",
			Path:    batchOperationPath,
			Message: "drive id must be non-empty without leading or trailing whitespace",
		}
	}
	if strings.TrimSpace(expectedNamePrefix) == "" {
		return &Error{
			Kind:    KindPreconditionFailed,
			Code:    "missing_disposable_prefix",
			Path:    batchOperationPath,
			Message: "expectedNamePrefix must be non-empty to guard disposable shared drive deletion",
		}
	}
	if strings.TrimSpace(expectedName) == "" || !strings.HasPrefix(expectedName, expectedNamePrefix) {
		return &Error{
			Kind:    KindPreconditionFailed,
			Code:    "disposable_name_mismatch",
			Path:    batchOperationPath,
			Message: fmt.Sprintf("expectedName %q must be non-empty and start with required disposable prefix %q", expectedName, expectedNamePrefix),
		}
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
		if current.Type != "shared" {
			return &Error{
				Kind:    KindUnsupported,
				Code:    "not_shared",
				Path:    batchOperationPath,
				Message: fmt.Sprintf("%s is not a shared drive (type %q): delete rejected", id, current.Type),
			}
		}
		if !strings.HasPrefix(current.Name, expectedNamePrefix) {
			return &Error{
				Kind:    KindPreconditionFailed,
				Code:    "disposable_prefix_mismatch",
				Path:    batchOperationPath,
				Message: fmt.Sprintf("refusing to delete shared drive %q (%s): name does not have required disposable prefix %q", current.Name, id, expectedNamePrefix),
			}
		}
		if current.Name != expectedName {
			return &Error{
				Kind:    KindPreconditionFailed,
				Code:    "disposable_name_mismatch",
				Path:    batchOperationPath,
				Message: fmt.Sprintf("refusing to delete shared drive %q (%s): name does not match expected disposable share name %q", current.Name, id, expectedName),
			}
		}
		for _, d := range ds {
			if d.ID != id && d.Type == "shared" && strings.EqualFold(d.Name, current.Name) {
				return &Error{
					Kind:          KindConflict,
					Code:          "ambiguous_current_name",
					Path:          batchOperationPath,
					ConflictingID: d.ID,
					Message:       fmt.Sprintf("cannot safely delete drive %s: another shared drive (%s) also has name %q", id, d.ID, d.Name),
				}
			}
		}

		if !strings.EqualFold(current.Status, "deactivated") {
			seenGen := c.currentSessionGen()
			deactivatePayload := map[string]any{
				"action": "deactivate",
				"names":  []string{current.Name},
			}
			if err := c.callV1(ctx, http.MethodPost, batchOperationPath, deactivatePayload, nil); err != nil {
				if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(err) {
					if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
						return loginErr
					}
					continue
				}
				return err
			}
		}

		seenGen := c.currentSessionGen()
		payload := map[string]any{
			"action": "delete",
			"names":  []string{current.Name},
		}
		if err := c.callV1(ctx, http.MethodPost, batchOperationPath, payload, nil); err != nil {
			if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(err) {
				if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
					return loginErr
				}
				continue
			}
			return err
		}

		after, err := c.ListDrives(ctx)
		if err != nil {
			return &Error{
				Kind:    KindAmbiguousWrite,
				Code:    "delete_readback_failed",
				Path:    batchOperationPath,
				Message: fmt.Sprintf("disposable shared drive %q (%s) delete sent, but confirming removal failed", current.Name, id),
				Cause:   err,
			}
		}
		for _, d := range after {
			if d.ID == id {
				return &Error{
					Kind:    KindContractDrift,
					Code:    "delete_not_converged",
					Path:    batchOperationPath,
					Message: fmt.Sprintf("disposable shared drive %q (%s) still present after batch-operation delete", current.Name, id),
				}
			}
		}
		return nil
	}
	return nil
}
