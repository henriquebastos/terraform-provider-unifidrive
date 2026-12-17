package client

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// UpdateSharedDrive updates mutable local properties of a shared drive
// (name, quota, sambaRecycleEnabled) under driveMu(id) using Drive 4.6.4's
// PATCH /proxy/drive/api/v1/shared/<current.Name>.
//
// Only changed fields are sent. Lowering quota below current.Usage is rejected
// with KindPreconditionFailed unless opts.AllowBelowUsage is true.
func (c *Client) UpdateSharedDrive(ctx context.Context, id string, opts UpdateSharedDriveOptions) (Drive, error) {
	if strings.TrimSpace(id) == "" {
		return Drive{}, &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_drive_id",
			Path:    "/shared",
			Message: "drive id must be non-empty",
		}
	}
	if opts.Name != nil {
		if err := ValidateSharedDriveName(*opts.Name); err != nil {
			return Drive{}, err
		}
	}
	if opts.QuotaGB != nil {
		if err := validateQuotaGB(*opts.QuotaGB, "/shared"); err != nil {
			return Drive{}, err
		}
	}

	mu := c.driveMu(id)
	mu.Lock()
	defer mu.Unlock()

	const maxGuardedAuthAttempts = 4
	for attempt := 0; attempt < maxGuardedAuthAttempts; attempt++ {
		current, allDrives, err := c.lookupSharedDriveWithInventory(ctx, id, "")
		if err != nil {
			return Drive{}, err
		}
		if opts.ExpectedDigest != "" {
			actual := DriveDigest(current)
			if actual != opts.ExpectedDigest {
				return Drive{}, &Error{
					Kind:    KindPreconditionFailed,
					Code:    "precondition_failed",
					Path:    "/shared/" + url.PathEscape(current.Name),
					Message: fmt.Sprintf("drive %q (%s) changed on the NAS since plan (expected digest %s, got %s)", current.Name, id, opts.ExpectedDigest, actual),
					Detail:  "Re-run plan to refresh state before applying.",
				}
			}
		}

		patch := make(map[string]any)
		renaming := opts.Name != nil && *opts.Name != current.Name
		if renaming {
			for _, d := range allDrives {
				if d.ID != id && strings.EqualFold(d.Name, *opts.Name) {
					return Drive{}, &Error{
						Kind:          KindConflict,
						Code:          "already_exists",
						Path:          "/shared",
						ConflictingID: d.ID,
						Message:       fmt.Sprintf("a drive named %q already exists", d.Name),
					}
				}
			}
			patch["name"] = *opts.Name
		}

		if opts.QuotaGB != nil && *opts.QuotaGB != current.Quota {
			if *opts.QuotaGB > 0 {
				if !current.UsageKnown && !opts.AllowBelowUsage {
					return Drive{}, &Error{
						Kind:    KindPreconditionFailed,
						Code:    "usage_unknown",
						Path:    "/shared/" + url.PathEscape(current.Name),
						Message: fmt.Sprintf("cannot verify finite quota %d GB against current usage on %q because the NAS omitted usage", *opts.QuotaGB, current.Name),
						Detail:  "Ensure the NAS reports drive usage or set allow_below_usage = true to explicitly bypass the usage guard.",
					}
				}
				quotaBytes := *opts.QuotaGB * siBytesPerGB
				if current.UsageKnown && quotaBytes < current.Usage && !opts.AllowBelowUsage {
					return Drive{}, &Error{
						Kind:    KindPreconditionFailed,
						Code:    "quota_below_usage",
						Path:    "/shared/" + url.PathEscape(current.Name),
						Message: fmt.Sprintf("requested quota %d GB (%d bytes) is below current drive usage (%d bytes) on %q", *opts.QuotaGB, quotaBytes, current.Usage, current.Name),
						Detail:  "Increase quota_gb above current usage or set allow_below_usage = true to explicitly allow shrinking quota below current usage.",
					}
				}
			}
			patch["quota"] = *opts.QuotaGB
		}

		if opts.SambaRecycleEnabled != nil {
			if current.SambaRecycleEnabled == nil || *current.SambaRecycleEnabled != *opts.SambaRecycleEnabled {
				patch["sambaRecycleEnabled"] = *opts.SambaRecycleEnabled
			}
		}

		if len(patch) == 0 {
			return current, nil
		}

		if !isSafeRenamePathSegment(current.Name) {
			return Drive{}, &Error{
				Kind:    KindContractDrift,
				Code:    "unsafe_drive_name",
				Path:    "/shared",
				Message: fmt.Sprintf("drive %s has unsafe current name %q for path-addressed PATCH", id, current.Name),
			}
		}
		for _, d := range allDrives {
			if d.ID != id && d.Type == "shared" && strings.EqualFold(d.Name, current.Name) {
				return Drive{}, &Error{
					Kind:          KindConflict,
					Code:          "ambiguous_current_name",
					Path:          "/shared",
					ConflictingID: d.ID,
					Message:       fmt.Sprintf("cannot safely update drive %s: another shared drive (%s) also has name %q", id, d.ID, d.Name),
				}
			}
		}

		seenGen := c.currentSessionGen()
		if renaming {
			if blErr := c.checkLiveBlacklist(ctx, *opts.Name, "/shared"); blErr != nil {
				if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(blErr) {
					if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
						return Drive{}, loginErr
					}
					continue
				}
				return Drive{}, blErr
			}
		}

		patchPath := "/shared/" + url.PathEscape(current.Name)
		if err := c.callV1(ctx, http.MethodPatch, patchPath, patch, nil); err != nil {
			if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(err) {
				if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
					return Drive{}, loginErr
				}
				continue
			}
			return Drive{}, err
		}

		after, err := c.LookupSharedDriveByID(ctx, id, "")
		if err != nil {
			return Drive{}, &Error{
				Kind:    KindAmbiguousWrite,
				Code:    "update_readback_failed",
				Path:    patchPath,
				Message: fmt.Sprintf("update of shared drive %s sent, but confirming converged state failed", id),
				Cause:   err,
			}
		}
		if opts.Name != nil && after.Name != *opts.Name {
			return Drive{}, &Error{
				Kind:    KindContractDrift,
				Code:    "update_not_converged",
				Path:    patchPath,
				Message: fmt.Sprintf("update of drive %s name to %q did not converge (observed %q)", id, *opts.Name, after.Name),
			}
		}
		if opts.QuotaGB != nil && after.Quota != *opts.QuotaGB {
			return Drive{}, &Error{
				Kind:    KindContractDrift,
				Code:    "update_not_converged",
				Path:    patchPath,
				Message: fmt.Sprintf("update of drive %s quota to %d GB did not converge (observed %d)", id, *opts.QuotaGB, after.Quota),
			}
		}
		if opts.SambaRecycleEnabled != nil && (after.SambaRecycleEnabled == nil || *after.SambaRecycleEnabled != *opts.SambaRecycleEnabled) {
			return Drive{}, &Error{
				Kind:    KindContractDrift,
				Code:    "update_not_converged",
				Path:    patchPath,
				Message: fmt.Sprintf("update of drive %s sambaRecycleEnabled to %t did not converge", id, *opts.SambaRecycleEnabled),
			}
		}
		if after.EffectiveSecurity() != current.EffectiveSecurity() ||
			!strings.EqualFold(after.EffectiveEncryptionStatus(), current.EffectiveEncryptionStatus()) {
			return Drive{}, &Error{
				Kind:    KindContractDrift,
				Code:    "unexpected_encryption_change",
				Path:    patchPath,
				Message: fmt.Sprintf("update of drive %s unexpectedly changed encryption state (was %s/%s, now %s/%s)", id, current.EffectiveSecurity(), current.EffectiveEncryptionStatus(), after.EffectiveSecurity(), after.EffectiveEncryptionStatus()),
			}
		}
		return after, nil
	}
	return Drive{}, nil
}
