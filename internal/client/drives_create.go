package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// CreateSharedDrive creates an empty unencrypted shared drive with unlimited
// quota under createDriveMu. It is a backward-compatible wrapper around
// CreateSharedDriveWithOptions.
func (c *Client) CreateSharedDrive(ctx context.Context, name, pool string) (Drive, error) {
	return c.CreateSharedDriveWithOptions(ctx, CreateSharedDriveOptions{
		Name:          name,
		StoragePoolID: pool,
		QuotaGB:       -1,
		Security:      SecurityNone,
	})
}

// CreateSharedDriveWithOptions creates a shared drive atomically under
// createDriveMu using Drive 4.6.4's POST /proxy/drive/api/v1/shared payload.
//
// When opts.Security == "encryption", it exchanges opts.EncryptionPoolPassword
// in-memory via POST /proxy/drive/api/v1/encryption/storage/pools/<poolId>/auth
// and sends Authorization: Bearer <accessToken> ONLY on POST /v1/shared.
func (c *Client) CreateSharedDriveWithOptions(ctx context.Context, opts CreateSharedDriveOptions) (Drive, error) {
	security, members, groups, err := validateCreateOptions(opts)
	if err != nil {
		return Drive{}, err
	}
	requireRichReadback := security == SecurityEncryption ||
		len(members) > 0 ||
		len(groups) > 0 ||
		opts.SambaRecycleEnabled ||
		opts.QuotaGB != -1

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

		chosenPool, template, err := PlanCreateSharedDriveWithPools(ds, pools, opts.Name, opts.StoragePoolID)
		if err != nil {
			return Drive{}, err
		}
		seenGen := c.currentSessionGen()
		if blErr := c.checkLiveBlacklist(ctx, opts.Name, "/shared"); blErr != nil {
			if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(blErr) {
				if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
					return Drive{}, loginErr
				}
				continue
			}
			return Drive{}, blErr
		}

		var headers map[string]string
		if security == SecurityEncryption {
			accessToken, encErr := c.authenticateEncryptionPool(ctx, chosenPool, opts.EncryptionPoolPassword)
			if encErr != nil {
				var ce *Error
				if attempt+1 < maxGuardedAuthAttempts && errors.As(encErr, &ce) && ce.Status == http.StatusForbidden && strings.EqualFold(ce.Code, "ErrCSRF") {
					if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
						return Drive{}, loginErr
					}
					continue
				}
				return Drive{}, encErr
			}
			headers = map[string]string{"Authorization": "Bearer " + accessToken}
		}

		body := createBody{
			Name:                opts.Name,
			StoragePoolID:       chosenPool,
			Quota:               opts.QuotaGB,
			Members:             members,
			Groups:              groups,
			Security:            security,
			DataSync:            template.DataSync,
			RecordSize:          template.RecordSize,
			CompressionLevel:    template.CompressionLevel,
			Deduplication:       template.Deduplication,
			SambaRecycleEnabled: opts.SambaRecycleEnabled,
		}
		postErr := c.callV1WithHeaders(ctx, http.MethodPost, "/shared", headers, body, nil)
		headers = nil
		if postErr != nil {
			ambiguous := isAmbiguousWriteError(postErr)
			preExecAuth := c.isPreExecAuthRejection(postErr)
			safePostErr := postErr
			if security == SecurityEncryption {
				safePostErr = sanitizeEncryptionError(postErr, "/shared", "encrypted_create_failed", "encrypted shared drive creation failed")
			}
			if attempt+1 < maxGuardedAuthAttempts && preExecAuth {
				if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
					return Drive{}, loginErr
				}
				continue
			}
			if ambiguous {
				checkCtx := ctx
				var cancel context.CancelFunc
				if ctx.Err() != nil {
					checkCtx, cancel = context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
					defer cancel()
				}
				after, listErr := c.ListDrives(checkCtx)
				if listErr != nil {
					cause := errors.Join(safePostErr, listErr)
					if security == SecurityEncryption {
						cause = listErr
					}
					return Drive{}, &Error{
						Kind:    KindAmbiguousWrite,
						Code:    "ambiguous_write_unverified",
						Path:    "/shared",
						Message: fmt.Sprintf("POST /shared for %q failed ambiguously and reconciling NAS inventory also failed", opts.Name),
						Detail:  "Inspect the NAS before retrying creation to avoid creating a duplicate drive.",
						Cause:   cause,
					}
				}
				created, found, matchErr := matchCreatedDrive(after, preflightIDs, opts.Name, chosenPool)
				if matchErr != nil {
					return Drive{}, matchErr
				}
				if found {
					var cause error
					if security != SecurityEncryption {
						cause = safePostErr
					}
					return Drive{}, &Error{
						Kind:      KindAmbiguousWrite,
						Code:      "ambiguous_write",
						Path:      "/shared",
						CreatedID: created.ID,
						Message:   fmt.Sprintf("shared drive %q was created (id %s) despite an ambiguous POST /shared error", created.Name, created.ID),
						Detail:    fmt.Sprintf("Do not retry creation; import the created drive with id %q.", created.ID),
						Cause:     cause,
					}
				}
			}
			return Drive{}, safePostErr
		}

		after, err := c.ListDrives(ctx)
		if err != nil {
			return Drive{}, &Error{
				Kind:    KindAmbiguousWrite,
				Code:    "readback_failed",
				Path:    "/shared",
				Message: fmt.Sprintf("shared drive %q created, but reading it back failed", opts.Name),
				Cause:   err,
			}
		}
		created, found, matchErr := matchCreatedDrive(after, preflightIDs, opts.Name, chosenPool)
		if matchErr != nil {
			return Drive{}, matchErr
		}
		if !found {
			return Drive{}, &Error{
				Kind:    KindContractDrift,
				Code:    "readback_missing",
				Path:    "/shared",
				Message: fmt.Sprintf("shared drive %q created on pool %q but not found as a new drive when reading it back", opts.Name, chosenPool),
			}
		}
		sharedAfter, sharedErr := c.ListSharedDrives(ctx)
		if sharedErr == nil {
			matchedShared := false
			for _, sd := range sharedAfter {
				if sd.ID == created.ID {
					merged, mergeErr := mergeDriveWithShared(created, sd)
					if mergeErr != nil {
						return Drive{}, &Error{
							Kind:      KindContractDrift,
							Code:      "create_readback_conflict",
							Path:      "/shared",
							CreatedID: created.ID,
							Message:   fmt.Sprintf("shared drive %q created (id %s), but /drives and /shared inventories disagreed", opts.Name, created.ID),
							Cause:     mergeErr,
						}
					}
					created = merged
					matchedShared = true
					break
				}
			}
			if !matchedShared {
				return Drive{}, &Error{
					Kind:      KindContractDrift,
					Code:      "create_not_converged",
					Path:      "/shared",
					CreatedID: created.ID,
					Message:   fmt.Sprintf("shared drive %q created (id %s) in /drives but missing from /shared inventory", opts.Name, created.ID),
				}
			}
			if err := verifyCreatedDriveConvergence(created, security, opts.QuotaGB, opts.SambaRecycleEnabled, members, groups); err != nil {
				return Drive{}, err
			}
		} else if requireRichReadback || !IsMissingRouteError(sharedErr, "/shared", apiV1Prefix+"/shared") {
			return Drive{}, &Error{
				Kind:      KindAmbiguousWrite,
				Code:      "readback_failed",
				Path:      "/shared",
				CreatedID: created.ID,
				Message:   fmt.Sprintf("shared drive %q created (id %s), but confirming shared drive security/grants via GET /shared failed", opts.Name, created.ID),
				Cause:     sharedErr,
			}
		}
		return created, nil
	}
	return Drive{}, nil
}

func verifyCreatedDriveConvergence(created Drive, wantSecurity string, wantQuota int64, wantRecycle bool, wantMembers []DriveMember, wantGroups []DriveGroup) error {
	if created.EffectiveSecurity() != wantSecurity {
		return &Error{
			Kind:      KindContractDrift,
			Code:      "create_not_converged",
			Path:      "/shared",
			CreatedID: created.ID,
			Message:   fmt.Sprintf("shared drive %q created (id %s) with security %q instead of requested %q", created.Name, created.ID, created.EffectiveSecurity(), wantSecurity),
		}
	}
	if wantSecurity == SecurityEncryption && !strings.EqualFold(created.EffectiveEncryptionStatus(), "encrypted") {
		return &Error{
			Kind:      KindContractDrift,
			Code:      "create_not_converged",
			Path:      "/shared",
			CreatedID: created.ID,
			Message:   fmt.Sprintf("encrypted shared drive %q created (id %s) with encryptionStatus %q instead of encrypted", created.Name, created.ID, created.EffectiveEncryptionStatus()),
		}
	}
	if wantSecurity == SecurityNone && strings.EqualFold(created.EffectiveEncryptionStatus(), "encrypted") {
		return &Error{
			Kind:      KindContractDrift,
			Code:      "create_not_converged",
			Path:      "/shared",
			CreatedID: created.ID,
			Message:   fmt.Sprintf("unencrypted shared drive %q created (id %s) with unexpected encryptionStatus %q", created.Name, created.ID, created.EffectiveEncryptionStatus()),
		}
	}
	if created.Quota != wantQuota {
		return &Error{
			Kind:      KindContractDrift,
			Code:      "create_not_converged",
			Path:      "/shared",
			CreatedID: created.ID,
			Message:   fmt.Sprintf("shared drive %q created (id %s) with quota %d GB instead of requested %d GB", created.Name, created.ID, created.Quota, wantQuota),
		}
	}
	if created.SambaRecycleEnabled == nil || *created.SambaRecycleEnabled != wantRecycle {
		return &Error{
			Kind:      KindContractDrift,
			Code:      "create_not_converged",
			Path:      "/shared",
			CreatedID: created.ID,
			Message:   fmt.Sprintf("shared drive %q created (id %s) with sambaRecycleEnabled not matching requested %t", created.Name, created.ID, wantRecycle),
		}
	}
	gotAccess := canonicalAccessState(created)
	if !driveMembersEqual(gotAccess.Members, wantMembers) || !driveGroupsEqual(gotAccess.Groups, wantGroups) {
		return &Error{
			Kind:      KindContractDrift,
			Code:      "create_not_converged",
			Path:      "/shared",
			CreatedID: created.ID,
			Message:   fmt.Sprintf("shared drive %q created (id %s), but initial members/groups did not match requested atomic grants", created.Name, created.ID),
		}
	}
	return nil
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
