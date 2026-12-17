package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// UpsertDriveAccessGrant surgically grants or updates one user or group's RBAC
// role on driveID under driveMu(driveID), preserving all other members and
// groups. When expectedGrantDigest is non-empty, verifies AccessGrantDigest
// before mutating.
func (c *Client) UpsertDriveAccessGrant(
	ctx context.Context,
	driveID, principalType, principalID, role, expectedGrantDigest string,
) (DriveAccessState, error) {
	if strings.TrimSpace(driveID) == "" || strings.TrimSpace(driveID) != driveID {
		return DriveAccessState{}, &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_drive_id",
			Path:    "/drives",
			Message: "drive id must be non-empty without leading or trailing whitespace",
		}
	}
	if err := validatePrincipalType(principalType); err != nil {
		return DriveAccessState{}, err
	}
	if strings.TrimSpace(principalID) == "" || strings.TrimSpace(principalID) != principalID {
		return DriveAccessState{}, &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_principal_id",
			Path:    "/drives",
			Message: "principal id must be non-empty without leading or trailing whitespace",
		}
	}
	if err := ValidateDriveRole(role); err != nil {
		return DriveAccessState{}, err
	}

	mu := c.driveMu(driveID)
	mu.Lock()
	defer mu.Unlock()

	membersPath := "/drives/" + url.PathEscape(driveID) + "/members"
	groupsPath := "/drives/" + url.PathEscape(driveID) + "/group-permissions"

	const maxGuardedAuthAttempts = 4
	for attempt := 0; attempt < maxGuardedAuthAttempts; attempt++ {
		current, err := c.LookupSharedDriveByID(ctx, driveID, "")
		if err != nil {
			return DriveAccessState{}, err
		}
		exists, curRole := findGrantRole(current, principalType, principalID)
		if expectedGrantDigest != "" {
			actual := AccessGrantDigest(driveID, principalType, principalID, exists, curRole)
			if actual != expectedGrantDigest {
				return DriveAccessState{}, &Error{
					Kind:    KindPreconditionFailed,
					Code:    "precondition_failed",
					Path:    membersPath,
					Message: fmt.Sprintf("access grant (%s %q) on drive %s changed on the NAS since plan (expected digest %s, got %s)", principalType, sanitizeDiagIdent(principalID), driveID, expectedGrantDigest, actual),
					Detail:  "Re-run plan to refresh grant state before applying.",
				}
			}
		}
		if exists && curRole == role {
			return canonicalAccessState(current), nil
		}

		seenGen := c.currentSessionGen()
		var writePath string
		var writeErr error
		if principalType == PrincipalTypeUser {
			writePath = membersPath
			writeErr = c.callV2Session(ctx, http.MethodPost, membersPath, map[string]any{
				"members": []DriveMember{{ID: principalID, Role: role}},
			}, nil)
		} else {
			writePath = groupsPath
			writeErr = c.callV2Session(ctx, http.MethodPost, groupsPath, map[string]any{
				"groupPermissions": []DriveGroup{{ID: principalID, Role: role}},
				"revokeGroupIds":   []string{},
			}, nil)
		}
		if writeErr != nil {
			if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(writeErr) {
				if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
					return DriveAccessState{}, loginErr
				}
				continue
			}
			return DriveAccessState{}, writeErr
		}

		after, err := c.LookupSharedDriveByID(ctx, driveID, "")
		if err != nil {
			return DriveAccessState{}, &Error{
				Kind:    KindAmbiguousWrite,
				Code:    "access_grant_readback_failed",
				Path:    writePath,
				Message: fmt.Sprintf("access grant upsert for %s on drive %s sent, but confirming state failed", principalType, driveID),
				Cause:   err,
			}
		}
		afterExists, afterRole := findGrantRole(after, principalType, principalID)
		if !afterExists || afterRole != role {
			return DriveAccessState{}, &Error{
				Kind:    KindContractDrift,
				Code:    "access_grant_not_converged",
				Path:    writePath,
				Message: fmt.Sprintf("access grant (%s %q -> %q) on drive %s did not converge after apply", principalType, sanitizeDiagIdent(principalID), role, driveID),
			}
		}
		return canonicalAccessState(after), nil
	}
	return DriveAccessState{}, nil
}

// RevokeDriveAccessGrant surgically revokes one user or group's RBAC grant on
// driveID under driveMu(driveID), preserving all other members and groups.
//
// If driveID no longer exists on the NAS, returns *Error{Kind: KindNotFound}
// wrapping ErrDriveNotFound so provider Delete can detach without deadlocking.
func (c *Client) RevokeDriveAccessGrant(
	ctx context.Context,
	driveID, principalType, principalID, expectedGrantDigest string,
) error {
	if strings.TrimSpace(driveID) == "" || strings.TrimSpace(driveID) != driveID {
		return &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_drive_id",
			Path:    "/drives",
			Message: "drive id must be non-empty without leading or trailing whitespace",
		}
	}
	if err := validatePrincipalType(principalType); err != nil {
		return err
	}
	if strings.TrimSpace(principalID) == "" || strings.TrimSpace(principalID) != principalID {
		return &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_principal_id",
			Path:    "/drives",
			Message: "principal id must be non-empty without leading or trailing whitespace",
		}
	}

	mu := c.driveMu(driveID)
	mu.Lock()
	defer mu.Unlock()

	membersPath := "/drives/" + url.PathEscape(driveID) + "/members"
	groupsPath := "/drives/" + url.PathEscape(driveID) + "/group-permissions"

	const maxGuardedAuthAttempts = 4
	for attempt := 0; attempt < maxGuardedAuthAttempts; attempt++ {
		current, err := c.LookupSharedDriveByID(ctx, driveID, "")
		if err != nil {
			return err
		}
		exists, curRole := findGrantRole(current, principalType, principalID)
		if expectedGrantDigest != "" {
			actual := AccessGrantDigest(driveID, principalType, principalID, exists, curRole)
			if actual != expectedGrantDigest {
				return &Error{
					Kind:    KindPreconditionFailed,
					Code:    "precondition_failed",
					Path:    membersPath,
					Message: fmt.Sprintf("access grant (%s %q) on drive %s changed on the NAS since plan (expected digest %s, got %s)", principalType, sanitizeDiagIdent(principalID), driveID, expectedGrantDigest, actual),
					Detail:  "Re-run plan to refresh grant state before revoking.",
				}
			}
		}
		if !exists {
			return nil
		}

		seenGen := c.currentSessionGen()
		var writePath string
		var writeErr error
		if principalType == PrincipalTypeUser {
			writePath = membersPath
			writeErr = c.callV2Session(ctx, http.MethodPost, membersPath, map[string]any{
				"revokeMemberIds": []string{principalID},
			}, nil)
		} else {
			writePath = groupsPath
			writeErr = c.callV2Session(ctx, http.MethodPost, groupsPath, map[string]any{
				"groupPermissions": []DriveGroup{},
				"revokeGroupIds":   []string{principalID},
			}, nil)
		}
		if writeErr != nil {
			if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(writeErr) {
				if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
					return loginErr
				}
				continue
			}
			// If the drive disappeared between the pre-read and the revoke POST,
			// confirm absence in live inventory and return ErrDriveNotFound so
			// provider Delete can detach cleanly.
			if IsKind(writeErr, KindNotFound) {
				if _, checkErr := c.LookupSharedDriveByID(ctx, driveID, ""); errors.Is(checkErr, ErrDriveNotFound) {
					return checkErr
				}
			}
			return writeErr
		}

		after, err := c.LookupSharedDriveByID(ctx, driveID, "")
		if err != nil {
			return &Error{
				Kind:    KindAmbiguousWrite,
				Code:    "access_grant_readback_failed",
				Path:    writePath,
				Message: fmt.Sprintf("access grant revoke for %s on drive %s sent, but confirming state failed", principalType, driveID),
				Cause:   err,
			}
		}
		if afterExists, _ := findGrantRole(after, principalType, principalID); afterExists {
			return &Error{
				Kind:    KindContractDrift,
				Code:    "access_grant_revoke_not_converged",
				Path:    writePath,
				Message: fmt.Sprintf("access grant (%s %q) on drive %s still present after revoke", principalType, sanitizeDiagIdent(principalID), driveID),
			}
		}
		return nil
	}
	return nil
}
