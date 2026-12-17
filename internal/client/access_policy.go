package client

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// ReconcileDriveAccessPolicy reconciles the complete authoritative RBAC member
// and group lists of driveID under driveMu(driveID) using Drive 4.6.4's
// surgical v2 endpoints:
//   - POST /proxy/drive/api/v2/drives/<driveID>/members
//   - POST /proxy/drive/api/v2/drives/<driveID>/group-permissions
//
// When expectedDigest is non-empty, it verifies AccessPolicyDigest before the
// first mutation and aborts with KindPreconditionFailed on external drift.
// After applying minimal diffs, it re-reads live state and fails closed with
// KindContractDrift if the NAS silently dropped or altered any grant.
func (c *Client) ReconcileDriveAccessPolicy(
	ctx context.Context,
	driveID string,
	desiredMembers []DriveMember,
	desiredGroups []DriveGroup,
	expectedDigest string,
) (DriveAccessState, error) {
	if strings.TrimSpace(driveID) == "" || strings.TrimSpace(driveID) != driveID {
		return DriveAccessState{}, &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_drive_id",
			Path:    "/drives",
			Message: "drive id must be non-empty without leading or trailing whitespace",
		}
	}
	membersPath := "/drives/" + url.PathEscape(driveID) + "/members"
	groupsPath := "/drives/" + url.PathEscape(driveID) + "/group-permissions"

	canonMembers, err := canonicalizeDriveMembers(desiredMembers, membersPath)
	if err != nil {
		return DriveAccessState{}, err
	}
	canonGroups, err := canonicalizeDriveGroups(desiredGroups, groupsPath)
	if err != nil {
		return DriveAccessState{}, err
	}

	mu := c.driveMu(driveID)
	mu.Lock()
	defer mu.Unlock()

	const maxGuardedAuthAttempts = 4
	expectedCurrentDigest := expectedDigest
	for attempt := 0; attempt < maxGuardedAuthAttempts; attempt++ {
		current, err := c.LookupSharedDriveByID(ctx, driveID, "")
		if err != nil {
			return DriveAccessState{}, err
		}
		if expectedCurrentDigest != "" {
			actual := AccessPolicyDigest(driveID, current.Members, current.Groups)
			if actual != expectedCurrentDigest {
				return DriveAccessState{}, &Error{
					Kind:    KindPreconditionFailed,
					Code:    "precondition_failed",
					Path:    membersPath,
					Message: fmt.Sprintf("access policy for drive %q (%s) changed on the NAS since plan (expected digest %s, got %s)", current.Name, driveID, expectedCurrentDigest, actual),
					Detail:  "Re-run plan to refresh access policy state before applying.",
				}
			}
		}

		membersUpsert, membersRevoke := diffDriveMembers(current.Members, canonMembers)
		groupsUpsert, groupsRevoke := diffDriveGroups(current.Groups, canonGroups)

		if len(membersUpsert) == 0 && len(membersRevoke) == 0 && len(groupsUpsert) == 0 && len(groupsRevoke) == 0 {
			return canonicalAccessState(current), nil
		}

		// Track the exact expected intermediate state after each sub-POST so
		// an auth retry between sub-POSTs verifies no concurrent external grant
		// was added mid-flight before revoking anything.
		expectedMembers := append([]DriveMember{}, current.Members...)
		expectedGroups := append([]DriveGroup{}, current.Groups...)

		if len(membersUpsert) > 0 {
			seenGen := c.currentSessionGen()
			if err := c.callV2Session(ctx, http.MethodPost, membersPath, map[string]any{"members": membersUpsert}, nil); err != nil {
				if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(err) {
					if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
						return DriveAccessState{}, loginErr
					}
					continue
				}
				return DriveAccessState{}, err
			}
			expectedMembers = applyMemberUpserts(expectedMembers, membersUpsert)
			expectedCurrentDigest = AccessPolicyDigest(driveID, expectedMembers, expectedGroups)
		}

		if len(membersRevoke) > 0 {
			seenGen := c.currentSessionGen()
			if err := c.callV2Session(ctx, http.MethodPost, membersPath, map[string]any{"revokeMemberIds": membersRevoke}, nil); err != nil {
				if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(err) {
					if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
						return DriveAccessState{}, loginErr
					}
					continue
				}
				return DriveAccessState{}, err
			}
			expectedMembers = applyMemberRevokes(expectedMembers, membersRevoke)
			expectedCurrentDigest = AccessPolicyDigest(driveID, expectedMembers, expectedGroups)
		}

		if len(groupsUpsert) > 0 || len(groupsRevoke) > 0 {
			seenGen := c.currentSessionGen()
			payload := map[string]any{
				"groupPermissions": nonNilDriveGroups(groupsUpsert),
				"revokeGroupIds":   nonNilStrings(groupsRevoke),
			}
			if err := c.callV2Session(ctx, http.MethodPost, groupsPath, payload, nil); err != nil {
				if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(err) {
					if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
						return DriveAccessState{}, loginErr
					}
					continue
				}
				return DriveAccessState{}, err
			}
		}

		after, err := c.LookupSharedDriveByID(ctx, driveID, "")
		if err != nil {
			return DriveAccessState{}, &Error{
				Kind:    KindAmbiguousWrite,
				Code:    "access_policy_readback_failed",
				Path:    membersPath,
				Message: fmt.Sprintf("access policy updates for drive %s sent, but confirming converged state failed", driveID),
				Cause:   err,
			}
		}
		state := canonicalAccessState(after)
		if !driveMembersEqual(state.Members, canonMembers) || !driveGroupsEqual(state.Groups, canonGroups) {
			return DriveAccessState{}, &Error{
				Kind:    KindContractDrift,
				Code:    "access_policy_not_converged",
				Path:    membersPath,
				Message: fmt.Sprintf("access policy for drive %s did not converge to desired members/groups after apply", driveID),
			}
		}
		return state, nil
	}
	return DriveAccessState{}, nil
}
