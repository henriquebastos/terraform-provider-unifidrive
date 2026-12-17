package client

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestErrorKindsAndMatching(t *testing.T) {
	t.Parallel()
	allKinds := []ErrorKind{
		KindNotFound,
		KindIdentityMismatch,
		KindAuthFailed,
		KindAuthModeUnsupported,
		KindUnavailable,
		KindContractDrift,
		KindPreconditionFailed,
		KindAmbiguousWrite,
		KindConflict,
		KindUnsupported,
	}
	for _, k := range allKinds {
		err := &Error{Kind: k, Status: 418, Code: "code", Message: "msg", Path: "/test", Detail: "detail"}
		if !IsKind(err, k) {
			t.Fatalf("IsKind(%v, %q) = false", err, k)
		}
		wrapped := fmt.Errorf("outer: %w", err)
		if !IsKind(wrapped, k) {
			t.Fatalf("IsKind(wrapped, %q) = false", k)
		}
		if !errors.Is(wrapped, &Error{Kind: k}) {
			t.Fatalf("errors.Is(wrapped, &Error{Kind: %q}) = false", k)
		}
		if !strings.Contains(err.Error(), string(k)) || !strings.Contains(err.Error(), "HTTP 418") || !strings.Contains(err.Error(), "detail") {
			t.Fatalf("unexpected Error() formatting: %q", err.Error())
		}
	}

	// Route-level HTTP 404 (KindNotFound without Cause: ErrDriveNotFound) must NOT match ErrDriveNotFound.
	route404 := &Error{Kind: KindNotFound, Status: 404, Path: "/drives", Message: "route not found"}
	if errors.Is(route404, ErrDriveNotFound) {
		t.Fatal("route-level KindNotFound must NOT match ErrDriveNotFound")
	}

	// Confirmed absence after a valid inventory read wraps ErrDriveNotFound.
	confirmedMissing := &Error{Kind: KindNotFound, Path: "/drives", Message: "missing", Cause: ErrDriveNotFound}
	if !errors.Is(confirmedMissing, ErrDriveNotFound) {
		t.Fatal("expected confirmed inventory absence to match ErrDriveNotFound")
	}

	// KindIdentityMismatch must not match ErrDriveNotFound.
	mismatch := &Error{Kind: KindIdentityMismatch, ConflictingID: "d-2", Path: "/drives", Message: "replaced"}
	if errors.Is(mismatch, ErrDriveNotFound) {
		t.Fatal("KindIdentityMismatch must NOT match ErrDriveNotFound")
	}

	// IsKind traverses the entire wrapped error chain, not just the outermost *Error.
	inner := &Error{Kind: KindUnavailable, Path: "/shared", Message: "network reset"}
	outer := &Error{Kind: KindAmbiguousWrite, Path: "/shared", CreatedID: "d-9", Cause: inner}
	if !IsKind(outer, KindAmbiguousWrite) {
		t.Fatal("expected IsKind to match outer KindAmbiguousWrite")
	}
	if !IsKind(outer, KindUnavailable) {
		t.Fatal("expected IsKind to traverse Cause and match inner KindUnavailable")
	}

	// Kind-only target matching must require CreatedID, ConflictingID, and Cause to be empty.
	if errors.Is(outer, &Error{Kind: KindAmbiguousWrite, CreatedID: "d-other"}) {
		t.Fatal("target with non-empty CreatedID must not match as a kind-only sentinel")
	}
	if errors.Is(mismatch, &Error{Kind: KindIdentityMismatch, ConflictingID: "d-other"}) {
		t.Fatal("target with non-empty ConflictingID must not match as a kind-only sentinel")
	}
	if errors.Is(outer, &Error{Kind: KindAmbiguousWrite, Cause: errors.New("other")}) {
		t.Fatal("target with non-nil Cause must not match as a kind-only sentinel")
	}

	// Nil safety: typed nil *Error must not panic on Is, Error, Unwrap, or IsKind.
	var nilErr *Error
	if nilErr.Is(&Error{Kind: KindNotFound}) {
		t.Fatal("typed nil receiver must return false from Is")
	}
	if outer.Is(nilErr) {
		t.Fatal("typed nil target must return false from Is")
	}
	if IsKind(nilErr, KindNotFound) {
		t.Fatal("typed nil error must return false from IsKind")
	}
	if nilErr.Unwrap() != nil || nilErr.Error() == "" {
		t.Fatal("typed nil Unwrap/Error misbehaved")
	}

	// Unwrap exposes Cause.
	root := errors.New("connection reset")
	unavail := &Error{Kind: KindUnavailable, Path: "/drives", Cause: root}
	if !errors.Is(unavail, root) {
		t.Fatal("expected Unwrap to expose Cause")
	}
	if !strings.Contains(unavail.Error(), "connection reset") {
		t.Fatalf("expected Cause in Error() when Message/Detail empty: %q", unavail.Error())
	}

	// Backward-compatible *APIError alias.
	var apiErr *APIError
	if !errors.As(confirmedMissing, &apiErr) || apiErr.Kind != KindNotFound {
		t.Fatalf("expected *APIError alias to match *Error: %+v", apiErr)
	}
}

func TestEndpointPredicates(t *testing.T) {
	t.Parallel()
	wantPaths := map[EndpointID]string{
		EndpointStorage:          "/proxy/drive/api/v2/storage",
		EndpointShared:           "/proxy/drive/api/v1/shared",
		EndpointBlacklist:        "/proxy/drive/api/v1/blacklist",
		EndpointDrives:           "/proxy/drive/api/v1/drives",
		EndpointUsers:            "/proxy/users/api/v2/users",
		EndpointGroups:           "/proxy/drive/api/v1/groups",
		EndpointUserGroups:       "/proxy/users/api/v2/user_groups",
		EndpointMembers:          "/proxy/drive/api/v2/drives/:id/members",
		EndpointGroupPermissions: "/proxy/drive/api/v2/drives/:id/group-permissions",
		EndpointSnapshotSettings: "/proxy/drive/api/v1/snapshot-settings/shared/:name",
		EndpointNFS:              "/proxy/drive/api/v1/services/nfs/advanced-settings",
	}
	for ep, want := range wantPaths {
		if got := EndpointPath(ep); got != want {
			t.Errorf("EndpointPath(%q) = %q, want %q", ep, got, want)
		}
	}
	if got := EndpointPath(EndpointID("unknown")); got != "" {
		t.Fatalf("EndpointPath(unknown) = %q, want empty", got)
	}

	// Positive & negative IsMissingEndpoint coverage across EVERY declared EndpointID.
	missingCases := []struct {
		ep       EndpointID
		positive []string
		negative []string
	}{
		{
			ep:       EndpointStorage,
			positive: []string{"/storage", "/proxy/drive/api/v2/storage", "/storage?foo=1"},
			negative: []string{"/shared", "/storage/extra", "/proxy/drive/api/v1/storage"},
		},
		{
			ep:       EndpointShared,
			positive: []string{"/shared", "/proxy/drive/api/v1/shared"},
			negative: []string{"/shared/Media", "/proxy/drive/api/v2/shared"},
		},
		{
			ep:       EndpointBlacklist,
			positive: []string{"/blacklist", "/proxy/drive/api/v1/blacklist"},
			negative: []string{"/blacklist/extra", "/drives"},
		},
		{
			ep:       EndpointDrives,
			positive: []string{"/drives", "/proxy/drive/api/v1/drives", "/proxy/drive/api/v2/drives"},
			negative: []string{"/drives/d-1", "/shared"},
		},
		{
			ep:       EndpointUsers,
			positive: []string{"/users", "/proxy/users/api/v2/users", "/proxy/drive/api/v1/users", "/proxy/drive/api/v2/users"},
			negative: []string{"/users/u-1", "/groups"},
		},
		{
			ep:       EndpointGroups,
			positive: []string{"/groups", "/proxy/drive/api/v1/groups", "/proxy/drive/api/v2/groups"},
			negative: []string{"/groups/g-1", "/user_groups"},
		},
		{
			ep:       EndpointUserGroups,
			positive: []string{"/user_groups", "/proxy/users/api/v2/user_groups"},
			negative: []string{"/groups", "/user_groups/g-1"},
		},
		{
			ep:       EndpointMembers,
			positive: []string{"/drives/d-1/members", "/proxy/drive/api/v2/drives/d-1/members", "/drives/d-1/members?x=1"},
			negative: []string{"/drives//members", "/drives/d-1/extra/members", "/drives/d-1/group-permissions", "/proxy/drive/api/v1/drives/d-1/members"},
		},
		{
			ep:       EndpointGroupPermissions,
			positive: []string{"/drives/d-1/group-permissions", "/proxy/drive/api/v2/drives/d-1/group-permissions"},
			negative: []string{"/drives//group-permissions", "/drives/d-1/extra/group-permissions", "/drives/d-1/members"},
		},
		{
			ep:       EndpointSnapshotSettings,
			positive: []string{"/snapshot-settings/shared", "/proxy/drive/api/v1/snapshot-settings/shared", "/snapshot-settings/shared/Media", "/proxy/drive/api/v1/snapshot-settings/shared/Media?force=0"},
			negative: []string{"/snapshot-settings/shared/", "/snapshot-settings/shared/a/b", "/snapshot-settings/personal/Media"},
		},
		{
			ep:       EndpointNFS,
			positive: []string{"/services/nfs/advanced-settings", "/proxy/drive/api/v1/services/nfs/advanced-settings"},
			negative: []string{"/services/nfs/settings", "/shared"},
		},
	}

	for _, tc := range missingCases {
		for _, p := range tc.positive {
			if !IsMissingEndpoint(&Error{Kind: KindNotFound, Status: 404, Path: p}, tc.ep) {
				t.Errorf("IsMissingEndpoint(404 %q, %q) = false, want true", p, tc.ep)
			}
			if !IsMissingEndpoint(&Error{Kind: KindUnsupported, Status: 405, Path: p}, tc.ep) {
				t.Errorf("IsMissingEndpoint(405 %q, %q) = false, want true", p, tc.ep)
			}
			// Non-missing kinds/statuses must stay false even on a matching path.
			if IsMissingEndpoint(&Error{Kind: KindUnavailable, Status: 404, Path: p}, tc.ep) {
				t.Errorf("IsMissingEndpoint(unavailable 404 %q, %q) = true, want false", p, tc.ep)
			}
			if IsMissingEndpoint(&Error{Kind: KindContractDrift, Status: 404, Path: p}, tc.ep) {
				t.Errorf("IsMissingEndpoint(contract_drift 404 %q, %q) = true, want false", p, tc.ep)
			}
			if IsMissingEndpoint(&Error{Kind: KindNotFound, Status: 500, Path: p}, tc.ep) {
				t.Errorf("IsMissingEndpoint(500 %q, %q) = true, want false", p, tc.ep)
			}
		}
		for _, p := range tc.negative {
			if IsMissingEndpoint(&Error{Kind: KindNotFound, Status: 404, Path: p}, tc.ep) {
				t.Errorf("IsMissingEndpoint(404 %q, %q) = true, want false", p, tc.ep)
			}
		}
	}
	if IsMissingEndpoint(&Error{Kind: KindNotFound, Status: 404, Path: "/storage"}, EndpointID("unknown")) {
		t.Fatal("expected unknown EndpointID to return false")
	}
	if IsMissingEndpoint(nil, EndpointStorage) {
		t.Fatal("expected nil error to return false")
	}

	// IsIdentityError identifies UniFi Users and Drive identity/ACL routes.
	identityPaths := []string{
		"/proxy/users/api/v2/users",
		"/proxy/users/api/v2/user_groups?page=1",
		"/users",
		"/groups/g-1",
		"/proxy/drive/api/v2/drives/d-1/members",
		"/proxy/drive/api/v2/drives/d-1/group-permissions",
	}
	for _, p := range identityPaths {
		if !IsIdentityError(&Error{Kind: KindContractDrift, Status: 200, Path: p}) {
			t.Fatalf("expected IsIdentityError(%q) = true", p)
		}
	}
	nonIdentityPaths := []string{"", "/drives", "/storage", "/proxy/drive/api/v1/shared"}
	for _, p := range nonIdentityPaths {
		if IsIdentityError(&Error{Kind: KindContractDrift, Status: 200, Path: p}) {
			t.Fatalf("expected IsIdentityError(%q) = false", p)
		}
	}
	if IsIdentityError(nil) || IsIdentityError(errors.New("plain")) {
		t.Fatal("expected nil/non-client error not to match IsIdentityError")
	}
}
