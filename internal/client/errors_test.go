package client

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestErrorKindsAndMatching(t *testing.T) {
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
	if got := EndpointPath(EndpointStorage); got != "/proxy/drive/api/v2/storage" {
		t.Fatalf("EndpointPath(EndpointStorage) = %q", got)
	}
	if got := EndpointPath(EndpointBlacklist); got != "/proxy/drive/api/v1/blacklist" {
		t.Fatalf("EndpointPath(EndpointBlacklist) = %q", got)
	}
	if got := EndpointPath(EndpointID("unknown")); got != "" {
		t.Fatalf("EndpointPath(unknown) = %q, want empty", got)
	}

	// IsMissingEndpoint matches 404/405 only for the matching logical endpoint.
	storage404 := &Error{Kind: KindNotFound, Status: 404, Path: "/storage"}
	if !IsMissingEndpoint(storage404, EndpointStorage) {
		t.Fatal("expected IsMissingEndpoint(storage404, EndpointStorage) = true")
	}
	if IsMissingEndpoint(storage404, EndpointShared) {
		t.Fatal("expected IsMissingEndpoint(storage404, EndpointShared) = false")
	}
	if IsMissingEndpoint(storage404, EndpointID("unknown")) {
		t.Fatal("expected unknown EndpointID to return false")
	}
	shared405 := &Error{Kind: KindUnsupported, Status: 405, Path: apiV1Prefix + "/shared"}
	if !IsMissingEndpoint(shared405, EndpointShared) {
		t.Fatal("expected IsMissingEndpoint(shared405, EndpointShared) = true")
	}
	blacklist404 := &Error{Kind: KindNotFound, Status: 404, Path: "/blacklist"}
	if !IsMissingEndpoint(blacklist404, EndpointBlacklist) {
		t.Fatal("expected IsMissingEndpoint(blacklist404, EndpointBlacklist) = true")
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
