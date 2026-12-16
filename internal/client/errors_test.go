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

	// ErrDriveNotFound matches KindNotFound, and NOT KindIdentityMismatch.
	notFound := &Error{Kind: KindNotFound, Path: "/drives", Message: "missing"}
	if !errors.Is(notFound, ErrDriveNotFound) {
		t.Fatal("expected KindNotFound to match ErrDriveNotFound")
	}
	mismatch := &Error{Kind: KindIdentityMismatch, ConflictingID: "d-2", Path: "/drives", Message: "replaced"}
	if errors.Is(mismatch, ErrDriveNotFound) {
		t.Fatal("KindIdentityMismatch must NOT match ErrDriveNotFound")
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
	if !errors.As(notFound, &apiErr) || apiErr.Kind != KindNotFound {
		t.Fatalf("expected *APIError alias to match *Error: %+v", apiErr)
	}
}
