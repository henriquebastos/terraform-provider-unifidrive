package client

import (
	"errors"
	"fmt"
	"strings"
)

// ErrorKind classifies client errors so callers and Terraform diagnostics can
// distinguish transient failures, auth rejections, drift, conflicts, and safety
// blocks without parsing error strings.
type ErrorKind string

const (
	KindNotFound            ErrorKind = "not_found"
	KindIdentityMismatch    ErrorKind = "identity_mismatch"
	KindAuthFailed          ErrorKind = "auth_failed"
	KindAuthModeUnsupported ErrorKind = "auth_mode_unsupported"
	KindUnavailable         ErrorKind = "unavailable"
	KindContractDrift       ErrorKind = "contract_drift"
	KindPreconditionFailed  ErrorKind = "precondition_failed"
	KindAmbiguousWrite      ErrorKind = "ambiguous_write"
	KindConflict            ErrorKind = "conflict"
	KindUnsupported         ErrorKind = "unsupported"
)

// ErrDriveNotFound indicates confirmed absence of a drive after a valid
// inventory read from the NAS. Transport or route-level HTTP 404 errors do NOT
// match ErrDriveNotFound.
var ErrDriveNotFound = errors.New("unifidrive: drive not found")

// Error is a structured error produced by the UniFi Drive client.
type Error struct {
	Kind          ErrorKind
	Status        int
	Code          string
	Message       string
	Path          string
	Detail        string
	CreatedID     string
	ConflictingID string
	Cause         error

	csrfReject csrfRejectState
}

// csrfRejectState tracks whether an HTTP 403 error's raw unsanitized structured
// error code matched "ErrCSRF" exactly (before SanitizeErrorBody trims/normalizes
// whitespace for diagnostics).
type csrfRejectState uint8

const (
	csrfRejectUnknown csrfRejectState = iota
	csrfRejectConfirmed
	csrfRejectDenied
)

func (e *Error) isExactCSRFRejection() bool {
	if e == nil || e.Status != 403 {
		return false
	}
	switch e.csrfReject {
	case csrfRejectConfirmed:
		return true
	case csrfRejectDenied:
		return false
	default:
		return strings.EqualFold(e.Code, "ErrCSRF")
	}
}

// APIError is kept as a backward-compatible alias for Error.
type APIError = Error

// Error formats a concise, redacted diagnostic string.
func (e *Error) Error() string {
	if e == nil {
		return "unifidrive: <nil>"
	}
	var b strings.Builder
	b.WriteString("unifidrive")
	if e.Path != "" {
		b.WriteByte(' ')
		b.WriteString(e.Path)
	}
	if e.Kind != "" {
		b.WriteString(" [")
		b.WriteString(string(e.Kind))
		b.WriteByte(']')
	}
	b.WriteString(":")
	if e.Status > 0 {
		fmt.Fprintf(&b, " HTTP %d", e.Status)
	}
	if e.Code != "" {
		b.WriteByte(' ')
		b.WriteString(e.Code)
	}
	if e.Message != "" {
		b.WriteByte(' ')
		b.WriteString(e.Message)
	}
	if e.Detail != "" {
		b.WriteString(" — ")
		b.WriteString(e.Detail)
	}
	if e.Message == "" && e.Detail == "" && e.Cause != nil {
		b.WriteByte(' ')
		b.WriteString(e.Cause.Error())
	}
	return b.String()
}

// Unwrap exposes the underlying error for errors.Is / errors.As.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// Is supports matching sentinel *Error targets that specify only Kind.
// ErrDriveNotFound is matched strictly through Cause/Unwrap on confirmed
// inventory absence rather than on arbitrary KindNotFound errors.
func (e *Error) Is(target error) bool {
	if e == nil || target == nil {
		return false
	}
	t, ok := target.(*Error)
	if !ok || t == nil {
		return false
	}
	return t.Kind != "" && e.Kind == t.Kind &&
		t.Status == 0 && t.Code == "" && t.Message == "" &&
		t.Path == "" && t.Detail == "" &&
		t.CreatedID == "" && t.ConflictingID == "" && t.Cause == nil
}

// IsKind reports whether any *Error in err's wrapped chain has the given
// ErrorKind.
func IsKind(err error, kind ErrorKind) bool {
	if err == nil || kind == "" {
		return false
	}
	return errors.Is(err, &Error{Kind: kind})
}
