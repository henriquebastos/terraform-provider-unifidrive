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

// ErrDriveNotFound indicates that no drive with the requested ID exists in a
// valid inventory returned by the NAS.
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
}

// APIError is kept as a backward-compatible alias for Error.
type APIError = Error

// Error formats a concise, redacted diagnostic string.
func (e *Error) Error() string {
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
	return e.Cause
}

// Is supports matching ErrDriveNotFound when Kind == KindNotFound, as well as
// matching sentinel *Error values that specify only Kind.
func (e *Error) Is(target error) bool {
	if target == ErrDriveNotFound {
		return e.Kind == KindNotFound
	}
	var t *Error
	if errors.As(target, &t) && t == target {
		return t.Kind != "" && e.Kind == t.Kind &&
			t.Status == 0 && t.Code == "" && t.Message == "" && t.Path == "" && t.Detail == ""
	}
	return false
}

// IsKind reports whether err (or any error in its chain) is a *Error with the
// given ErrorKind.
func IsKind(err error, kind ErrorKind) bool {
	var e *Error
	return errors.As(err, &e) && e.Kind == kind
}
