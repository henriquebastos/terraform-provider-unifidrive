package client

import (
	"errors"
	"io"
	"net/http"
	"strings"
)

var errResponseTooLarge = errors.New("response body exceeded maximum allowed size")

func readBoundedBody(r io.Reader, limit int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, errResponseTooLarge
	}
	return raw, nil
}

func defaultStatusCodeMsg(status int) (string, string) {
	switch {
	case status == http.StatusUnauthorized:
		return "unauthorized", "authentication required"
	case status == http.StatusForbidden:
		return "forbidden", "access denied"
	case status == http.StatusNotFound:
		return "not_found", "route or resource not found"
	case status == http.StatusConflict:
		return "conflict", "resource conflict"
	case status == http.StatusPreconditionFailed:
		return "precondition_failed", "precondition failed"
	case status == http.StatusMethodNotAllowed || status == http.StatusNotImplemented:
		return "unsupported", "operation not supported by NAS"
	case status == statusLoginMFARequired:
		return "login_mfa_required", "login requires MFA"
	case status >= 300 && status < 400:
		return "redirect", "unexpected redirect"
	case status == http.StatusTooManyRequests || status >= 500:
		return "server_error", "upstream NAS error"
	default:
		return "json", "unreadable response"
	}
}

// classifyHTTPStatus maps HTTP status codes and sanitized error codes/messages
// to an ErrorKind consistently across both JSON and non-JSON responses.
func classifyHTTPStatus(mode AuthMode, status int, code, msg string) ErrorKind {
	lowerMsg := strings.ToLower(msg)
	lowerCode := strings.ToLower(code)
	if mode == AuthModeAPIKey && status == http.StatusForbidden && strings.Contains(lowerMsg, "invalid auth user id") {
		return KindAuthModeUnsupported
	}
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden, statusLoginMFARequired:
		return KindAuthFailed
	case http.StatusNotFound:
		return KindNotFound
	case http.StatusConflict:
		return KindConflict
	case http.StatusPreconditionFailed:
		return KindPreconditionFailed
	case http.StatusMethodNotAllowed, http.StatusNotImplemented:
		return KindUnsupported
	case http.StatusTooManyRequests:
		return KindUnavailable
	}
	if status >= 500 {
		return KindUnavailable
	}
	if status >= 300 && status < 400 {
		return KindAuthFailed
	}
	// 2xx with envelope error or other 4xx statuses.
	if strings.Contains(lowerCode, "notfound") || strings.Contains(lowerMsg, "not found") {
		return KindNotFound
	}
	if strings.Contains(lowerCode, "conflict") || strings.Contains(lowerMsg, "already exists") {
		return KindConflict
	}
	return KindContractDrift
}
