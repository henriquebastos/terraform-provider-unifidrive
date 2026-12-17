package client

import (
	"encoding/json"
	"errors"
	"fmt"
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

func readBoundedResponseBody(r io.Reader, status int, path, readErrMsg string) ([]byte, error) {
	raw, err := readBoundedBody(r, maxResponseBytes)
	if err == nil {
		return raw, nil
	}
	if errors.Is(err, errResponseTooLarge) {
		return nil, &Error{
			Kind:    KindContractDrift,
			Status:  status,
			Code:    "response_too_large",
			Message: "response exceeded 32 MiB limit",
			Path:    path,
		}
	}
	return nil, &Error{
		Kind:    KindUnavailable,
		Status:  status,
		Code:    "read_body",
		Message: readErrMsg,
		Path:    path,
		Cause:   err,
	}
}

type parsedResponse struct {
	env         envelope
	envErr      error
	hasEnvelope bool
	noEnvelope  bool
	bodyHasErr  bool
	invalidJSON bool
}

func parseResponseBody(raw []byte, mode envelopeMode) parsedResponse {
	var parsed parsedResponse
	if len(raw) == 0 {
		return parsed
	}
	if !json.Valid(raw) {
		parsed.invalidJSON = true
		return parsed
	}
	var keys map[string]json.RawMessage
	if json.Unmarshal(raw, &keys) != nil {
		// Valid non-object JSON (e.g. array/primitive).
		parsed.noEnvelope = true
		return parsed
	}
	parsed.bodyHasErr = hasNonNullJSONValue(keys["err"]) || hasNonNullJSONValue(keys["error"])
	_, hasData := keys["data"]
	_, hasErrKey := keys["err"]
	_, hasType := keys["type"]
	parsed.hasEnvelope = hasData || hasErrKey || hasType
	if mode == envelopeRaw || !parsed.hasEnvelope {
		parsed.noEnvelope = true
		return parsed
	}
	parsed.envErr = json.Unmarshal(raw, &parsed.env)
	return parsed
}

func classifyResponseError(mode AuthMode, status int, path string, raw []byte, parsed parsedResponse) error {
	if parsed.invalidJSON {
		kind := classifyHTTPStatus(mode, status, "json", "unreadable response")
		code, msg := "json", "unreadable response"
		if status >= 300 {
			code, msg = defaultStatusCodeMsg(status)
		}
		return &Error{
			Kind:       kind,
			Status:     status,
			Code:       code,
			Message:    msg,
			Path:       path,
			csrfReject: csrfRejectDenied,
		}
	}
	if status >= 300 || parsed.bodyHasErr {
		rawCode, _ := extractRawErrorFields(raw)
		code, msg := SanitizeErrorBody(raw)
		kind := classifyHTTPStatus(mode, status, code, msg)
		if parsed.bodyHasErr && msg == "" && code == "" {
			code = "api_error"
			msg = "NAS returned a non-null error field"
		}
		csrfState := csrfRejectDenied
		if status == http.StatusForbidden && strings.EqualFold(rawCode, "ErrCSRF") {
			csrfState = csrfRejectConfirmed
		}
		return &Error{
			Kind:       kind,
			Status:     status,
			Code:       code,
			Message:    msg,
			Path:       path,
			csrfReject: csrfState,
		}
	}
	return nil
}

func decodeResponsePayload(status int, path string, raw []byte, parsed parsedResponse, out any) error {
	if out == nil {
		return nil
	}
	if len(raw) == 0 {
		return &Error{
			Kind:    KindContractDrift,
			Status:  status,
			Code:    "empty_body",
			Message: "empty response body",
			Path:    path,
		}
	}
	if parsed.noEnvelope {
		if err := json.Unmarshal(raw, out); err != nil {
			return &Error{
				Kind:    KindContractDrift,
				Status:  status,
				Code:    "json",
				Message: "unreadable response",
				Path:    path,
				Cause:   err,
			}
		}
		return nil
	}
	if parsed.envErr != nil {
		return &Error{
			Kind:    KindContractDrift,
			Status:  status,
			Code:    "invalid_envelope",
			Message: "unreadable response envelope",
			Path:    path,
			Cause:   parsed.envErr,
		}
	}
	if !hasNonNullJSONValue(parsed.env.Data) {
		return &Error{
			Kind:    KindContractDrift,
			Status:  status,
			Code:    "missing_data",
			Message: "response envelope missing data field",
			Path:    path,
		}
	}
	if parsed.env.Type == "collection" {
		if err := validateCollectionEnvelope(status, path, parsed.env); err != nil {
			return err
		}
	}
	if err := json.Unmarshal(parsed.env.Data, out); err != nil {
		return &Error{
			Kind:    KindContractDrift,
			Status:  status,
			Code:    "json",
			Message: "unreadable data",
			Path:    path,
			Cause:   err,
		}
	}
	return nil
}

func validateCollectionEnvelope(status int, path string, env envelope) error {
	if env.Total == nil || *env.Total < 0 {
		return &Error{
			Kind:    KindContractDrift,
			Status:  status,
			Code:    "invalid_collection_metadata",
			Message: "collection envelope missing or negative total field: read rejected",
			Path:    path,
		}
	}
	if env.Offset != nil && *env.Offset != 0 {
		return &Error{
			Kind:    KindContractDrift,
			Status:  status,
			Code:    "partial_collection",
			Message: fmt.Sprintf("collection envelope returned non-zero offset %d: read rejected", *env.Offset),
			Path:    path,
		}
	}
	var items []json.RawMessage
	if err := json.Unmarshal(env.Data, &items); err != nil || items == nil {
		return &Error{
			Kind:    KindContractDrift,
			Status:  status,
			Code:    "invalid_collection_data",
			Message: "collection envelope data is not a JSON array: read rejected",
			Path:    path,
			Cause:   err,
		}
	}
	if *env.Total != len(items) {
		return &Error{
			Kind:    KindContractDrift,
			Status:  status,
			Code:    "partial_collection",
			Message: fmt.Sprintf("collection envelope item count (%d) does not match total (%d): read rejected", len(items), *env.Total),
			Path:    path,
		}
	}
	return nil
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
