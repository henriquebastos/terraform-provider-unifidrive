package client

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// sanitizeEncryptionError replaces upstream error messages, details, causes,
// and unrecognized codes with a fixed safe diagnostic so pool passwords or
// short-lived Bearer tokens echoed by the NAS can never leak into diagnostics,
// while preserving Kind, Status, Path, and retry-relevant codes (e.g. ErrCSRF).
func sanitizeEncryptionError(err error, fallbackPath, defaultCode, safeMsg string) error {
	if err == nil {
		return nil
	}
	kind := KindUnavailable
	status := 0
	path := fallbackPath
	code := defaultCode
	csrfState := csrfRejectDenied
	var ce *Error
	if errors.As(err, &ce) {
		if ce.Kind != "" {
			kind = ce.Kind
		}
		status = ce.Status
		if ce.Path != "" {
			path = ce.Path
		}
		switch {
		case ce.isExactCSRFRejection():
			code = "ErrCSRF"
			csrfState = csrfRejectConfirmed
		case ce.Code == "unauthorized" ||
			ce.Code == "forbidden" ||
			ce.Code == "not_found" ||
			ce.Code == "conflict" ||
			ce.Code == "network" ||
			ce.Code == "read_body" ||
			ce.Code == "server_error" ||
			ce.Code == "response_too_large" ||
			ce.Code == "missing_encryption_token" ||
			ce.Code == "auth_mode_unsupported":
			code = ce.Code
		}
	} else if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		kind = KindUnavailable
		code = "network"
	}
	return &Error{
		Kind:       kind,
		Status:     status,
		Code:       code,
		Path:       path,
		Message:    safeMsg,
		csrfReject: csrfState,
	}
}

func (c *Client) authenticateEncryptionPool(ctx context.Context, poolID, password string) (string, error) {
	authPath := "/encryption/storage/pools/" + url.PathEscape(poolID) + "/auth"
	var resp struct {
		AccessToken string `json:"accessToken"`
	}
	if err := c.callV1(ctx, http.MethodPost, authPath, map[string]string{"password": password}, &resp); err != nil {
		return "", sanitizeEncryptionError(err, authPath, "encryption_pool_auth_failed", "storage pool encryption authentication failed")
	}
	if strings.TrimSpace(resp.AccessToken) == "" {
		return "", &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "missing_encryption_token",
			Path:    authPath,
			Message: "encryption pool auth response missing accessToken",
		}
	}
	return resp.AccessToken, nil
}
