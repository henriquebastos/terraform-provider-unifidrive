package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
)

// envelope is the common shape of Drive responses.
type envelope struct {
	Type   string          `json:"type"`
	Data   json.RawMessage `json:"data"`
	Total  *int            `json:"total,omitempty"`
	Offset *int            `json:"offset,omitempty"`
}

// envelopeMode controls whether doPrefix unwraps Drive's {type, err, data}
// envelope or decodes the full JSON body directly into out.
type envelopeMode uint8

const (
	envelopeDrive envelopeMode = iota
	envelopeRaw
)

// call sends a request to Drive v1 (session-only) and decodes data into out.
func (c *Client) call(ctx context.Context, method, path string, in, out any) error {
	return c.callV1(ctx, method, path, in, out)
}

// callV1 sends a request to /proxy/drive/api/v1 (requires a local session).
func (c *Client) callV1(ctx context.Context, method, path string, in, out any) error {
	return c.callWithPrefixHeaders(ctx, apiV1Prefix, method, path, nil, in, out, true, envelopeDrive)
}

// callV1WithHeaders sends a request to /proxy/drive/api/v1 (requires a local
// session) with per-request extra headers (such as a short-lived storage-pool
// encryption Authorization: Bearer token scoped strictly to one request).
func (c *Client) callV1WithHeaders(ctx context.Context, method, path string, headers map[string]string, in, out any) error {
	return c.callWithPrefixHeaders(ctx, apiV1Prefix, method, path, headers, in, out, true, envelopeDrive)
}

// callV1AllowAPIKey sends a request to /proxy/drive/api/v1 for routes verified
// to work under both session and API key auth (such as GET /blacklist).
func (c *Client) callV1AllowAPIKey(ctx context.Context, method, path string, in, out any) error {
	return c.callWithPrefixHeaders(ctx, apiV1Prefix, method, path, nil, in, out, false, envelopeDrive)
}

// callV2 sends a request to /proxy/drive/api/v2 (supports both session and API key).
func (c *Client) callV2(ctx context.Context, method, path string, in, out any) error {
	return c.callWithPrefixHeaders(ctx, apiV2Prefix, method, path, nil, in, out, false, envelopeDrive)
}

// callV2Session sends a request to /proxy/drive/api/v2 for routes that require
// a local session (such as per-drive ACL/member mutations and v2 ACL settings).
func (c *Client) callV2Session(ctx context.Context, method, path string, in, out any) error {
	return c.callWithPrefixHeaders(ctx, apiV2Prefix, method, path, nil, in, out, true, envelopeDrive)
}

// callRaw sends a request to an absolute path (such as /api/system or
// /proxy/users/api/v2/users) without Drive envelope unwrapping, allowing
// callers to validate non-Drive envelopes directly.
func (c *Client) callRaw(ctx context.Context, method, fullPath string, in, out any) error {
	return c.callWithPrefixHeaders(ctx, "", method, fullPath, nil, in, out, false, envelopeRaw)
}

func (c *Client) callWithPrefixHeaders(ctx context.Context, prefix, method, path string, headers map[string]string, in, out any, sessionOnly bool, mode envelopeMode) error {
	if c.authMode == AuthModeAPIKey {
		if sessionOnly {
			return &Error{
				Kind:    KindAuthModeUnsupported,
				Code:    "auth_mode_unsupported",
				Message: "route requires a local session (username/password); API key authentication is not supported",
				Path:    path,
			}
		}
		return c.doPrefixWithHeaders(ctx, prefix, method, path, headers, in, out, mode)
	}

	c.mu.Lock()
	loggedIn, gen := c.loggedIn, c.sessionGen
	c.mu.Unlock()
	if !loggedIn {
		if err := c.loginIfStale(ctx, gen); err != nil {
			return err
		}
		c.mu.Lock()
		gen = c.sessionGen
		c.mu.Unlock()
	}

	err := c.doPrefixWithHeaders(ctx, prefix, method, path, headers, in, out, mode)
	if err == nil {
		return nil
	}

	// Only auto-retry read-only GET/HEAD requests at the transport layer.
	// Mutating requests must NEVER be blindly replayed without re-running their
	// guarded live-read + precondition/invariant checks under the domain lock.
	if method == http.MethodGet || method == http.MethodHead {
		var e *Error
		if errors.As(err, &e) && e.Status == http.StatusUnauthorized {
			if err := c.loginIfStale(ctx, gen); err != nil {
				return err
			}
			return c.doPrefixWithHeaders(ctx, prefix, method, path, headers, in, out, mode)
		}
	}
	return err
}

func (c *Client) doPrefixWithHeaders(ctx context.Context, prefix, method, path string, headers map[string]string, in, out any, mode envelopeMode) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.url+prefix+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if c.authMode == AuthModeSession {
		if method == http.MethodGet || method == http.MethodHead {
			c.csrfMu.RLock()
			defer c.csrfMu.RUnlock()
		} else {
			c.csrfMu.Lock()
			defer c.csrfMu.Unlock()
		}
	}
	sentGen := c.attachAuthHeaders(req)

	resp, err := c.http.Do(req)
	if err != nil {
		return &Error{
			Kind:    KindUnavailable,
			Code:    "network",
			Message: fmt.Sprintf("%s request failed", method),
			Path:    path,
			Cause:   err,
		}
	}
	defer func() { _ = resp.Body.Close() }()
	c.captureCSRF(resp.Header, sentGen)

	raw, err := readBoundedBody(resp.Body, maxResponseBytes)
	if err != nil {
		if errors.Is(err, errResponseTooLarge) {
			return &Error{
				Kind:    KindContractDrift,
				Status:  resp.StatusCode,
				Code:    "response_too_large",
				Message: "response exceeded 32 MiB limit",
				Path:    path,
			}
		}
		return &Error{
			Kind:    KindUnavailable,
			Status:  resp.StatusCode,
			Code:    "read_body",
			Message: "failed to read response body",
			Path:    path,
			Cause:   err,
		}
	}

	var (
		env         envelope
		envErr      error
		noEnvelope  bool
		bodyHasErr  bool
		invalidJSON bool
	)
	if len(raw) > 0 {
		if !json.Valid(raw) {
			invalidJSON = true
		} else {
			var keys map[string]json.RawMessage
			if json.Unmarshal(raw, &keys) == nil {
				bodyHasErr = hasNonNullJSONValue(keys["err"]) || hasNonNullJSONValue(keys["error"])
				if mode == envelopeRaw {
					noEnvelope = true
				} else {
					_, hasData := keys["data"]
					_, hasErrKey := keys["err"]
					_, hasType := keys["type"]
					noEnvelope = !hasData && !hasErrKey && !hasType
					if !noEnvelope {
						envErr = json.Unmarshal(raw, &env)
					}
				}
			} else {
				// Valid non-object JSON (e.g. array/primitive).
				noEnvelope = true
			}
		}
	}

	if invalidJSON {
		kind := classifyHTTPStatus(c.authMode, resp.StatusCode, "json", "unreadable response")
		code, msg := "json", "unreadable response"
		if resp.StatusCode >= 300 {
			code, msg = defaultStatusCodeMsg(resp.StatusCode)
		}
		return &Error{
			Kind:    kind,
			Status:  resp.StatusCode,
			Code:    code,
			Message: msg,
			Path:    path,
		}
	}

	if resp.StatusCode >= 300 || bodyHasErr {
		code, msg := SanitizeErrorBody(raw)
		kind := classifyHTTPStatus(c.authMode, resp.StatusCode, code, msg)
		if bodyHasErr && msg == "" && code == "" {
			code = "api_error"
			msg = "NAS returned a non-null error field"
		}
		return &Error{
			Kind:    kind,
			Status:  resp.StatusCode,
			Code:    code,
			Message: msg,
			Path:    path,
		}
	}

	if out != nil {
		if len(raw) == 0 {
			return &Error{
				Kind:    KindContractDrift,
				Status:  resp.StatusCode,
				Code:    "empty_body",
				Message: "empty response body",
				Path:    path,
			}
		}
		if noEnvelope {
			if err := json.Unmarshal(raw, out); err != nil {
				return &Error{
					Kind:    KindContractDrift,
					Status:  resp.StatusCode,
					Code:    "json",
					Message: "unreadable response",
					Path:    path,
					Cause:   err,
				}
			}
			return nil
		}
		if envErr != nil {
			return &Error{
				Kind:    KindContractDrift,
				Status:  resp.StatusCode,
				Code:    "invalid_envelope",
				Message: "unreadable response envelope",
				Path:    path,
				Cause:   envErr,
			}
		}
		if !hasNonNullJSONValue(env.Data) {
			return &Error{
				Kind:    KindContractDrift,
				Status:  resp.StatusCode,
				Code:    "missing_data",
				Message: "response envelope missing data field",
				Path:    path,
			}
		}
		if env.Type == "collection" {
			if env.Total == nil || *env.Total < 0 {
				return &Error{
					Kind:    KindContractDrift,
					Status:  resp.StatusCode,
					Code:    "invalid_collection_metadata",
					Message: "collection envelope missing or negative total field: read rejected",
					Path:    path,
				}
			}
			if env.Offset != nil && *env.Offset != 0 {
				return &Error{
					Kind:    KindContractDrift,
					Status:  resp.StatusCode,
					Code:    "partial_collection",
					Message: fmt.Sprintf("collection envelope returned non-zero offset %d: read rejected", *env.Offset),
					Path:    path,
				}
			}
			var items []json.RawMessage
			if err := json.Unmarshal(env.Data, &items); err != nil || items == nil {
				return &Error{
					Kind:    KindContractDrift,
					Status:  resp.StatusCode,
					Code:    "invalid_collection_data",
					Message: "collection envelope data is not a JSON array: read rejected",
					Path:    path,
					Cause:   err,
				}
			}
			if *env.Total != len(items) {
				return &Error{
					Kind:    KindContractDrift,
					Status:  resp.StatusCode,
					Code:    "partial_collection",
					Message: fmt.Sprintf("collection envelope item count (%d) does not match total (%d): read rejected", len(items), *env.Total),
					Path:    path,
				}
			}
		}
		if err := json.Unmarshal(env.Data, out); err != nil {
			return &Error{
				Kind:    KindContractDrift,
				Status:  resp.StatusCode,
				Code:    "json",
				Message: "unreadable data",
				Path:    path,
				Cause:   err,
			}
		}
	}
	return nil
}
