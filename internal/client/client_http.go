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
		_, err := c.doPrefixWithHeaders(ctx, prefix, method, path, headers, in, out, mode)
		return err
	}

	if err := c.ensureSession(ctx); err != nil {
		return err
	}

	sentGen, err := c.doPrefixWithHeaders(ctx, prefix, method, path, headers, in, out, mode)
	if err == nil {
		return nil
	}

	// Only auto-retry read-only GET/HEAD requests at the transport layer.
	// Mutating requests must NEVER be blindly replayed without re-running their
	// guarded live-read + precondition/invariant checks under the domain lock.
	if method == http.MethodGet || method == http.MethodHead {
		var e *Error
		if errors.As(err, &e) && e.Status == http.StatusUnauthorized {
			if err := c.loginIfStale(ctx, sentGen); err != nil {
				return err
			}
			_, err = c.doPrefixWithHeaders(ctx, prefix, method, path, headers, in, out, mode)
			return err
		}
	}
	return err
}

func (c *Client) doPrefixWithHeaders(ctx context.Context, prefix, method, path string, headers map[string]string, in, out any, mode envelopeMode) (uint64, error) {
	req, err := c.buildRequest(ctx, prefix, method, path, headers, in)
	if err != nil {
		return 0, err
	}
	status, _, raw, sentGen, err := c.doHTTPWithCSRF(req, path, fmt.Sprintf("%s request failed", method), "failed to read response body")
	if err != nil {
		return sentGen, err
	}
	parsed := parseResponseBody(raw, mode)
	if err := classifyResponseError(c.authMode, status, path, raw, parsed); err != nil {
		return sentGen, err
	}
	return sentGen, decodeResponsePayload(status, path, raw, parsed, out)
}

func (c *Client) buildRequest(ctx context.Context, prefix, method, path string, headers map[string]string, in any) (*http.Request, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.url+prefix+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return req, nil
}

// doHTTPWithCSRF executes req under csrfMu in session mode so rotating
// X-Updated-Csrf-Token headers are captured strictly in response order and
// never race with session cookie jar updates during login. It returns the
// sessionGen attached to req along with the status, headers, and bounded body.
func (c *Client) doHTTPWithCSRF(req *http.Request, path, networkErrMsg, readErrMsg string) (int, http.Header, []byte, uint64, error) {
	if c.authMode == AuthModeSession {
		c.csrfMu.Lock()
		defer c.csrfMu.Unlock()
	}
	sentGen := c.attachAuthHeaders(req)

	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, nil, sentGen, &Error{
			Kind:    KindUnavailable,
			Code:    "network",
			Message: networkErrMsg,
			Path:    path,
			Cause:   err,
		}
	}
	defer func() { _ = resp.Body.Close() }()
	c.captureCSRF(resp.Header, sentGen)

	raw, err := readBoundedResponseBody(resp.Body, resp.StatusCode, path, readErrMsg)
	if err != nil {
		return resp.StatusCode, resp.Header, nil, sentGen, err
	}
	return resp.StatusCode, resp.Header, raw, sentGen, nil
}
