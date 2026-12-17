package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// ProbeResult captures a read-only HTTP GET observation for contract discovery.
type ProbeResult struct {
	Path             string          `json:"path"`
	Status           int             `json:"status"`
	ContentType      string          `json:"content_type"`
	HasEnvelope      bool            `json:"has_envelope"`
	EnvelopeHasError bool            `json:"envelope_has_error,omitempty"`
	EnvelopeType     string          `json:"envelope_type,omitempty"`
	EnvelopeErrCode  string          `json:"envelope_err_code,omitempty"`
	EnvelopeErrMsg   string          `json:"envelope_err_msg,omitempty"`
	IsJSON           bool            `json:"is_json"`
	RawSize          int             `json:"raw_size"`
	Body             json.RawMessage `json:"body,omitempty"`
}

// ProbeGET performs a read-only GET against an arbitrary absolute path on the
// NAS (for example "/proxy/drive/api/v2/storage") using the client's configured
// TLS, timeout, response size limits, and authentication mode. It never mutates
// NAS state and returns HTTP status, content type, envelope metadata, and raw
// JSON body (when valid JSON) even for non-2xx responses so discovery tooling
// can record an exact capability matrix.
func (c *Client) ProbeGET(ctx context.Context, fullPath string) (ProbeResult, error) {
	if !strings.HasPrefix(fullPath, "/") || strings.HasPrefix(fullPath, "//") {
		return ProbeResult{Path: fullPath}, &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_path",
			Message: "probe path must start with a single '/'",
			Path:    fullPath,
		}
	}

	if c.authMode == AuthModeSession {
		c.mu.Lock()
		loggedIn, gen := c.loggedIn, c.sessionGen
		c.mu.Unlock()
		if !loggedIn {
			if err := c.loginIfStale(ctx, gen); err != nil {
				return ProbeResult{Path: fullPath}, err
			}
			c.mu.Lock()
			gen = c.sessionGen
			c.mu.Unlock()
		}
		res, err := c.doProbeGET(ctx, fullPath)
		if err != nil {
			return res, err
		}
		if res.Status == http.StatusUnauthorized {
			if err := c.loginIfStale(ctx, gen); err != nil {
				return ProbeResult{Path: fullPath}, err
			}
			return c.doProbeGET(ctx, fullPath)
		}
		return res, nil
	}

	return c.doProbeGET(ctx, fullPath)
}

func (c *Client) doProbeGET(ctx context.Context, fullPath string) (ProbeResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url+fullPath, nil)
	if err != nil {
		return ProbeResult{Path: fullPath}, err
	}
	req.Header.Set("Accept", "application/json")
	if c.authMode == AuthModeSession {
		c.csrfMu.RLock()
		defer c.csrfMu.RUnlock()
	}
	sentGen := c.attachAuthHeaders(req)

	resp, err := c.http.Do(req)
	if err != nil {
		return ProbeResult{Path: fullPath}, &Error{
			Kind:    KindUnavailable,
			Code:    "network",
			Message: "GET probe request failed",
			Path:    fullPath,
			Cause:   err,
		}
	}
	defer func() { _ = resp.Body.Close() }()
	c.captureCSRF(resp.Header, sentGen)

	raw, err := readBoundedBody(resp.Body, maxResponseBytes)
	if err != nil {
		if errors.Is(err, errResponseTooLarge) {
			return ProbeResult{Path: fullPath, Status: resp.StatusCode}, &Error{
				Kind:    KindContractDrift,
				Status:  resp.StatusCode,
				Code:    "response_too_large",
				Message: "response exceeded 32 MiB limit",
				Path:    fullPath,
			}
		}
		return ProbeResult{Path: fullPath, Status: resp.StatusCode}, &Error{
			Kind:    KindUnavailable,
			Status:  resp.StatusCode,
			Code:    "read_body",
			Message: "failed to read probe response body",
			Path:    fullPath,
			Cause:   err,
		}
	}

	res := ProbeResult{
		Path:        fullPath,
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		RawSize:     len(raw),
	}

	if len(raw) > 0 && json.Valid(raw) {
		res.IsJSON = true
		res.Body = append(json.RawMessage(nil), raw...)

		var keys map[string]json.RawMessage
		if json.Unmarshal(raw, &keys) == nil {
			_, d := keys["data"]
			_, e := keys["err"]
			_, ty := keys["type"]
			res.HasEnvelope = d || e || ty
			res.EnvelopeHasError = hasNonNullJSONValue(keys["err"]) || hasNonNullJSONValue(keys["error"])
			if res.HasEnvelope {
				var env envelope
				if json.Unmarshal(raw, &env) == nil {
					res.EnvelopeType = env.Type
				}
			}
			if res.EnvelopeHasError {
				res.EnvelopeErrCode, res.EnvelopeErrMsg = SanitizeErrorBody(raw)
			}
		}
	}

	return res, nil
}
