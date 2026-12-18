package client

import (
	"context"
	"encoding/json"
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
		if err := c.ensureSession(ctx); err != nil {
			return ProbeResult{Path: fullPath}, err
		}
		res, sentGen, err := c.doProbeGET(ctx, fullPath)
		if err != nil {
			return res, err
		}
		if res.Status == http.StatusUnauthorized {
			if err := c.loginIfStale(ctx, sentGen); err != nil {
				return ProbeResult{Path: fullPath}, err
			}
			res, _, err = c.doProbeGET(ctx, fullPath)
			return res, err
		}
		return res, nil
	}

	res, _, err := c.doProbeGET(ctx, fullPath)
	return res, err
}

func (c *Client) doProbeGET(ctx context.Context, fullPath string) (ProbeResult, uint64, error) {
	req, err := c.buildRequest(ctx, "", http.MethodGet, fullPath, nil, nil)
	if err != nil {
		return ProbeResult{Path: fullPath}, 0, err
	}
	status, hdr, raw, sentGen, err := c.doHTTPWithCSRF(req, fullPath, "GET probe request failed", "failed to read probe response body")
	if err != nil {
		return ProbeResult{Path: fullPath, Status: status}, sentGen, err
	}

	res := ProbeResult{
		Path:        fullPath,
		Status:      status,
		ContentType: hdr.Get("Content-Type"),
		RawSize:     len(raw),
	}

	parsed := parseResponseBody(raw, envelopeDrive)
	if len(raw) > 0 && !parsed.invalidJSON {
		res.IsJSON = true
		res.Body = append(json.RawMessage(nil), raw...)
		res.HasEnvelope = parsed.hasEnvelope
		res.EnvelopeHasError = parsed.bodyHasErr
		if parsed.hasEnvelope && parsed.envErr == nil {
			res.EnvelopeType = parsed.env.Type
		}
		if res.EnvelopeHasError {
			res.EnvelopeErrCode, res.EnvelopeErrMsg = SanitizeErrorBody(raw)
		}
	}

	return res, sentGen, nil
}
