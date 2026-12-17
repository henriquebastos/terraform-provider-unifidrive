package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

func (c *Client) currentSessionGen() uint64 {
	c.mu.Lock()
	gen := c.sessionGen
	c.mu.Unlock()
	return gen
}

func (c *Client) isPreExecCSRFRejection(err error) bool {
	if c.authMode != AuthModeSession || err == nil {
		return false
	}
	var e *Error
	if !errors.As(err, &e) {
		return false
	}
	return e.Status == http.StatusForbidden && strings.EqualFold(e.Code, "ErrCSRF")
}

func (c *Client) isPreExecAuthRejection(err error) bool {
	if c.authMode != AuthModeSession || err == nil {
		return false
	}
	var e *Error
	if !errors.As(err, &e) {
		return false
	}
	if e.Status == http.StatusUnauthorized {
		return true
	}
	return e.Status == http.StatusForbidden && strings.EqualFold(e.Code, "ErrCSRF")
}

// ensureSession ensures at least one session login has completed and returns
// the active session generation. Never holds c.mu across network I/O.
func (c *Client) ensureSession(ctx context.Context) (uint64, error) {
	c.mu.Lock()
	loggedIn, gen := c.loggedIn, c.sessionGen
	c.mu.Unlock()
	if !loggedIn {
		if err := c.loginIfStale(ctx, gen); err != nil {
			return 0, err
		}
		c.mu.Lock()
		gen = c.sessionGen
		c.mu.Unlock()
	}
	return gen, nil
}

// Login opens a new session unconditionally. It returns KindAuthModeUnsupported
// when the client is configured with an API key.
func (c *Client) Login(ctx context.Context) error {
	if c.authMode == AuthModeAPIKey {
		return &Error{
			Kind:    KindAuthModeUnsupported,
			Code:    "auth_mode_unsupported",
			Message: "session login is not supported when authenticating with an API key",
			Path:    loginPath,
		}
	}
	c.loginMu.Lock()
	defer c.loginMu.Unlock()
	return c.login(ctx)
}

// loginIfStale opens a session only if nobody has done so since session
// generation seenGen. Avoids bursts of logins.
func (c *Client) loginIfStale(ctx context.Context, seenGen uint64) error {
	c.loginMu.Lock()
	defer c.loginMu.Unlock()
	c.mu.Lock()
	already := c.loggedIn && c.sessionGen != seenGen
	c.mu.Unlock()
	if already {
		return nil
	}
	return c.login(ctx)
}

// login performs the login request. Call with loginMu held and c.mu NOT held.
func (c *Client) login(ctx context.Context) error {
	if c.loginErr != nil {
		return c.loginErr
	}
	body, err := json.Marshal(map[string]any{
		"username":   c.cfg.Username,
		"password":   c.cfg.Password,
		"rememberMe": false,
		"token":      "",
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url+loginPath, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return &Error{
			Kind:    KindUnavailable,
			Code:    "login_network",
			Message: "login request failed",
			Path:    loginPath,
			Cause:   err,
		}
	}
	defer func() { _ = resp.Body.Close() }()

	_, readErr := readBoundedBody(resp.Body, maxLoginResponseBytes)

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		// Never include the body: it could hint at the account.
		// Latch permanently to prevent parallel attempts from locking the account.
		e := &Error{
			Kind:    KindAuthFailed,
			Status:  resp.StatusCode,
			Code:    "login",
			Message: "login rejected (account, password, MFA?)",
			Path:    loginPath,
		}
		c.loginErr = e
		return e
	}
	if resp.StatusCode == statusLoginMFARequired {
		// UniFi OS returns HTTP 499 when an account requires MFA. Latch
		// permanently so parallel calls do not retry into HTTP 429 lockout.
		e := &Error{
			Kind:    KindAuthFailed,
			Status:  resp.StatusCode,
			Code:    "login_mfa_required",
			Message: "login requires MFA (HTTP 499); use an API key for supported v2 inventory or a local MFA-less account for Drive v1 routes",
			Path:    loginPath,
		}
		c.loginErr = e
		return e
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		// Latch rate-limit failures for the client lifetime so concurrent
		// calls do not worsen the lockout.
		e := &Error{
			Kind:    KindUnavailable,
			Status:  resp.StatusCode,
			Code:    "login_rate_limited",
			Message: "login rate-limited by NAS (HTTP 429); wait before retrying and avoid accounts requiring MFA",
			Path:    loginPath,
		}
		c.loginErr = e
		return e
	}
	if readErr != nil {
		if errors.Is(readErr, errResponseTooLarge) {
			return &Error{
				Kind:    KindContractDrift,
				Status:  resp.StatusCode,
				Code:    "response_too_large",
				Message: "login response exceeded 1 MiB limit",
				Path:    loginPath,
			}
		}
		return &Error{
			Kind:    KindUnavailable,
			Status:  resp.StatusCode,
			Code:    "read_body",
			Message: "failed to read login response body",
			Path:    loginPath,
			Cause:   readErr,
		}
	}
	if resp.StatusCode != http.StatusOK {
		kind := classifyHTTPStatus(c.authMode, resp.StatusCode, "login", "")
		return &Error{
			Kind:    kind,
			Status:  resp.StatusCode,
			Code:    "login",
			Message: "login rejected (account, password, MFA?)",
			Path:    loginPath,
		}
	}
	token := csrfToken(resp.Header)
	if token == "" {
		return &Error{
			Kind:    KindContractDrift,
			Status:  resp.StatusCode,
			Code:    "csrf",
			Message: "no X-CSRF-Token in the login response",
			Path:    loginPath,
		}
	}
	if c.http.Jar == nil || len(c.http.Jar.Cookies(c.originURL)) == 0 {
		return &Error{
			Kind:    KindContractDrift,
			Status:  resp.StatusCode,
			Code:    "session_cookie",
			Message: "no session cookie stored from login response",
			Path:    loginPath,
		}
	}
	c.mu.Lock()
	c.csrf = token
	c.loggedIn = true
	c.sessionGen++
	c.mu.Unlock()
	return nil
}

func csrfToken(h http.Header) string {
	if v := h.Get(csrfHeaderUpdated); v != "" {
		return v
	}
	return h.Get(csrfHeader)
}

// attachAuthHeaders sets auth headers on req and returns the sessionGen
// snapshotted atomically alongside the CSRF token.
func (c *Client) attachAuthHeaders(req *http.Request) uint64 {
	if c.authMode == AuthModeAPIKey {
		req.Header.Set(apiKeyHeader, c.cfg.APIKey)
		return 0
	}
	c.mu.Lock()
	csrf := c.csrf
	gen := c.sessionGen
	c.mu.Unlock()
	if csrf != "" {
		req.Header.Set(csrfHeader, csrf)
	}
	return gen
}

// captureCSRF applies a renewed CSRF token only if the response belongs to the
// currently active session generation.
func (c *Client) captureCSRF(h http.Header, sentGen uint64) {
	if c.authMode != AuthModeSession {
		return
	}
	if v := csrfToken(h); v != "" {
		c.mu.Lock()
		if c.loggedIn && c.sessionGen == sentGen {
			c.csrf = v
		}
		c.mu.Unlock()
	}
}
