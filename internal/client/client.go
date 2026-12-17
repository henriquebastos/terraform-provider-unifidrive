// Package client talks to the private API of UniFi Drive on a UniFi NAS.
//
// What is known about the API (read from the JavaScript bundle of the Drive
// web application; it is undocumented and may change with any firmware):
//
//   - The console (unifi-core) opens a session with POST /api/auth/login.
//     It returns a session cookie and an X-CSRF-Token header. Every write
//     must send that token back; any response may carry a renewed one.
//   - unifi-core forwards the session user to Drive. On Drive v1 routes, an
//     API key (X-API-KEY) carries no user and Drive answers 403 "invalid auth
//     user ID"; selected v2/system routes may accept X-API-KEY.
//   - Drive prefixes: /proxy/drive/api/v1 and /proxy/drive/api/v2.
//   - Response envelope: {"err":null|{...},"type":"single","data":...}, while
//     some routes (such as GET /drives) return top-level JSON without envelope.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	loginPath      = "/api/auth/login"
	systemInfoPath = "/api/system"
	apiV1Prefix    = "/proxy/drive/api/v1"
	apiV2Prefix    = "/proxy/drive/api/v2"
	usersV2Prefix  = "/proxy/users/api/v2"
	apiPrefix      = apiV1Prefix

	csrfHeader        = "X-CSRF-Token"
	csrfHeaderUpdated = "X-Updated-Csrf-Token"
	apiKeyHeader      = "X-API-KEY"

	statusLoginMFARequired = 499

	// Timeout bounds enforced by New.
	MinTimeout     = 5 * time.Second
	MaxTimeout     = 300 * time.Second
	DefaultTimeout = 30 * time.Second

	maxResponseBytes      = 32 << 20 // 32 MiB
	maxLoginResponseBytes = 1 << 20  // 1 MiB
)

// AuthMode identifies how a Client authenticates to UniFi OS / Drive.
type AuthMode string

const (
	AuthModeSession AuthMode = "session"
	AuthModeAPIKey  AuthMode = "api_key"
)

// Config describes how to connect to the NAS.
type Config struct {
	// Base URL, for example https://192.0.2.10 (origin only; no userinfo, path,
	// query, or fragment).
	URL string
	// Local UniFi OS account, administrator of the Drive application only,
	// without MFA. Mutually exclusive with APIKey.
	Username string
	Password string
	// UniFi OS API key sent as X-API-KEY. Mutually exclusive with
	// Username/Password. Session-only routes return KindAuthModeUnsupported.
	APIKey string
	// PEM certificate of the authority that signs the NAS certificate.
	// Empty: system trust store.
	CAPEM []byte
	// Do not verify the NAS certificate. Avoid: use only when CAPEM cannot
	// be obtained.
	InsecureSkipVerify bool
	// Timeout of a single request. 0 means 30s. When non-zero, must be within
	// [MinTimeout, MaxTimeout] (5s..300s).
	Timeout time.Duration
}

// Client is safe for concurrent use.
//
// Lock ordering hierarchy (never invert, and never hold c.mu across network I/O):
//
//	domainMu (createDriveMu | driveMu(id) | nfsMu) -> loginMu | csrfMu -> c.mu
type Client struct {
	url       string
	originURL *url.URL
	cfg       Config
	authMode  AuthMode
	http      *http.Client

	// Domain-scoped write serialization mutexes (Level 1).
	createDriveMu sync.Mutex
	driveMuGuard  sync.Mutex
	driveMus      map[string]*sync.Mutex
	nfsMu         sync.Mutex

	// loginMu (Level 2a): a single login at a time. Terraform runs up to 10
	// calls in parallel; without this lock, each one would open its own session.
	loginMu sync.Mutex
	// loginErr: first 401/403 login rejection from the NAS (account, password).
	// Kept for the whole life of the client: never retried, so parallel attempts
	// cannot lock the account.
	loginErr error

	// csrfMu (Level 2b, never held together with loginMu): allows concurrent
	// session GETs (RLock) while serializing CSRF-checked mutations (Lock) so
	// rotating X-Updated-Csrf-Token headers do not collide mid-flight.
	csrfMu sync.RWMutex

	// mu (Level 3): protects csrf, loggedIn, sessionGen. Never held across network I/O.
	mu         sync.Mutex
	csrf       string
	loggedIn   bool
	sessionGen uint64 // monotonically incremented on each successful login

	// capMu protects lazy single-flight ProbeCapabilities caching. Never held
	// across network I/O.
	capMu       sync.Mutex
	capCached   bool
	capValue    Capabilities
	capInFlight *capCall
}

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

// New builds a client. It does not log in yet.
func New(cfg Config) (*Client, error) {
	originURL, err := validateBaseURL(cfg.URL)
	if err != nil {
		return nil, err
	}

	hasUserPass := cfg.Username != "" || cfg.Password != ""
	hasAPIKey := cfg.APIKey != ""
	if hasUserPass && hasAPIKey {
		return nil, errors.New("unifidrive: username/password and api_key are mutually exclusive")
	}
	authMode := AuthModeSession
	if hasAPIKey {
		authMode = AuthModeAPIKey
	} else if cfg.Username == "" || cfg.Password == "" {
		return nil, errors.New("unifidrive: missing username or password (UNIFIDRIVE_USERNAME, UNIFIDRIVE_PASSWORD), or api_key")
	}

	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	if timeout < MinTimeout || timeout > MaxTimeout {
		return nil, fmt.Errorf("unifidrive: timeout %s out of range [%s, %s]", timeout, MinTimeout, MaxTimeout)
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(cfg.CAPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(cfg.CAPEM) {
			return nil, errors.New("unifidrive: unreadable CA certificate")
		}
		tlsCfg.RootCAs = pool
	}
	if cfg.InsecureSkipVerify {
		tlsCfg.InsecureSkipVerify = true //nolint:gosec // explicit, documented user choice
	}

	var jar http.CookieJar
	if authMode == AuthModeSession {
		jar, err = cookiejar.New(nil)
		if err != nil {
			return nil, err
		}
	}

	transport := &http.Transport{
		TLSClientConfig:       tlsCfg,
		Proxy:                 nil, // Never route NAS credentials through an HTTP proxy.
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       30 * time.Second,
	}

	return &Client{
		url:       originURL.String(),
		originURL: originURL,
		cfg:       cfg,
		authMode:  authMode,
		driveMus:  make(map[string]*sync.Mutex),
		http: &http.Client{
			Timeout:   timeout,
			Jar:       jar,
			Transport: transport,
			// A redirect to the login page must be seen, not followed.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func validateBaseURL(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, errors.New("unifidrive: missing URL (url attribute or UNIFIDRIVE_URL)")
	}
	if !strings.HasPrefix(strings.ToLower(raw), "https://") {
		return nil, errors.New("unifidrive: the URL must start with https:// (credentials would otherwise travel in clear text)")
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("unifidrive: invalid HTTPS URL")
	}
	if u.User != nil {
		return nil, errors.New("unifidrive: URL must not include userinfo")
	}
	if u.Path != "" && u.Path != "/" {
		return nil, errors.New("unifidrive: URL must not include a non-root path")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return nil, errors.New("unifidrive: URL must not include a query string")
	}
	if u.Fragment != "" || u.RawFragment != "" {
		return nil, errors.New("unifidrive: URL must not include a fragment")
	}
	return &url.URL{Scheme: "https", Host: u.Host}, nil
}

// AuthMode returns the active authentication mode (AuthModeSession or AuthModeAPIKey).
func (c *Client) AuthMode() AuthMode {
	return c.authMode
}

// driveMu returns the per-drive mutex for id. driveMuGuard is only held to look
// up or allocate the mutex, never while waiting on it or performing I/O.
func (c *Client) driveMu(id string) *sync.Mutex {
	c.driveMuGuard.Lock()
	defer c.driveMuGuard.Unlock()
	if c.driveMus == nil {
		c.driveMus = make(map[string]*sync.Mutex)
	}
	mu, ok := c.driveMus[id]
	if !ok {
		mu = &sync.Mutex{}
		c.driveMus[id] = mu
	}
	return mu
}

func (c *Client) currentSessionGen() uint64 {
	c.mu.Lock()
	gen := c.sessionGen
	c.mu.Unlock()
	return gen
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
