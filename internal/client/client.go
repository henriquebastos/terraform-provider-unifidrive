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
	"net/http"
	"net/url"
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

// Client is safe for concurrent use.
//
// Lock ordering hierarchy (never invert, and never hold c.mu across network I/O):
//
//	domainMu (createDriveMu | driveMu(id) | nfsMu) -> loginMu -> csrfMu -> c.mu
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

	// csrfMu (Level 3, acquired after loginMu when both are held): serializes
	// session-mode HTTP round-trips (including login, GET/HEAD, and mutations)
	// so rotating X-Updated-Csrf-Token headers cannot be captured out of order
	// and session cookie jar writes stay atomic with c.csrf and c.sessionGen.
	// Unused in API-key mode.
	csrfMu sync.Mutex

	// mu (Level 4): protects csrf, loggedIn, sessionGen. Never held across network I/O.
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
