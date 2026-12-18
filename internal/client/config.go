package client

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Typed configuration errors returned by New so callers (provider, CLI) can
// render environment-specific guidance without parsing client error strings.
var (
	ErrConfigMissingURL         = errors.New("unifidrive: missing URL")
	ErrConfigMissingCredentials = errors.New("unifidrive: missing username or password, or API key")
	ErrConfigConflictingAuth    = errors.New("unifidrive: username/password and API key are mutually exclusive")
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

// New builds a client. It does not log in yet.
func New(cfg Config) (*Client, error) {
	originURL, err := validateBaseURL(cfg.URL)
	if err != nil {
		return nil, err
	}

	hasUserPass := cfg.Username != "" || cfg.Password != ""
	hasAPIKey := cfg.APIKey != ""
	if hasUserPass && hasAPIKey {
		return nil, ErrConfigConflictingAuth
	}
	authMode := AuthModeSession
	if hasAPIKey {
		authMode = AuthModeAPIKey
	} else if cfg.Username == "" || cfg.Password == "" {
		return nil, ErrConfigMissingCredentials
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
		return nil, ErrConfigMissingURL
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
