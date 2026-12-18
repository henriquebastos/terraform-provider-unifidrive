package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

type deadlineTriggerCtx struct {
	context.Context
	done chan struct{}
	once sync.Once
	err  atomic.Value
}

func newDeadlineTriggerCtx(parent context.Context) (*deadlineTriggerCtx, func()) {
	d := &deadlineTriggerCtx{Context: parent, done: make(chan struct{})}
	return d, func() {
		d.once.Do(func() {
			d.err.Store(context.DeadlineExceeded)
			close(d.done)
		})
	}
}

func (d *deadlineTriggerCtx) Done() <-chan struct{} { return d.done }

func (d *deadlineTriggerCtx) Err() error {
	if v, ok := d.err.Load().(error); ok {
		return v
	}
	return nil
}

func setTestSessionCookie(w http.ResponseWriter, val string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "TOKEN",
		Value:    val,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func TestGuardPreExec401RefreshesSessionAndRerunsReadCheckWrite(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()

	if err := c.Login(ctx); err != nil {
		t.Fatalf("initial login: %v", err)
	}
	if got := srv.LoginCount(); got != 1 {
		t.Fatalf("initial LoginCount = %d, want 1", got)
	}

	var readCount, writeCount int
	result, err := runGuardedMutation(ctx, c, func(g *authGuard) (string, error) {
		readCount++
		seenGen := g.sessionGen()
		writeCount++
		if writeCount == 1 {
			return "", g.retryPreExec(&Error{
				Kind:    KindAuthFailed,
				Status:  http.StatusUnauthorized,
				Code:    "unauthorized",
				Message: "session expired",
				Path:    "/shared",
			}, seenGen)
		}
		return "converged", nil
	})
	if err != nil {
		t.Fatalf("runGuardedMutation: %v", err)
	}
	if result != "converged" {
		t.Fatalf("result = %q, want %q", result, "converged")
	}
	if readCount != 2 || writeCount != 2 {
		t.Fatalf("expected full read+write re-execution (reads=%d, writes=%d), want 2 and 2", readCount, writeCount)
	}
	if got := srv.LoginCount(); got != 2 {
		t.Fatalf("LoginCount = %d, want 2 (1 initial + 1 refresh)", got)
	}

	// Verify zero blind write replay: if live state drifted before the retry's
	// re-read, the precondition check aborts before sending a second write.
	var driftReads, driftWrites int
	drifted := false
	err = runGuardedMutationVoid(ctx, c, func(g *authGuard) error {
		driftReads++
		if drifted {
			return &Error{
				Kind:    KindPreconditionFailed,
				Code:    "precondition_failed",
				Message: "live state drifted between attempts",
			}
		}
		seenGen := g.sessionGen()
		driftWrites++
		drifted = true
		return g.retryPreExec(&Error{
			Kind:    KindAuthFailed,
			Status:  http.StatusUnauthorized,
			Code:    "unauthorized",
			Message: "session expired",
		}, seenGen)
	})
	if !IsKind(err, KindPreconditionFailed) {
		t.Fatalf("expected KindPreconditionFailed on retry after drift, got %v", err)
	}
	if driftReads != 2 || driftWrites != 1 {
		t.Fatalf("expected 2 reads and 1 write (no blind write replay), got reads=%d writes=%d", driftReads, driftWrites)
	}
	if got := srv.LoginCount(); got != 3 {
		t.Fatalf("LoginCount = %d, want 3", got)
	}
}

func TestGuardBlacklistRefreshReusesCapturedSessionGen(t *testing.T) {
	t.Parallel()
	var (
		mu         sync.Mutex
		driveName  = "Existing"
		logins     atomic.Int32
		blacklists atomic.Int32
		patches    atomic.Int32
	)

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == loginPath:
			n := logins.Add(1)
			setTestSessionCookie(w, fmt.Sprintf("sess-%d", n))
			w.Header().Set(csrfHeader, fmt.Sprintf("csrf-%d", n))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case r.Method == http.MethodGet && r.URL.Path == apiV1Prefix+"/drives":
			mu.Lock()
			name := driveName
			mu.Unlock()
			_, _ = fmt.Fprintf(w, `{"drives":[{"id":"d-1","name":%q,"type":"shared","status":"active","storagePoolId":"pool-1","quota":-1}]}`, name)
		case r.Method == http.MethodGet && r.URL.Path == apiV1Prefix+"/blacklist":
			n := blacklists.Add(1)
			if n == 1 {
				// Forces transport-level GET 401 refresh: gen 1 -> 2.
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"err":{"code":"unauthorized","message":"expired"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"type":"single","err":null,"data":[]}`))
		case r.Method == http.MethodPatch && r.URL.Path == apiV1Prefix+"/shared/Existing":
			n := patches.Add(1)
			if n == 1 {
				// Rejected after blacklist already advanced gen 1 -> 2.
				// Reusing the pre-blacklist seenGen=1 means loginIfStale(ctx, 1)
				// observes gen=2 != 1 and skips an extra 3rd login.
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"err":{"code":"unauthorized","message":"stale"}}`))
				return
			}
			mu.Lock()
			driveName = "Renamed"
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"type":"single","err":null,"data":{}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"err":{"code":"not_found","message":"unexpected route"}}`))
		}
	}))
	defer ts.Close()

	c, err := New(Config{
		URL:                ts.URL,
		Username:           "admin",
		Password:           "admin-pass",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if err := c.RenameSharedDriveWithOptions(context.Background(), "d-1", "Renamed", ""); err != nil {
		t.Fatalf("RenameSharedDriveWithOptions: %v", err)
	}
	if got := logins.Load(); got != 2 {
		t.Fatalf("logins = %d, want 2 (1 initial + 1 blacklist refresh, no 3rd login)", got)
	}
	if got := patches.Load(); got != 2 {
		t.Fatalf("patches = %d, want 2", got)
	}
}

func TestGuardPreExecExactErrCSRFRefreshesAndRetries(t *testing.T) {
	t.Parallel()
	t.Run("session_exact_and_case_insensitive_ErrCSRF", func(t *testing.T) {
		for _, code := range []string{"ErrCSRF", "errcsrf"} {
			t.Run(code, func(t *testing.T) {
				srv := testnas.New(t)
				c := newTestClient(t, srv, testnas.DefaultPassword)
				ctx := context.Background()

				if err := c.Login(ctx); err != nil {
					t.Fatalf("initial login: %v", err)
				}

				attempts := 0
				err := runGuardedMutationVoid(ctx, c, func(g *authGuard) error {
					attempts++
					seenGen := g.sessionGen()
					if attempts == 1 {
						return g.retryPreExec(&Error{
							Kind:    KindAuthFailed,
							Status:  http.StatusForbidden,
							Code:    code,
							Message: "CSRF token mismatch",
						}, seenGen)
					}
					return nil
				})
				if err != nil {
					t.Fatalf("expected retry success for %q, got %v", code, err)
				}
				if attempts != 2 {
					t.Fatalf("attempts = %d, want 2", attempts)
				}
				if got := srv.LoginCount(); got != 2 {
					t.Fatalf("LoginCount = %d, want 2", got)
				}
			})
		}
	})

	t.Run("http_raw_code_padding_and_suffix_rejected_and_api_key_401_no_retry", func(t *testing.T) {
		type httpCase struct {
			name         string
			apiKeyMode   bool
			status       int
			body         string
			wantAttempts int32
			wantLogins   int32
			wantErr      bool
		}
		cases := []httpCase{
			{
				name:         "padded_ErrCSRF_does_not_retry",
				status:       http.StatusForbidden,
				body:         `{"err":{"code":" ErrCSRF ","message":"rejected"}}`,
				wantAttempts: 1,
				wantLogins:   1,
				wantErr:      true,
			},
			{
				name:         "suffix_ErrCSRF_extra_does_not_retry",
				status:       http.StatusForbidden,
				body:         `{"err":{"code":"ErrCSRF_extra","message":"rejected"}}`,
				wantAttempts: 1,
				wantLogins:   1,
				wantErr:      true,
			},
			{
				name:         "exact_ErrCSRF_refreshes_and_retries",
				status:       http.StatusForbidden,
				body:         `{"err":{"code":"ErrCSRF","message":"rejected"}}`,
				wantAttempts: 2,
				wantLogins:   2,
				wantErr:      false,
			},
			{
				name:         "api_key_http_401_never_retries_or_logs_in",
				apiKeyMode:   true,
				status:       http.StatusUnauthorized,
				body:         `{"err":{"code":"unauthorized","message":"bad key"}}`,
				wantAttempts: 1,
				wantLogins:   0,
				wantErr:      true,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var logins, calls atomic.Int32
				ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					switch {
					case r.Method == http.MethodPost && r.URL.Path == loginPath:
						n := logins.Add(1)
						setTestSessionCookie(w, fmt.Sprintf("sess-%d", n))
						w.Header().Set(csrfHeader, fmt.Sprintf("csrf-%d", n))
						w.WriteHeader(http.StatusOK)
						_, _ = w.Write([]byte(`{"ok":true}`))
					case r.Method == http.MethodPost && r.URL.Path == apiV2Prefix+"/guarded-test":
						n := calls.Add(1)
						if n == 1 {
							w.WriteHeader(tc.status)
							_, _ = w.Write([]byte(tc.body))
							return
						}
						w.WriteHeader(http.StatusOK)
						_, _ = w.Write([]byte(`{"type":"single","err":null,"data":{}}`))
					default:
						w.WriteHeader(http.StatusNotFound)
					}
				}))
				defer ts.Close()

				cfg := Config{URL: ts.URL, InsecureSkipVerify: true}
				if tc.apiKeyMode {
					cfg.APIKey = testnas.DefaultAPIKey
				} else {
					cfg.Username = "admin"
					cfg.Password = "admin-pass"
				}
				c, err := New(cfg)
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				if !tc.apiKeyMode {
					if err := c.Login(context.Background()); err != nil {
						t.Fatalf("initial Login: %v", err)
					}
				}

				err = runGuardedMutationVoid(context.Background(), c, func(g *authGuard) error {
					seenGen := g.sessionGen()
					if callErr := c.callV2(context.Background(), http.MethodPost, "/guarded-test", map[string]any{}, nil); callErr != nil {
						return g.retryPreExec(callErr, seenGen)
					}
					return nil
				})
				if tc.wantErr {
					if err == nil {
						t.Fatal("expected error, got nil")
					}
				} else if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got := calls.Load(); got != tc.wantAttempts {
					t.Fatalf("calls = %d, want %d", got, tc.wantAttempts)
				}
				if got := logins.Load(); got != tc.wantLogins {
					t.Fatalf("logins = %d, want %d", got, tc.wantLogins)
				}
			})
		}
	})
}

func TestGuardNonCSRF403DoesNotRetry(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		code string
		msg  string
	}{
		{name: "forbidden_code", code: "FORBIDDEN", msg: "access denied"},
		{name: "csrf_mentioned_only_in_message", code: "FORBIDDEN", msg: "csrf policy denied"},
		{name: "empty_code", code: "", msg: "permission denied"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := testnas.New(t)
			c := newTestClient(t, srv, testnas.DefaultPassword)
			ctx := context.Background()

			if err := c.Login(ctx); err != nil {
				t.Fatalf("initial login: %v", err)
			}

			attempts := 0
			wantErr := &Error{
				Kind:    KindAuthFailed,
				Status:  http.StatusForbidden,
				Code:    tc.code,
				Message: tc.msg,
				Path:    "/shared",
			}
			err := runGuardedMutationVoid(ctx, c, func(g *authGuard) error {
				attempts++
				seenGen := g.sessionGen()
				return g.retryPreExec(wantErr, seenGen)
			})
			if !errors.Is(err, wantErr) {
				t.Fatalf("err = %v, want %v", err, wantErr)
			}
			if attempts != 1 {
				t.Fatalf("attempts = %d, want 1 (non-CSRF 403 must never retry)", attempts)
			}
			if got := srv.LoginCount(); got != 1 {
				t.Fatalf("LoginCount = %d, want 1 (no session refresh on non-CSRF 403)", got)
			}
		})
	}
}

func TestGuardEncryptionPoolCSRFOnlyRule(t *testing.T) {
	t.Parallel()
	t.Run("unit_wrong_password_401_and_non_csrf_403_never_refresh", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			status int
			code   string
		}{
			{name: "http_401_wrong_password", status: http.StatusUnauthorized, code: "unauthorized"},
			{name: "http_403_non_csrf_wrong_password", status: http.StatusForbidden, code: "forbidden"},
			{name: "http_403_generic_code", status: http.StatusForbidden, code: "encryption_pool_auth_failed"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := testnas.New(t)
				c := newTestClient(t, srv, testnas.DefaultPassword)
				ctx := context.Background()

				if err := c.Login(ctx); err != nil {
					t.Fatalf("initial login: %v", err)
				}

				attempts := 0
				poolErr := &Error{
					Kind:    KindAuthFailed,
					Status:  tc.status,
					Code:    tc.code,
					Message: "storage pool encryption authentication failed",
					Path:    "/encryption/storage/pools/pool-1/auth",
				}
				err := runGuardedMutationVoid(ctx, c, func(g *authGuard) error {
					attempts++
					seenGen := g.sessionGen()
					return g.retryCSRFOnly(poolErr, seenGen)
				})
				if !errors.Is(err, poolErr) {
					t.Fatalf("err = %v, want %v", err, poolErr)
				}
				if attempts != 1 {
					t.Fatalf("attempts = %d, want 1 (wrong pool password must not retry)", attempts)
				}
				if got := srv.LoginCount(); got != 1 {
					t.Fatalf("LoginCount = %d, want 1 (wrong pool password must not trigger session refresh)", got)
				}
			})
		}
	})

	t.Run("unit_csrf_rejection_refreshes_and_retries", func(t *testing.T) {
		srv := testnas.New(t)
		c := newTestClient(t, srv, testnas.DefaultPassword)
		ctx := context.Background()

		if err := c.Login(ctx); err != nil {
			t.Fatalf("initial login: %v", err)
		}

		attempts := 0
		err := runGuardedMutationVoid(ctx, c, func(g *authGuard) error {
			attempts++
			seenGen := g.sessionGen()
			if attempts == 1 {
				return g.retryCSRFOnly(&Error{
					Kind:    KindAuthFailed,
					Status:  http.StatusForbidden,
					Code:    "ErrCSRF",
					Message: "storage pool encryption authentication failed",
					Path:    "/encryption/storage/pools/pool-1/auth",
				}, seenGen)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("expected CSRF retry success, got %v", err)
		}
		if attempts != 2 {
			t.Fatalf("attempts = %d, want 2", attempts)
		}
		if got := srv.LoginCount(); got != 2 {
			t.Fatalf("LoginCount = %d, want 2", got)
		}
	})

	t.Run("http_create_encrypted_pool_auth_401_403_padded_vs_ErrCSRF", func(t *testing.T) {
		type scenario struct {
			name           string
			authStatus     int
			authBody       string
			failOnceOnly   bool
			wantErr        bool
			wantLogins     int32
			wantPoolAuths  int32
			wantSharedPost int32
		}
		scenarios := []scenario{
			{
				name:           "wrong_password_401_no_refresh_no_retry",
				authStatus:     http.StatusUnauthorized,
				authBody:       `{"err":{"code":"INVALID_PASSWORD","message":"wrong pool password secret-pw-123"}}`,
				failOnceOnly:   true,
				wantErr:        true,
				wantLogins:     1,
				wantPoolAuths:  1,
				wantSharedPost: 0,
			},
			{
				name:           "wrong_password_non_csrf_403_no_refresh_no_retry",
				authStatus:     http.StatusForbidden,
				authBody:       `{"err":{"code":"FORBIDDEN","message":"wrong pool password secret-pw-123"}}`,
				failOnceOnly:   true,
				wantErr:        true,
				wantLogins:     1,
				wantPoolAuths:  1,
				wantSharedPost: 0,
			},
			{
				name:           "padded_ErrCSRF_403_no_refresh_no_retry",
				authStatus:     http.StatusForbidden,
				authBody:       `{"err":{"code":" ErrCSRF ","message":"rejected secret-pw-123"}}`,
				failOnceOnly:   true,
				wantErr:        true,
				wantLogins:     1,
				wantPoolAuths:  1,
				wantSharedPost: 0,
			},
			{
				name:           "csrf_403_ErrCSRF_refreshes_and_succeeds",
				authStatus:     http.StatusForbidden,
				authBody:       `{"err":{"code":"ErrCSRF","message":"invalid csrf"}}`,
				failOnceOnly:   true,
				wantErr:        false,
				wantLogins:     2,
				wantPoolAuths:  2,
				wantSharedPost: 1,
			},
		}

		for _, sc := range scenarios {
			t.Run(sc.name, func(t *testing.T) {
				var (
					mu          sync.Mutex
					created     bool
					logins      atomic.Int32
					poolAuths   atomic.Int32
					sharedPosts atomic.Int32
				)

				ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					switch {
					case r.Method == http.MethodPost && r.URL.Path == loginPath:
						n := logins.Add(1)
						setTestSessionCookie(w, fmt.Sprintf("sess-%d", n))
						w.Header().Set(csrfHeader, fmt.Sprintf("csrf-%d", n))
						w.WriteHeader(http.StatusOK)
						_, _ = w.Write([]byte(`{"ok":true}`))
					case r.Method == http.MethodGet && r.URL.Path == apiV1Prefix+"/drives":
						mu.Lock()
						hasCreated := created
						mu.Unlock()
						if !hasCreated {
							_, _ = w.Write([]byte(`{"drives":[{"id":"d-existing","name":"Existing","type":"shared","status":"active","storagePoolId":"pool-1","quota":-1}]}`))
							return
						}
						_, _ = w.Write([]byte(`{"drives":[
							{"id":"d-existing","name":"Existing","type":"shared","status":"active","storagePoolId":"pool-1","quota":-1},
							{"id":"d-enc-new","name":"VaultNew","type":"shared","status":"active","storagePoolId":"pool-1","quota":-1,"security":"encryption","encryptionStatus":"encrypted","sambaRecycleEnabled":false}
						]}`))
					case r.Method == http.MethodGet && r.URL.Path == apiV2Prefix+"/storage":
						_, _ = w.Write([]byte(`{"type":"single","err":null,"data":{"pools":[{"id":"pool-1","status":"healthy","raidGroups":[{"id":"rg-1","status":"healthy","raidLevel":"raid5"}]}],"disks":[]}}`))
					case r.Method == http.MethodGet && r.URL.Path == apiV1Prefix+"/blacklist":
						_, _ = w.Write([]byte(`{"type":"single","err":null,"data":[]}`))
					case r.Method == http.MethodPost && r.URL.Path == apiV1Prefix+"/encryption/storage/pools/pool-1/auth":
						n := poolAuths.Add(1)
						if n == 1 || !sc.failOnceOnly {
							w.WriteHeader(sc.authStatus)
							_, _ = w.Write([]byte(sc.authBody))
							return
						}
						w.WriteHeader(http.StatusOK)
						_, _ = w.Write([]byte(`{"type":"single","err":null,"data":{"accessToken":"pool-tok-1"}}`))
					case r.Method == http.MethodPost && r.URL.Path == apiV1Prefix+"/shared":
						sharedPosts.Add(1)
						if r.Header.Get("Authorization") != "Bearer pool-tok-1" {
							w.WriteHeader(http.StatusUnauthorized)
							_, _ = w.Write([]byte(`{"err":{"code":"unauthorized","message":"missing bearer"}}`))
							return
						}
						mu.Lock()
						created = true
						mu.Unlock()
						w.WriteHeader(http.StatusOK)
						_, _ = w.Write([]byte(`{"type":"single","err":null,"data":{}}`))
					case r.Method == http.MethodGet && r.URL.Path == apiV1Prefix+"/shared":
						_, _ = w.Write([]byte(`{"type":"collection","total":2,"offset":0,"err":null,"data":[
							{"id":"d-existing","name":"Existing","type":"shared","status":"active","storagePoolId":"pool-1","quota":-1,"members":[],"groups":[]},
							{"id":"d-enc-new","name":"VaultNew","type":"shared","status":"active","storagePoolId":"pool-1","quota":-1,"security":"encryption","encryptionStatus":"encrypted","sambaRecycleEnabled":false,"members":[],"groups":[]}
						]}`))
					default:
						w.WriteHeader(http.StatusNotFound)
						_, _ = w.Write([]byte(`{"err":{"code":"not_found","message":"unexpected route"}}`))
					}
				}))
				defer ts.Close()

				c, err := New(Config{
					URL:                ts.URL,
					Username:           "admin",
					Password:           "admin-pass",
					InsecureSkipVerify: true,
				})
				if err != nil {
					t.Fatalf("New: %v", err)
				}

				drive, err := c.CreateSharedDriveWithOptions(context.Background(), CreateSharedDriveOptions{
					Name:                   "VaultNew",
					StoragePoolID:          "pool-1",
					QuotaGB:                -1,
					Security:               SecurityEncryption,
					EncryptionPoolPassword: "secret-pw-123",
				})
				if sc.wantErr {
					if err == nil {
						t.Fatal("expected error, got nil")
					}
					if strings.Contains(err.Error(), "secret-pw-123") {
						t.Fatalf("encryption pool password leaked in error: %v", err)
					}
				} else {
					if err != nil {
						t.Fatalf("CreateSharedDriveWithOptions: %v", err)
					}
					if drive.ID != "d-enc-new" {
						t.Fatalf("created drive ID = %q, want d-enc-new", drive.ID)
					}
				}
				if got := logins.Load(); got != sc.wantLogins {
					t.Fatalf("logins = %d, want %d", got, sc.wantLogins)
				}
				if got := poolAuths.Load(); got != sc.wantPoolAuths {
					t.Fatalf("poolAuths = %d, want %d", got, sc.wantPoolAuths)
				}
				if got := sharedPosts.Load(); got != sc.wantSharedPost {
					t.Fatalf("sharedPosts = %d, want %d", got, sc.wantSharedPost)
				}
			})
		}
	})
}

func TestGuardLoopExhaustionReturnsError(t *testing.T) {
	t.Parallel()
	t.Run("succeeds_on_attempt_3_and_attempt_4", func(t *testing.T) {
		for _, succeedOn := range []int{3, 4} {
			t.Run(fmt.Sprintf("attempt_%d", succeedOn), func(t *testing.T) {
				srv := testnas.New(t)
				c := newTestClient(t, srv, testnas.DefaultPassword)
				ctx := context.Background()

				if err := c.Login(ctx); err != nil {
					t.Fatalf("initial login: %v", err)
				}

				attempts := 0
				res, err := runGuardedMutation(ctx, c, func(g *authGuard) (string, error) {
					attempts++
					seenGen := g.sessionGen()
					if attempts < succeedOn {
						return "", g.retryPreExec(&Error{
							Kind:    KindAuthFailed,
							Status:  http.StatusUnauthorized,
							Code:    fmt.Sprintf("unauthorized_%d", attempts),
							Message: fmt.Sprintf("rejected_attempt_%d", attempts),
						}, seenGen)
					}
					return fmt.Sprintf("ok_%d", attempts), nil
				})
				if err != nil {
					t.Fatalf("expected success on attempt %d, got %v", succeedOn, err)
				}
				if res != fmt.Sprintf("ok_%d", succeedOn) {
					t.Fatalf("res = %q, want ok_%d", res, succeedOn)
				}
				if attempts != succeedOn {
					t.Fatalf("attempts = %d, want %d", attempts, succeedOn)
				}
				// 1 initial login + (succeedOn - 1) refreshes
				if got := srv.LoginCount(); got != succeedOn {
					t.Fatalf("LoginCount = %d, want %d", got, succeedOn)
				}
			})
		}
	})

	t.Run("persistent_401_exhausts_4_attempts_and_returns_4th_error", func(t *testing.T) {
		srv := testnas.New(t)
		c := newTestClient(t, srv, testnas.DefaultPassword)
		ctx := context.Background()

		if err := c.Login(ctx); err != nil {
			t.Fatalf("initial login: %v", err)
		}

		attempts := 0
		err := runGuardedMutationVoid(ctx, c, func(g *authGuard) error {
			attempts++
			seenGen := g.sessionGen()
			return g.retryPreExec(&Error{
				Kind:    KindAuthFailed,
				Status:  http.StatusUnauthorized,
				Code:    fmt.Sprintf("unauthorized_%d", attempts),
				Message: fmt.Sprintf("rejected_attempt_%d", attempts),
			}, seenGen)
		})
		if err == nil {
			t.Fatal("expected non-nil error after exhausting guarded retries")
		}
		var ce *Error
		if !errors.As(err, &ce) || ce.Kind != KindAuthFailed || ce.Code != "unauthorized_4" || ce.Message != "rejected_attempt_4" {
			t.Fatalf("expected 4th attempt error (unauthorized_4/rejected_attempt_4), got %v", err)
		}
		if attempts != 4 {
			t.Fatalf("attempts = %d, want 4", attempts)
		}
		// 1 initial login + 3 refreshes
		if got := srv.LoginCount(); got != 4 {
			t.Fatalf("LoginCount = %d, want 4 (1 initial + 3 refreshes)", got)
		}
	})

	t.Run("persistent_ErrCSRF_exhausts_4_attempts_and_returns_4th_error", func(t *testing.T) {
		srv := testnas.New(t)
		c := newTestClient(t, srv, testnas.DefaultPassword)
		ctx := context.Background()

		if err := c.Login(ctx); err != nil {
			t.Fatalf("initial login: %v", err)
		}

		attempts := 0
		err := runGuardedMutationVoid(ctx, c, func(g *authGuard) error {
			attempts++
			seenGen := g.sessionGen()
			return g.retryCSRFOnly(&Error{
				Kind:    KindAuthFailed,
				Status:  http.StatusForbidden,
				Code:    "ErrCSRF",
				Message: fmt.Sprintf("csrf_attempt_%d", attempts),
			}, seenGen)
		})
		if err == nil {
			t.Fatal("expected non-nil error after exhausting CSRF retries")
		}
		var ce *Error
		if !errors.As(err, &ce) || ce.Code != "ErrCSRF" || ce.Message != "csrf_attempt_4" {
			t.Fatalf("expected 4th ErrCSRF error (csrf_attempt_4), got %v", err)
		}
		if attempts != 4 {
			t.Fatalf("attempts = %d, want 4", attempts)
		}
		if got := srv.LoginCount(); got != 4 {
			t.Fatalf("LoginCount = %d, want 4 (1 initial + 3 refreshes)", got)
		}
	})

	t.Run("zero_attempt_budget_returns_explicit_error", func(t *testing.T) {
		srv := testnas.New(t)
		c := newTestClient(t, srv, testnas.DefaultPassword)

		_, err := runGuardedMutationWithLimit(context.Background(), c, 0, func(_ *authGuard) (string, error) {
			t.Fatal("callback must not run when maxAttempts <= 0")
			return "", nil
		})
		if err == nil {
			t.Fatal("expected explicit error when maxAttempts == 0, got nil")
		}
		var ce *Error
		if !errors.As(err, &ce) || ce.Code != "guarded_retry_exhausted" || ce.Kind != KindUnavailable {
			t.Fatalf("unexpected error for zero budget: %v", err)
		}
	})

	t.Run("auth_retry_signal_on_final_attempt_never_returns_nil", func(t *testing.T) {
		srv := testnas.New(t)
		c := newTestClient(t, srv, testnas.DefaultPassword)

		cause := &Error{Kind: KindAuthFailed, Status: http.StatusUnauthorized, Code: "unauthorized", Message: "rejected"}
		_, err := runGuardedMutationWithLimit(context.Background(), c, 1, func(g *authGuard) (string, error) {
			return "", &authRetryError{cause: cause, seenGen: g.sessionGen()}
		})
		if !errors.Is(err, cause) {
			t.Fatalf("err = %v, want cause %v", err, cause)
		}

		_, err = runGuardedMutationWithLimit(context.Background(), c, 1, func(g *authGuard) (string, error) {
			return "", &authRetryError{seenGen: g.sessionGen()}
		})
		var ce *Error
		if !errors.As(err, &ce) || ce.Code != "guarded_auth_retry_exhausted" {
			t.Fatalf("expected guarded_auth_retry_exhausted when cause is nil, got %v", err)
		}
	})
}

func TestGuardConcurrentSharedRefresh(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()

	if err := c.Login(ctx); err != nil {
		t.Fatalf("initial Login: %v", err)
	}
	if got := srv.LoginCount(); got != 1 {
		t.Fatalf("initial LoginCount = %d, want 1", got)
	}

	captured := make(chan uint64, 2)
	release := make(chan struct{})

	var (
		wg          sync.WaitGroup
		errCh       = make(chan error, 2)
		revalidated atomic.Int32
	)

	for _, driveID := range []string{"d-concurrent-a", "d-concurrent-b"} {
		id := driveID
		wg.Add(1)
		go func() {
			defer wg.Done()
			mu := c.driveMu(id)
			mu.Lock()
			defer mu.Unlock()

			attempt := 0
			err := runGuardedMutationVoid(ctx, c, func(g *authGuard) error {
				attempt++
				seenGen := g.sessionGen()
				if attempt == 1 {
					captured <- seenGen
					<-release
					return g.retryPreExec(&Error{
						Kind:    KindAuthFailed,
						Status:  http.StatusUnauthorized,
						Code:    "unauthorized",
						Message: "expired session",
					}, seenGen)
				}
				if seenGen != 2 {
					return fmt.Errorf("worker %s retry saw sessionGen=%d, want 2", id, seenGen)
				}
				revalidated.Add(1)
				return nil
			})
			if err != nil {
				errCh <- err
			}
		}()
	}

	gen1 := <-captured
	gen2 := <-captured
	if gen1 != 1 || gen2 != 1 {
		t.Fatalf("expected both workers to observe initial sessionGen=1, got %d and %d", gen1, gen2)
	}
	srv.ExpireSession()
	close(release)

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
	if got := srv.LoginCount(); got != 2 {
		t.Fatalf("LoginCount = %d, want 2 (1 initial + 1 shared refresh)", got)
	}
	if got := revalidated.Load(); got != 2 {
		t.Fatalf("revalidated workers = %d, want 2", got)
	}
}

func TestGuardConcurrentLockSafety(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()

	// Pre-create two dedicated shared drives so concurrent per-drive mutations
	// exercise both same-drive serialization and cross-drive parallelism.
	driveA, err := c.CreateSharedDrive(ctx, "GuardRaceA", "")
	if err != nil {
		t.Fatalf("create GuardRaceA: %v", err)
	}
	driveB, err := c.CreateSharedDrive(ctx, "GuardRaceB", "")
	if err != nil {
		t.Fatalf("create GuardRaceB: %v", err)
	}

	var (
		workersWG sync.WaitGroup
		expiryWG  sync.WaitGroup
		errCh     = make(chan error, 32)
		created   atomic.Int32
	)

	startWorkers := make(chan struct{})
	expiryDone := make(chan struct{})
	expiryWG.Add(1)
	go func() {
		defer expiryWG.Done()
		<-startWorkers
		srv.ExpireSession()
		close(expiryDone)
	}()

	// Concurrent createDriveMu mutations.
	for i := 0; i < 3; i++ {
		idx := i
		workersWG.Add(1)
		go func() {
			defer workersWG.Done()
			<-expiryDone
			name := fmt.Sprintf("GuardConcurrent%d", idx)
			if _, err := c.CreateSharedDrive(ctx, name, ""); err != nil {
				errCh <- fmt.Errorf("CreateSharedDrive(%s): %w", name, err)
				return
			}
			created.Add(1)
		}()
	}

	// Concurrent driveMu(driveA.ID) quota updates.
	for i := 0; i < 3; i++ {
		quota := int64(50 + i*10)
		workersWG.Add(1)
		go func() {
			defer workersWG.Done()
			<-expiryDone
			if _, err := c.UpdateSharedDrive(ctx, driveA.ID, UpdateSharedDriveOptions{
				QuotaGB: &quota,
			}); err != nil {
				errCh <- fmt.Errorf("UpdateSharedDrive(A, %d): %w", quota, err)
			}
		}()
	}

	// Concurrent driveMu(driveB.ID) access grant upserts.
	roles := []string{RoleViewer, RoleEditor, RoleAdmin}
	for i := 0; i < len(roles); i++ {
		role := roles[i]
		workersWG.Add(1)
		go func() {
			defer workersWG.Done()
			<-expiryDone
			if _, err := c.UpsertDriveAccessGrant(ctx, driveB.ID, PrincipalTypeUser, "user-alice", role, ""); err != nil {
				errCh <- fmt.Errorf("UpsertDriveAccessGrant(B, %s): %w", role, err)
			}
		}()
	}

	// Concurrent nfsMu writes + read-only GETs.
	for i := 0; i < 2; i++ {
		perm := PermissionRW
		if i == 1 {
			perm = PermissionRO
		}
		workersWG.Add(1)
		go func() {
			defer workersWG.Done()
			<-expiryDone
			if _, err := c.ApplyNFS(ctx, []DeclaredClient{
				{Client: "192.0.2.20", SharedDrives: map[string]string{"d-backups": perm}},
				{Client: "192.0.2.10", SharedDrives: map[string]string{"d-media": "ro", "d-isolated": "rw"}},
			}); err != nil {
				errCh <- fmt.Errorf("ApplyNFS(%s): %w", perm, err)
			}
		}()
	}

	for i := 0; i < 2; i++ {
		workersWG.Add(1)
		go func() {
			defer workersWG.Done()
			<-expiryDone
			if _, err := c.ListDrives(ctx); err != nil {
				errCh <- fmt.Errorf("ListDrives: %w", err)
			}
		}()
	}

	close(startWorkers)
	expiryWG.Wait()
	workersWG.Wait()
	close(errCh)

	for err := range errCh {
		t.Error(err)
	}
	if got := created.Load(); got != 3 {
		t.Fatalf("concurrent creates succeeded = %d, want 3", got)
	}
	if got := srv.LoginCount(); got < 2 {
		t.Fatalf("LoginCount = %d, want >= 2 (expected at least one concurrent refresh)", got)
	}
}

func TestGuardReconcileAccessPolicyIntermediateDigestOnMidFlightRetry(t *testing.T) {
	t.Parallel()
	type scenario struct {
		name                   string
		failUpsertOnce         bool
		failRevokeOnce         bool
		failGroupCount         int32
		injectConcurrentChange bool
		wantErrKind            ErrorKind
		wantUpsertCalls        int32
		wantRevokeCalls        int32
		wantGroupCalls         int32
		wantLogins             int32
	}

	scenarios := []scenario{
		{
			name:            "group_post_retry_converges_when_post_revoke_digest_matches",
			failGroupCount:  1,
			wantUpsertCalls: 1,
			wantRevokeCalls: 1,
			wantGroupCalls:  2,
			wantLogins:      2,
		},
		{
			name:                   "group_post_retry_aborts_on_concurrent_change_after_member_revoke",
			failGroupCount:         1,
			injectConcurrentChange: true,
			wantErrKind:            KindPreconditionFailed,
			wantUpsertCalls:        1,
			wantRevokeCalls:        1,
			wantGroupCalls:         1,
			wantLogins:             2,
		},
		{
			name:            "shared_4_attempt_budget_succeeds_across_all_three_steps",
			failUpsertOnce:  true,
			failRevokeOnce:  true,
			failGroupCount:  1,
			wantUpsertCalls: 2,
			wantRevokeCalls: 2,
			wantGroupCalls:  2,
			wantLogins:      4,
		},
		{
			name:            "shared_4_attempt_budget_exhausts_on_4th_failure_across_steps",
			failUpsertOnce:  true,
			failRevokeOnce:  true,
			failGroupCount:  2,
			wantErrKind:     KindAuthFailed,
			wantUpsertCalls: 2,
			wantRevokeCalls: 2,
			wantGroupCalls:  2,
			wantLogins:      4,
		},
	}

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			var (
				mu           sync.Mutex
				members      = []DriveMember{{ID: "u-old", Role: RoleViewer}}
				groups       = []DriveGroup{{ID: "g-old", Role: RoleViewer}}
				logins       atomic.Int32
				upsertCalls  atomic.Int32
				revokeCalls  atomic.Int32
				groupCalls   atomic.Int32
				payloadError error
			)

			recordPayloadErr := func(err error) {
				mu.Lock()
				if payloadError == nil {
					payloadError = err
				}
				mu.Unlock()
			}

			ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method == http.MethodPost && r.URL.Path == loginPath:
					n := logins.Add(1)
					setTestSessionCookie(w, fmt.Sprintf("sess-%d", n))
					w.Header().Set(csrfHeader, fmt.Sprintf("csrf-%d", n))
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{"ok":true}`))
				case r.Method == http.MethodGet && r.URL.Path == apiV1Prefix+"/drives":
					_, _ = w.Write([]byte(`{"drives":[{"id":"d-1","name":"Shared1","type":"shared","status":"active","storagePoolId":"pool-1","quota":-1}]}`))
				case r.Method == http.MethodGet && r.URL.Path == apiV1Prefix+"/shared":
					mu.Lock()
					mBytes, _ := json.Marshal(members)
					gBytes, _ := json.Marshal(groups)
					mu.Unlock()
					body := fmt.Sprintf(`{"type":"collection","total":1,"offset":0,"err":null,"data":[{"id":"d-1","name":"Shared1","type":"shared","status":"active","storagePoolId":"pool-1","quota":-1,"members":%s,"groups":%s}]}`, mBytes, gBytes)
					_, _ = w.Write([]byte(body))
				case r.Method == http.MethodPost && r.URL.Path == apiV2Prefix+"/drives/d-1/members":
					var body struct {
						Members         []DriveMember `json:"members"`
						RevokeMemberIDs []string      `json:"revokeMemberIds"`
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						recordPayloadErr(fmt.Errorf("decode members POST: %w", err))
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					switch {
					case len(body.Members) > 0:
						if len(body.Members) != 1 || body.Members[0] != (DriveMember{ID: "u-new", Role: RoleEditor}) {
							recordPayloadErr(fmt.Errorf("unexpected member upsert payload: %+v", body.Members))
						}
						n := upsertCalls.Add(1)
						if sc.failUpsertOnce && n == 1 {
							w.WriteHeader(http.StatusForbidden)
							_, _ = w.Write([]byte(`{"err":{"code":"ErrCSRF","message":"upsert csrf"}}`))
							return
						}
						mu.Lock()
						members = applyMemberUpserts(members, body.Members)
						mu.Unlock()
					case len(body.RevokeMemberIDs) > 0:
						if len(body.RevokeMemberIDs) != 1 || body.RevokeMemberIDs[0] != "u-old" {
							recordPayloadErr(fmt.Errorf("unexpected member revoke payload: %+v", body.RevokeMemberIDs))
						}
						n := revokeCalls.Add(1)
						if sc.failRevokeOnce && n == 1 {
							w.WriteHeader(http.StatusForbidden)
							_, _ = w.Write([]byte(`{"err":{"code":"ErrCSRF","message":"revoke csrf"}}`))
							return
						}
						mu.Lock()
						members = applyMemberRevokes(members, body.RevokeMemberIDs)
						mu.Unlock()
					default:
						recordPayloadErr(fmt.Errorf("empty members POST payload"))
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{"type":"single","err":null,"data":{}}`))
				case r.Method == http.MethodPost && r.URL.Path == apiV2Prefix+"/drives/d-1/group-permissions":
					var body struct {
						GroupPermissions []DriveGroup `json:"groupPermissions"`
						RevokeGroupIDs   []string     `json:"revokeGroupIds"`
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						recordPayloadErr(fmt.Errorf("decode group-permissions POST: %w", err))
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					if len(body.GroupPermissions) != 1 || body.GroupPermissions[0] != (DriveGroup{ID: "g-new", Role: RoleEditor}) ||
						len(body.RevokeGroupIDs) != 1 || body.RevokeGroupIDs[0] != "g-old" {
						recordPayloadErr(fmt.Errorf("unexpected group-permissions payload: %+v", body))
					}
					n := groupCalls.Add(1)
					if n <= sc.failGroupCount {
						if sc.injectConcurrentChange && n == 1 {
							mu.Lock()
							groups = append(groups, DriveGroup{ID: "g-rogue", Role: RoleAdmin})
							mu.Unlock()
						}
						w.WriteHeader(http.StatusForbidden)
						_, _ = fmt.Fprintf(w, `{"err":{"code":"ErrCSRF","message":"group csrf %d"}}`, n)
						return
					}
					mu.Lock()
					byID := make(map[string]DriveGroup, len(groups)+len(body.GroupPermissions))
					for _, g := range groups {
						byID[g.ID] = g
					}
					for _, g := range body.GroupPermissions {
						byID[g.ID] = g
					}
					for _, id := range body.RevokeGroupIDs {
						delete(byID, id)
					}
					updated := make([]DriveGroup, 0, len(byID))
					for _, g := range byID {
						updated = append(updated, g)
					}
					groups = updated
					mu.Unlock()
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{"type":"single","err":null,"data":{}}`))
				default:
					w.WriteHeader(http.StatusNotFound)
					_, _ = w.Write([]byte(`{"err":{"code":"not_found","message":"unexpected route"}}`))
				}
			}))
			defer ts.Close()

			c, err := New(Config{
				URL:                ts.URL,
				Username:           "admin",
				Password:           "admin-pass",
				InsecureSkipVerify: true,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			initialDigest := AccessPolicyDigest(
				"d-1",
				[]DriveMember{{ID: "u-old", Role: RoleViewer}},
				[]DriveGroup{{ID: "g-old", Role: RoleViewer}},
			)
			state, err := c.ReconcileDriveAccessPolicy(
				context.Background(),
				"d-1",
				[]DriveMember{{ID: "u-new", Role: RoleEditor}},
				[]DriveGroup{{ID: "g-new", Role: RoleEditor}},
				initialDigest,
			)
			mu.Lock()
			pErr := payloadError
			mu.Unlock()
			if pErr != nil {
				t.Fatalf("submitted payload verification failed: %v", pErr)
			}
			if sc.wantErrKind != "" {
				if !IsKind(err, sc.wantErrKind) {
					t.Fatalf("err = %v, want kind %q", err, sc.wantErrKind)
				}
			} else {
				if err != nil {
					t.Fatalf("ReconcileDriveAccessPolicy: %v", err)
				}
				if len(state.Members) != 1 || state.Members[0] != (DriveMember{ID: "u-new", Role: RoleEditor}) {
					t.Fatalf("unexpected final members: %+v", state.Members)
				}
				if len(state.Groups) != 1 || state.Groups[0] != (DriveGroup{ID: "g-new", Role: RoleEditor}) {
					t.Fatalf("unexpected final groups: %+v", state.Groups)
				}
			}
			if got := upsertCalls.Load(); got != sc.wantUpsertCalls {
				t.Fatalf("member upsert calls = %d, want %d", got, sc.wantUpsertCalls)
			}
			if got := revokeCalls.Load(); got != sc.wantRevokeCalls {
				t.Fatalf("member revoke calls = %d, want %d", got, sc.wantRevokeCalls)
			}
			if got := groupCalls.Load(); got != sc.wantGroupCalls {
				t.Fatalf("group calls = %d, want %d", got, sc.wantGroupCalls)
			}
			if got := logins.Load(); got != sc.wantLogins {
				t.Fatalf("logins = %d, want %d", got, sc.wantLogins)
			}
		})
	}
}

func TestGuardCreateSharedDriveAmbiguousWriteAfterCancelOrTimeout(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		useTimeout bool
	}{
		{name: "caller_context_canceled_after_nas_accepted", useTimeout: false},
		{name: "caller_deadline_exceeded_after_nas_accepted", useTimeout: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var (
				mu             sync.Mutex
				created        bool
				sharedPosts    atomic.Int32
				reconcileReads atomic.Int32
				postAccepted   = make(chan struct{})
				releaseServer  = make(chan struct{})
			)

			ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method == http.MethodPost && r.URL.Path == loginPath:
					setTestSessionCookie(w, "sess-1")
					w.Header().Set(csrfHeader, "csrf-1")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{"ok":true}`))
				case r.Method == http.MethodGet && r.URL.Path == apiV1Prefix+"/drives":
					mu.Lock()
					hasCreated := created
					mu.Unlock()
					if !hasCreated {
						_, _ = w.Write([]byte(`{"drives":[{"id":"d-existing","name":"Existing","type":"shared","status":"active","storagePoolId":"pool-1","quota":-1}]}`))
						return
					}
					reconcileReads.Add(1)
					_, _ = w.Write([]byte(`{"drives":[
						{"id":"d-existing","name":"Existing","type":"shared","status":"active","storagePoolId":"pool-1","quota":-1},
						{"id":"d-created-after-cancel","name":"CancelReconcile","type":"shared","status":"active","storagePoolId":"pool-1","quota":-1}
					]}`))
				case r.Method == http.MethodGet && r.URL.Path == apiV2Prefix+"/storage":
					_, _ = w.Write([]byte(`{"type":"single","err":null,"data":{"pools":[{"id":"pool-1","status":"healthy","raidGroups":[{"id":"rg-1","status":"healthy","raidLevel":"raid5"}]}],"disks":[]}}`))
				case r.Method == http.MethodGet && r.URL.Path == apiV1Prefix+"/blacklist":
					_, _ = w.Write([]byte(`{"type":"single","err":null,"data":[]}`))
				case r.Method == http.MethodPost && r.URL.Path == apiV1Prefix+"/shared":
					n := sharedPosts.Add(1)
					if n == 1 {
						mu.Lock()
						created = true
						mu.Unlock()
						close(postAccepted)
						// Block until the caller cancels/expires or the test
						// finishes so POST /shared fails ambiguously after NAS
						// creation without blocking ts.Close().
						select {
						case <-r.Context().Done():
						case <-releaseServer:
						}
						return
					}
					w.WriteHeader(http.StatusInternalServerError)
				default:
					w.WriteHeader(http.StatusNotFound)
					_, _ = w.Write([]byte(`{"err":{"code":"not_found","message":"unexpected route"}}`))
				}
			}))
			defer ts.Close()
			defer close(releaseServer)

			c, err := New(Config{
				URL:                ts.URL,
				Username:           "admin",
				Password:           "admin-pass",
				InsecureSkipVerify: true,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			var (
				ctx     context.Context
				trigger func()
			)
			if tc.useTimeout {
				ctx, trigger = newDeadlineTriggerCtx(context.Background())
				defer trigger()
			} else {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(context.Background())
				defer cancel()
				trigger = cancel
			}
			testDone := make(chan struct{})
			defer close(testDone)
			go func() {
				select {
				case <-postAccepted:
					trigger()
				case <-testDone:
				}
			}()

			_, err = c.CreateSharedDriveWithOptions(ctx, CreateSharedDriveOptions{
				Name:          "CancelReconcile",
				StoragePoolID: "pool-1",
				QuotaGB:       -1,
				Security:      SecurityNone,
			})
			if err == nil {
				t.Fatal("expected KindAmbiguousWrite error, got nil")
			}
			var ce *Error
			if !errors.As(err, &ce) || ce.Kind != KindAmbiguousWrite || ce.Code != "ambiguous_write" {
				t.Fatalf("expected KindAmbiguousWrite/ambiguous_write, got %v", err)
			}
			if ce.CreatedID != "d-created-after-cancel" {
				t.Fatalf("CreatedID = %q, want %q", ce.CreatedID, "d-created-after-cancel")
			}
			if got := sharedPosts.Load(); got != 1 {
				t.Fatalf("POST /shared count = %d, want 1 (never blind replay)", got)
			}
			if got := reconcileReads.Load(); got < 1 {
				t.Fatalf("post-cancel reconciliation GET /drives count = %d, want >= 1", got)
			}
		})
	}
}
