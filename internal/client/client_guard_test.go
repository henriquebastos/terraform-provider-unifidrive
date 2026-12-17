package client

import (
	"context"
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

func TestGuardPreExec401RefreshesSessionAndRerunsReadCheckWrite(t *testing.T) {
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
		if err := g.runPreExec(func() error {
			writeCount++
			if writeCount == 1 {
				return &Error{
					Kind:    KindAuthFailed,
					Status:  http.StatusUnauthorized,
					Code:    "unauthorized",
					Message: "session expired",
					Path:    "/shared",
				}
			}
			return nil
		}); err != nil {
			return "", err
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
		return g.runPreExec(func() error {
			driftWrites++
			drifted = true
			return &Error{
				Kind:    KindAuthFailed,
				Status:  http.StatusUnauthorized,
				Code:    "unauthorized",
				Message: "session expired",
			}
		})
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

func TestGuardPreExecExactErrCSRFRefreshesAndRetries(t *testing.T) {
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
					return g.runPreExec(func() error {
						if attempts == 1 {
							return &Error{
								Kind:    KindAuthFailed,
								Status:  http.StatusForbidden,
								Code:    code,
								Message: "CSRF token mismatch",
							}
						}
						return nil
					})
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

	t.Run("api_key_mode_never_retries_or_logs_in", func(t *testing.T) {
		srv := testnas.New(t)
		c, err := New(Config{
			URL:    srv.URL(),
			APIKey: testnas.DefaultAPIKey,
			CAPEM:  srv.CAPEM(),
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		attempts := 0
		err = runGuardedMutationVoid(context.Background(), c, func(g *authGuard) error {
			attempts++
			return g.runPreExec(func() error {
				return &Error{
					Kind:    KindAuthFailed,
					Status:  http.StatusForbidden,
					Code:    "ErrCSRF",
					Message: "CSRF token mismatch",
				}
			})
		})
		if !IsKind(err, KindAuthFailed) {
			t.Fatalf("expected KindAuthFailed, got %v", err)
		}
		if attempts != 1 {
			t.Fatalf("attempts = %d, want 1", attempts)
		}
		if got := srv.LoginCount(); got != 0 {
			t.Fatalf("LoginCount = %d, want 0", got)
		}
	})
}

func TestGuardNonCSRF403DoesNotRetry(t *testing.T) {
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
				return g.runPreExec(func() error {
					return wantErr
				})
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
					return g.runCSRFOnly(func() error {
						return poolErr
					})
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
			return g.runCSRFOnly(func() error {
				if attempts == 1 {
					return &Error{
						Kind:    KindAuthFailed,
						Status:  http.StatusForbidden,
						Code:    "ErrCSRF",
						Message: "storage pool encryption authentication failed",
						Path:    "/encryption/storage/pools/pool-1/auth",
					}
				}
				return nil
			})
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

	t.Run("http_create_encrypted_pool_auth_401_403_vs_ErrCSRF", func(t *testing.T) {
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
						http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: fmt.Sprintf("sess-%d", n), Path: "/"})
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
	t.Run("persistent_401_exhausts_budget_and_returns_error", func(t *testing.T) {
		srv := testnas.New(t)
		c := newTestClient(t, srv, testnas.DefaultPassword)
		ctx := context.Background()

		if err := c.Login(ctx); err != nil {
			t.Fatalf("initial login: %v", err)
		}

		attempts := 0
		err := runGuardedMutationVoid(ctx, c, func(g *authGuard) error {
			attempts++
			return g.runPreExec(func() error {
				return &Error{
					Kind:    KindAuthFailed,
					Status:  http.StatusUnauthorized,
					Code:    "unauthorized",
					Message: "always rejected",
				}
			})
		})
		if err == nil {
			t.Fatal("expected non-nil error after exhausting guarded retries")
		}
		if !IsKind(err, KindAuthFailed) {
			t.Fatalf("expected KindAuthFailed, got %v", err)
		}
		if attempts != maxGuardedAuthAttempts {
			t.Fatalf("attempts = %d, want %d", attempts, maxGuardedAuthAttempts)
		}
		// 1 initial login + (maxGuardedAuthAttempts - 1) refreshes
		if got := srv.LoginCount(); got != maxGuardedAuthAttempts {
			t.Fatalf("LoginCount = %d, want %d", got, maxGuardedAuthAttempts)
		}
	})

	t.Run("persistent_ErrCSRF_exhausts_budget_and_returns_error", func(t *testing.T) {
		srv := testnas.New(t)
		c := newTestClient(t, srv, testnas.DefaultPassword)
		ctx := context.Background()

		if err := c.Login(ctx); err != nil {
			t.Fatalf("initial login: %v", err)
		}

		attempts := 0
		err := runGuardedMutationVoid(ctx, c, func(g *authGuard) error {
			attempts++
			return g.runCSRFOnly(func() error {
				return &Error{
					Kind:    KindAuthFailed,
					Status:  http.StatusForbidden,
					Code:    "ErrCSRF",
					Message: "csrf always rejected",
				}
			})
		})
		if err == nil {
			t.Fatal("expected non-nil error after exhausting CSRF retries")
		}
		var ce *Error
		if !errors.As(err, &ce) || ce.Code != "ErrCSRF" {
			t.Fatalf("expected ErrCSRF error, got %v", err)
		}
		if attempts != maxGuardedAuthAttempts {
			t.Fatalf("attempts = %d, want %d", attempts, maxGuardedAuthAttempts)
		}
		if got := srv.LoginCount(); got != maxGuardedAuthAttempts {
			t.Fatalf("LoginCount = %d, want %d", got, maxGuardedAuthAttempts)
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

func TestGuardConcurrentLockSafety(t *testing.T) {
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

	const workers = 8
	var (
		wg      sync.WaitGroup
		errCh   = make(chan error, workers*4)
		created atomic.Int32
	)

	// Periodic session expiry goroutine forcing concurrent loginIfStale +
	// csrfMu + domainMu interactions across all guarded mutation paths.
	stopExpiry := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 6; i++ {
			select {
			case <-stopExpiry:
				return
			default:
				srv.ExpireSession()
			}
		}
	}()

	// Concurrent createDriveMu mutations.
	for i := 0; i < 3; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := fmt.Sprintf("GuardConcurrent%d", idx)
			if _, err := c.CreateSharedDrive(ctx, name, ""); err != nil {
				errCh <- fmt.Errorf("CreateSharedDrive(%s): %w", name, err)
				return
			}
			created.Add(1)
		}()
	}

	// Concurrent driveMu(driveA.ID) quota/recycle updates.
	for i := 0; i < 3; i++ {
		quota := int64(50 + i*10)
		wg.Add(1)
		go func() {
			defer wg.Done()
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
		wg.Add(1)
		go func() {
			defer wg.Done()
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
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.ApplyNFS(ctx, []DeclaredClient{
				{Client: "192.0.2.20", SharedDrives: map[string]string{"d-backups": perm}},
				{Client: "192.0.2.10", SharedDrives: map[string]string{"d-media": "ro", "d-isolated": "rw"}},
			}); err != nil {
				errCh <- fmt.Errorf("ApplyNFS(%s): %w", perm, err)
			}
		}()
	}

	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.ListDrives(ctx); err != nil {
				errCh <- fmt.Errorf("ListDrives: %w", err)
			}
		}()
	}

	close(stopExpiry)
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Error(err)
	}
	if got := created.Load(); got != 3 {
		t.Fatalf("concurrent creates succeeded = %d, want 3", got)
	}
}

func TestGuardReconcileAccessPolicyIntermediateDigestOnMidFlightRetry(t *testing.T) {
	for _, injectConcurrentGrant := range []bool{false, true} {
		name := "converges_when_intermediate_digest_matches"
		if injectConcurrentGrant {
			name = "aborts_with_precondition_failed_on_concurrent_grant"
		}
		t.Run(name, func(t *testing.T) {
			var (
				mu             sync.Mutex
				members        = []DriveMember{{ID: "u-old", Role: RoleViewer}}
				logins         atomic.Int32
				revokeAttempts atomic.Int32
			)

			ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method == http.MethodPost && r.URL.Path == loginPath:
					n := logins.Add(1)
					http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: fmt.Sprintf("sess-%d", n), Path: "/"})
					w.Header().Set(csrfHeader, fmt.Sprintf("csrf-%d", n))
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{"ok":true}`))
				case r.Method == http.MethodGet && r.URL.Path == apiV1Prefix+"/drives":
					_, _ = w.Write([]byte(`{"drives":[{"id":"d-1","name":"Shared1","type":"shared","status":"active","storagePoolId":"pool-1","quota":-1}]}`))
				case r.Method == http.MethodGet && r.URL.Path == apiV1Prefix+"/shared":
					mu.Lock()
					var memberJSON []string
					for _, m := range members {
						memberJSON = append(memberJSON, fmt.Sprintf(`{"id":%q,"role":%q}`, m.ID, m.Role))
					}
					mu.Unlock()
					body := fmt.Sprintf(`{"type":"collection","total":1,"offset":0,"err":null,"data":[{"id":"d-1","name":"Shared1","type":"shared","status":"active","storagePoolId":"pool-1","quota":-1,"members":[%s],"groups":[]}]}`, strings.Join(memberJSON, ","))
					_, _ = w.Write([]byte(body))
				case r.Method == http.MethodPost && r.URL.Path == apiV2Prefix+"/drives/d-1/members":
					raw, _ := readBoundedBody(r.Body, 1<<20)
					payload := string(raw)
					if strings.Contains(payload, `"members"`) {
						mu.Lock()
						members = applyMemberUpserts(members, []DriveMember{{ID: "u-new", Role: RoleEditor}})
						mu.Unlock()
						w.WriteHeader(http.StatusOK)
						_, _ = w.Write([]byte(`{"type":"single","err":null,"data":{}}`))
						return
					}
					if strings.Contains(payload, `"revokeMemberIds"`) {
						n := revokeAttempts.Add(1)
						if n == 1 {
							if injectConcurrentGrant {
								mu.Lock()
								members = append(members, DriveMember{ID: "u-rogue", Role: RoleAdmin})
								mu.Unlock()
							}
							w.WriteHeader(http.StatusForbidden)
							_, _ = w.Write([]byte(`{"err":{"code":"ErrCSRF","message":"csrf expired"}}`))
							return
						}
						mu.Lock()
						members = applyMemberRevokes(members, []string{"u-old"})
						mu.Unlock()
						w.WriteHeader(http.StatusOK)
						_, _ = w.Write([]byte(`{"type":"single","err":null,"data":{}}`))
						return
					}
					w.WriteHeader(http.StatusBadRequest)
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

			initialDigest := AccessPolicyDigest("d-1", []DriveMember{{ID: "u-old", Role: RoleViewer}}, nil)
			state, err := c.ReconcileDriveAccessPolicy(
				context.Background(),
				"d-1",
				[]DriveMember{{ID: "u-new", Role: RoleEditor}},
				nil,
				initialDigest,
			)
			if injectConcurrentGrant {
				if !IsKind(err, KindPreconditionFailed) {
					t.Fatalf("expected KindPreconditionFailed on mid-flight concurrent grant, got %v", err)
				}
				if got := revokeAttempts.Load(); got != 1 {
					t.Fatalf("revokeAttempts = %d, want 1 (must abort before second revoke POST)", got)
				}
				if got := logins.Load(); got != 2 {
					t.Fatalf("logins = %d, want 2", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ReconcileDriveAccessPolicy: %v", err)
			}
			if len(state.Members) != 1 || state.Members[0].ID != "u-new" || state.Members[0].Role != RoleEditor {
				t.Fatalf("unexpected final members: %+v", state.Members)
			}
			if got := revokeAttempts.Load(); got != 2 {
				t.Fatalf("revokeAttempts = %d, want 2", got)
			}
			if got := logins.Load(); got != 2 {
				t.Fatalf("logins = %d, want 2", got)
			}
		})
	}
}
