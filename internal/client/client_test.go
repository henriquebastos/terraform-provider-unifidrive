package client

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func ptr(b bool) *bool { return testnas.BoolPtr(b) }

func newTestClient(t *testing.T, srv *testnas.Server, password string) *Client {
	t.Helper()
	c, err := New(Config{
		URL:      srv.URL(),
		Username: testnas.DefaultUsername,
		Password: password,
		CAPEM:    srv.CAPEM(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestReadWithSession(t *testing.T) {
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()

	ds, err := c.ListDrives(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(ds) != 5 || ds[4].NFSIsolated == nil || !*ds[4].NFSIsolated {
		t.Fatalf("drives read: %+v", ds)
	}
	n, err := c.ReadNFS(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// A real NAS does not return noRootSquash on read: always false here.
	if len(n.Connections) != 2 || n.Connections[1].SharedDrives[1].Name != "n-d-isolated" || n.Connections[1].SharedDrives[1].NoRootSquash {
		t.Fatalf("NFS read: %+v", n)
	}
	if srv.LoginCount() != 1 {
		t.Fatalf("expected a single login, got %d", srv.LoginCount())
	}
}

func TestWrongPasswordDoesNotLeak(t *testing.T) {
	srv := testnas.New(t)
	c := newTestClient(t, srv, "wrong-password")
	_, err := c.ListDrives(context.Background())
	var e *APIError
	if !errors.As(err, &e) || e.Status != 401 || e.Path != "/api/auth/login" {
		t.Fatalf("expected a login error, got %v", err)
	}
	if strings.Contains(err.Error(), "wrong-password") {
		t.Fatal("the password appears in the error")
	}
}

func TestExpiredSessionLogsInAgainOnce(t *testing.T) {
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()
	if _, err := c.ListDrives(ctx); err != nil {
		t.Fatal(err)
	}
	srv.ExpireSession()
	if _, err := c.ListDrives(ctx); err != nil {
		t.Fatal(err)
	}
	if srv.LoginCount() != 2 {
		t.Fatalf("expected 2 logins, got %d", srv.LoginCount())
	}
}

func TestExplicitLogin(t *testing.T) {
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	if err := c.Login(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListDrives(context.Background()); err != nil {
		t.Fatal(err)
	}
	if srv.LoginCount() != 1 {
		t.Fatalf("expected 1 login, got %d", srv.LoginCount())
	}
}

func TestWriteFollowsRenewedCSRFToken(t *testing.T) {
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()
	current, err := c.ReadNFS(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(current.Connections) != 2 {
		t.Fatalf("read: %+v", current)
	}
	if _, err := c.ApplyNFS(ctx, []DeclaredClient{
		{Client: "192.0.2.20", SharedDrives: map[string]string{"d-backups": "rw"}},
		{Client: "192.0.2.10", SharedDrives: map[string]string{"d-media": "ro", "d-isolated": "rw"}},
	}); err != nil {
		t.Fatalf("write rejected (CSRF?): %v", err)
	}
	if len(srv.Patches()) != 1 {
		t.Fatalf("expected 1 write, got %d", len(srv.Patches()))
	}
	nfsState := srv.NFS()
	byID := map[string]testnas.NFSSharedDrive{}
	for _, p := range nfsState.Connections[1].SharedDrives {
		byID[p.ID] = p
	}
	if byID["d-media"].Permission != "ro" {
		t.Fatalf("permission not written: %+v", nfsState)
	}
	// The already isolated drive keeps noRootSquash = true (otherwise the NAS would change it).
	if !byID["d-isolated"].NoRootSquash || byID["d-media"].NoRootSquash {
		t.Fatalf("wrong noRootSquash: %+v", byID)
	}
}

func TestParallelCallsSingleSession(t *testing.T) {
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()
	var wg sync.WaitGroup
	errs := make(chan error, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.ListDrives(ctx); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if srv.LoginCount() != 1 {
		t.Fatalf("expected 1 login for 10 parallel calls, got %d", srv.LoginCount())
	}
}

func TestHTTPSRequired(t *testing.T) {
	_, err := New(Config{URL: "http://192.0.2.10", Username: "u", Password: "p"})
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("expected a rejection, got %v", err)
	}
}

func TestNewMissingSettings(t *testing.T) {
	cases := []struct {
		cfg  Config
		want string
	}{
		{Config{}, "missing URL"},
		{Config{URL: "https://192.0.2.10"}, "missing username or password"},
		{Config{URL: "https://192.0.2.10", Username: "u", Password: "p", CAPEM: []byte("not a certificate")}, "unreadable CA certificate"},
	}
	for _, tc := range cases {
		if _, err := New(tc.cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%+v: expected %q, got %v", tc.cfg, tc.want, err)
		}
	}
}

func TestWrongPasswordSingleAttemptEvenInParallel(t *testing.T) {
	srv := testnas.New(t)
	c := newTestClient(t, srv, "wrong-password")
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = c.ListDrives(context.Background())
		}()
	}
	wg.Wait()
	if _, err := c.ReadNFS(context.Background()); err == nil {
		t.Fatal("expected an error")
	}
	if srv.LoginAttempts() != 1 {
		t.Fatalf("expected a single login attempt, got %d", srv.LoginAttempts())
	}
}

func TestNewAuthModesAndTimeoutBounds(t *testing.T) {
	// Mutually exclusive auth modes rejected.
	if _, err := New(Config{URL: "https://192.0.2.10", Username: "u", Password: "p", APIKey: "k"}); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("expected mutually exclusive rejection, got %v", err)
	}
	// Timeout below minimum rejected.
	if _, err := New(Config{URL: "https://192.0.2.10", Username: "u", Password: "p", Timeout: 4 * time.Second}); err == nil || !strings.Contains(err.Error(), "out of range") {
		t.Fatalf("expected timeout < 5s rejection, got %v", err)
	}
	// Timeout above maximum rejected.
	if _, err := New(Config{URL: "https://192.0.2.10", Username: "u", Password: "p", Timeout: 301 * time.Second}); err == nil || !strings.Contains(err.Error(), "out of range") {
		t.Fatalf("expected timeout > 300s rejection, got %v", err)
	}

	// Valid API key client + verify transport security & limits.
	c, err := New(Config{URL: "https://192.0.2.10/", APIKey: "k-test", Timeout: 45 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if c.AuthMode() != AuthModeAPIKey {
		t.Fatalf("expected api_key auth mode, got %q", c.AuthMode())
	}
	if c.http.Jar != nil {
		t.Fatal("API key client must not attach a cookie jar")
	}
	if c.http.Timeout != 45*time.Second {
		t.Fatalf("timeout = %s, want 45s", c.http.Timeout)
	}
	tr, ok := c.http.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", c.http.Transport)
	}
	if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion = %d, want TLS 1.2", tr.TLSClientConfig.MinVersion)
	}
	if tr.Proxy != nil {
		t.Fatal("expected Proxy == nil")
	}
	if tr.TLSHandshakeTimeout != 10*time.Second || tr.ResponseHeaderTimeout != 45*time.Second ||
		tr.MaxIdleConnsPerHost != 10 || tr.IdleConnTimeout != 30*time.Second {
		t.Fatalf("unexpected transport limits: %+v", tr)
	}
}

func TestAPIKeyModeV1RejectedAndV2Supported(t *testing.T) {
	srv := testnas.New(t)
	srv.InjectRawBody("/proxy/drive/api/v2/session-only", http.StatusForbidden,
		`{"type":"single","data":null,"err":{"code":"FORBIDDEN","msg":"invalid auth user ID"}}`)

	c, err := New(Config{URL: srv.URL(), APIKey: testnas.DefaultAPIKey, CAPEM: srv.CAPEM()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Login rejected with KindAuthModeUnsupported.
	if err := c.Login(ctx); !IsKind(err, KindAuthModeUnsupported) {
		t.Fatalf("expected KindAuthModeUnsupported on Login, got %v", err)
	}
	// Session-only v1 routes return KindAuthModeUnsupported without calling the NAS.
	if _, err := c.ListDrives(ctx); !IsKind(err, KindAuthModeUnsupported) {
		t.Fatalf("expected KindAuthModeUnsupported on ListDrives, got %v", err)
	}
	if _, err := c.ReadNFS(ctx); !IsKind(err, KindAuthModeUnsupported) {
		t.Fatalf("expected KindAuthModeUnsupported on ReadNFS, got %v", err)
	}

	// v2 route succeeds with X-API-KEY.
	var info struct {
		Model        string `json:"model"`
		DriveVersion string `json:"driveVersion"`
	}
	if err := c.callV2(ctx, http.MethodGet, "/systems/device-info", nil, &info); err != nil {
		t.Fatalf("v2 GET failed: %v", err)
	}
	if info.Model != "UNAS Pro" || info.DriveVersion != "4.6.4" {
		t.Fatalf("unexpected v2 response: %+v", info)
	}

	// v2 route answering 403 "invalid auth user ID" maps to KindAuthModeUnsupported.
	if err := c.callV2(ctx, http.MethodGet, "/session-only", nil, &info); !IsKind(err, KindAuthModeUnsupported) {
		t.Fatalf("expected KindAuthModeUnsupported for 403 invalid auth user ID, got %v", err)
	}
}

func TestProbeGETSessionAndAPIKey(t *testing.T) {
	srv := testnas.New(t)
	ctx := context.Background()

	// Session mode: ProbeGET logs in, retries on 401, detects non-enveloped vs enveloped JSON.
	sc := newTestClient(t, srv, testnas.DefaultPassword)
	res, err := sc.ProbeGET(ctx, "/proxy/drive/api/v1/drives?includeNFSIsolated=true")
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != http.StatusOK || !res.IsJSON || res.HasEnvelope || len(res.Body) == 0 {
		t.Fatalf("unexpected drives probe result: %+v", res)
	}

	// Force session expiry and verify ProbeGET refreshes once.
	srv.ExpireSession()
	resNFS, err := sc.ProbeGET(ctx, "/proxy/drive/api/v1/services/nfs/advanced-settings")
	if err != nil {
		t.Fatal(err)
	}
	if resNFS.Status != http.StatusOK || !resNFS.IsJSON || !resNFS.HasEnvelope || resNFS.EnvelopeType != "single" {
		t.Fatalf("unexpected nfs probe result: %+v", resNFS)
	}

	// API key mode: ProbeGET sends X-API-KEY and returns 403 error without failing.
	ac, err := New(Config{URL: srv.URL(), APIKey: testnas.DefaultAPIKey, CAPEM: srv.CAPEM()})
	if err != nil {
		t.Fatal(err)
	}
	res403, err := ac.ProbeGET(ctx, "/proxy/drive/api/v1/drives?includeNFSIsolated=true")
	if err != nil {
		t.Fatal(err)
	}
	if res403.Status != http.StatusForbidden || !res403.HasEnvelope || !strings.Contains(res403.EnvelopeErrMsg, "invalid auth user ID") {
		t.Fatalf("unexpected api key 403 probe result: %+v", res403)
	}

	// Invalid path rejected.
	if _, err := ac.ProbeGET(ctx, "https://evil.example/foo"); !IsKind(err, KindUnsupported) {
		t.Fatalf("expected KindUnsupported for full URL probe path, got %v", err)
	}
	if _, err := ac.ProbeGET(ctx, "//evil.example/foo"); !IsKind(err, KindUnsupported) {
		t.Fatalf("expected KindUnsupported for protocol-relative probe path, got %v", err)
	}
}

func TestResponseBodyLimitEnforced(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":"`))
		chunk := make([]byte, 1<<20)
		for i := range chunk {
			chunk[i] = 'a'
		}
		for i := 0; i < 33; i++ {
			_, _ = w.Write(chunk)
		}
		_, _ = w.Write([]byte(`"}`))
	}))
	t.Cleanup(srv.Close)

	c, err := New(Config{URL: srv.URL, APIKey: "k", InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	err = c.callV2(context.Background(), http.MethodGet, "/huge", nil, &out)
	if !IsKind(err, KindContractDrift) || !strings.Contains(err.Error(), "32 MiB") {
		t.Fatalf("expected KindContractDrift for >32MiB response, got %v", err)
	}
}

func TestProbeGETNonJSONAnd404(t *testing.T) {
	srv := testnas.New(t)
	srv.InjectRawBody("/proxy/drive/api/v2/missing", http.StatusNotFound, "<html>not found</html>")

	c, err := New(Config{URL: srv.URL(), APIKey: testnas.DefaultAPIKey, CAPEM: srv.CAPEM()})
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.ProbeGET(context.Background(), "/proxy/drive/api/v2/missing")
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != http.StatusNotFound || res.IsJSON || res.Body != nil || res.RawSize == 0 {
		b, _ := json.Marshal(res)
		t.Fatalf("unexpected non-JSON probe result: %s", b)
	}
}
