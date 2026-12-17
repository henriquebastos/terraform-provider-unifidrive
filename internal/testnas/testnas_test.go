package testnas_test

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func newTLSClient(t *testing.T, caPEM []byte) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to append server CAPEM to cert pool")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Jar: jar,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				MinVersion: tls.VersionTLS12,
			},
		},
	}
}

func loginSession(t *testing.T, c *http.Client, baseURL, user, pass string) (int, string) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"username": user, "password": pass})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Post(baseURL+"/api/auth/login", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /api/auth/login: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("X-CSRF-Token")
}

func TestTLSCertificateVerification(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	if len(srv.CAPEM()) == 0 {
		t.Fatal("expected non-empty CAPEM")
	}

	// Untrusted default client must reject the self-signed test CA.
	untrusted := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}
	if resp, err := untrusted.Get(srv.URL() + "/proxy/drive/api/v2/systems/device-info"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected TLS verification failure without CAPEM")
	}

	// Client configured with CAPEM must connect cleanly without InsecureSkipVerify.
	trusted := newTLSClient(t, srv.CAPEM())
	req, err := http.NewRequest(http.MethodGet, srv.URL()+"/proxy/drive/api/v2/systems/device-info", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-API-KEY", testnas.DefaultAPIKey)
	resp, err := trusted.Do(req)
	if err != nil {
		t.Fatalf("trusted TLS request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
}

func TestSessionLoginAndCSRFRotation(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTLSClient(t, srv.CAPEM())

	// Wrong credentials return 401 and increment attempts but not logins.
	status, _ := loginSession(t, c, srv.URL(), testnas.DefaultUsername, "bad-pass")
	if status != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong password, got %d", status)
	}
	if srv.LoginAttempts() != 1 || srv.LoginCount() != 0 {
		t.Fatalf("attempts=%d logins=%d, want 1/0", srv.LoginAttempts(), srv.LoginCount())
	}

	// Valid login issues TOKEN cookie and initial X-CSRF-Token.
	status, csrf := loginSession(t, c, srv.URL(), testnas.DefaultUsername, testnas.DefaultPassword)
	if status != http.StatusOK || csrf == "" {
		t.Fatalf("login failed: status=%d csrf=%q", status, csrf)
	}
	if srv.LoginAttempts() != 2 || srv.LoginCount() != 1 {
		t.Fatalf("attempts=%d logins=%d, want 2/1", srv.LoginAttempts(), srv.LoginCount())
	}

	// GET rotates CSRF via X-Updated-Csrf-Token.
	resp, err := c.Get(srv.URL() + "/proxy/drive/api/v1/drives?expand=*,groups&includeNFSIsolated=true")
	if err != nil {
		t.Fatal(err)
	}
	updatedCSRF := resp.Header.Get("X-Updated-Csrf-Token")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || updatedCSRF == "" || updatedCSRF == csrf {
		t.Fatalf("expected rotated CSRF token, initial=%q updated=%q status=%d", csrf, updatedCSRF, resp.StatusCode)
	}

	// Write with stale CSRF token must be rejected with 403 ErrCSRF.
	staleReq, err := http.NewRequest(http.MethodPatch, srv.URL()+"/proxy/drive/api/v1/shared/Media", strings.NewReader(`{"name":"Media2"}`))
	if err != nil {
		t.Fatal(err)
	}
	staleReq.Header.Set("Content-Type", "application/json")
	staleReq.Header.Set("X-CSRF-Token", csrf)
	staleResp, err := c.Do(staleReq)
	if err != nil {
		t.Fatal(err)
	}
	staleBody, _ := io.ReadAll(staleResp.Body)
	_ = staleResp.Body.Close()
	if staleResp.StatusCode != http.StatusForbidden || !strings.Contains(string(staleBody), "ErrCSRF") {
		t.Fatalf("expected 403 ErrCSRF, got %d %s", staleResp.StatusCode, staleBody)
	}

	// Write with updated CSRF token succeeds and rotates CSRF again.
	okReq, err := http.NewRequest(http.MethodPatch, srv.URL()+"/proxy/drive/api/v1/shared/Media", strings.NewReader(`{"name":"Media2"}`))
	if err != nil {
		t.Fatal(err)
	}
	okReq.Header.Set("Content-Type", "application/json")
	okReq.Header.Set("X-CSRF-Token", updatedCSRF)
	okResp, err := c.Do(okReq)
	if err != nil {
		t.Fatal(err)
	}
	nextCSRF := okResp.Header.Get("X-Updated-Csrf-Token")
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK || nextCSRF == "" || nextCSRF == updatedCSRF {
		t.Fatalf("expected 200 and next CSRF rotation, got status=%d next=%q", okResp.StatusCode, nextCSRF)
	}
	if got := srv.Renames(); len(got) != 1 || got[0] != "Media->Media2" {
		t.Fatalf("renames=%v, want [Media->Media2]", got)
	}
}

func TestAPIKeyVsSessionAuth(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTLSClient(t, srv.CAPEM())

	doAPIKey := func(key, path string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, srv.URL()+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if key != "" {
			req.Header.Set("X-API-KEY", key)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	// Invalid API key -> 401.
	if status, _ := doAPIKey("wrong-key", "/proxy/drive/api/v2/systems/device-info"); status != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong API key, got %d", status)
	}

	// Valid API key -> 200 on v2, blacklist, UniFi users v2, and /api/system endpoints.
	status, body := doAPIKey(testnas.DefaultAPIKey, "/proxy/drive/api/v2/systems/device-info")
	if status != http.StatusOK || !strings.Contains(body, `"UNASPRO"`) || !strings.Contains(body, `"UNAS Pro"`) || !strings.Contains(body, `"6.0.20"`) || !strings.Contains(body, `"4.6.4"`) {
		t.Fatalf("unexpected v2 device-info response: %d %s", status, body)
	}
	status, body = doAPIKey(testnas.DefaultAPIKey, "/proxy/drive/api/v2/storage")
	if status != http.StatusOK || !strings.Contains(body, `"raid5"`) || !strings.Contains(body, `"raid1"`) || !strings.Contains(body, `"pool-1"`) {
		t.Fatalf("unexpected v2 storage response: %d %s", status, body)
	}
	status, body = doAPIKey(testnas.DefaultAPIKey, "/proxy/drive/api/v1/blacklist")
	if status != http.StatusOK || !strings.Contains(body, `"personal-drive"`) {
		t.Fatalf("unexpected v1/blacklist response under api_key: %d %s", status, body)
	}
	status, body = doAPIKey(testnas.DefaultAPIKey, "/proxy/users/api/v2/users")
	if status != http.StatusOK || !strings.Contains(body, `"SUCCESS"`) {
		t.Fatalf("unexpected users v2 response under api_key: %d %s", status, body)
	}
	status, body = doAPIKey(testnas.DefaultAPIKey, "/proxy/users/api/v2/user_groups")
	if status != http.StatusOK || !strings.Contains(body, `"SUCCESS"`) {
		t.Fatalf("unexpected user_groups v2 response under api_key: %d %s", status, body)
	}
	status, body = doAPIKey(testnas.DefaultAPIKey, "/api/system")
	if status != http.StatusOK || !strings.Contains(body, `"UNASPRO"`) {
		t.Fatalf("unexpected /api/system response under api_key: %d %s", status, body)
	}

	// Valid API key -> 403 invalid auth user ID on v1 routes.
	status, body = doAPIKey(testnas.DefaultAPIKey, "/proxy/drive/api/v1/drives?expand=*,groups&includeNFSIsolated=true")
	if status != http.StatusForbidden || !strings.Contains(body, `"FORBIDDEN"`) || !strings.Contains(body, `"invalid auth user ID"`) {
		t.Fatalf("expected 403 invalid auth user ID on v1/drives, got %d %s", status, body)
	}
	status, body = doAPIKey(testnas.DefaultAPIKey, "/proxy/drive/api/v1/services/nfs/advanced-settings")
	if status != http.StatusForbidden || !strings.Contains(body, `"invalid auth user ID"`) {
		t.Fatalf("expected 403 on v1/nfs, got %d %s", status, body)
	}

	// Optional 500 mode on /v1/drives mirrors real UNAS behavior.
	srv.SetAPIKeyV1Drives500(true)
	status, _ = doAPIKey(testnas.DefaultAPIKey, "/proxy/drive/api/v1/drives?expand=*,groups&includeNFSIsolated=true")
	if status != http.StatusInternalServerError {
		t.Fatalf("expected 500 on v1/drives in 500 mode, got %d", status)
	}
	status, _ = doAPIKey(testnas.DefaultAPIKey, "/proxy/drive/api/v1/services/nfs/advanced-settings")
	if status != http.StatusForbidden {
		t.Fatalf("expected 403 on other v1 routes in 500 mode, got %d", status)
	}

	// Session auth works on both v1 and v2.
	status, _ = loginSession(t, c, srv.URL(), testnas.DefaultUsername, testnas.DefaultPassword)
	if status != http.StatusOK {
		t.Fatalf("login failed: %d", status)
	}
	for _, path := range []string{
		"/proxy/drive/api/v1/drives?expand=*,groups&includeNFSIsolated=true",
		"/proxy/drive/api/v1/services/nfs/advanced-settings",
		"/proxy/drive/api/v2/systems/device-info",
		"/proxy/drive/api/v2/storage",
	} {
		resp, err := c.Get(srv.URL() + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("session GET %s: expected 200, got %d", path, resp.StatusCode)
		}
	}
}

func TestStrictValidationAllowListsAndIsolation(t *testing.T) {
	t.Parallel()
	// Disable strict t.Errorf so we can intentionally send bad payloads and assert Violations().
	srv := testnas.New(t, testnas.WithStrictValidation(false))
	c := newTLSClient(t, srv.CAPEM())
	status, csrf := loginSession(t, c, srv.URL(), testnas.DefaultUsername, testnas.DefaultPassword)
	if status != http.StatusOK {
		t.Fatalf("login failed: %d", status)
	}

	send := func(method, path, payload string) int {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL()+path, strings.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", csrf)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if next := resp.Header.Get("X-Updated-Csrf-Token"); next != "" {
			csrf = next
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// Unknown field in POST /shared rejected.
	if got := send(http.MethodPost, "/proxy/drive/api/v1/shared", `{"name":"ok","unexpectedField":true}`); got != http.StatusBadRequest {
		t.Fatalf("expected 400 for extra POST /shared field, got %d", got)
	}
	// Unknown field in PATCH /services/nfs/advanced-settings rejected.
	if got := send(http.MethodPatch, "/proxy/drive/api/v1/services/nfs/advanced-settings", `{"connections":[],"domainName":"x"}`); got != http.StatusBadRequest {
		t.Fatalf("expected 400 for extra PATCH /nfs field, got %d", got)
	}
	// Forged noRootSquash=true on non-isolated drive rejected.
	if got := send(http.MethodPatch, "/proxy/drive/api/v1/services/nfs/advanced-settings",
		`{"connections":[{"client":"192.0.2.20","async":false,"sharedDrives":[{"id":"d-backups","permission":"rw","noRootSquash":true}]}]}`); got != http.StatusBadRequest {
		t.Fatalf("expected 400 for forged noRootSquash=true, got %d", got)
	}
	if len(srv.Violations()) != 3 {
		t.Fatalf("expected 3 recorded violations, got %v", srv.Violations())
	}
}

func TestFaultInjectionHooks(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTLSClient(t, srv.CAPEM())
	status, _ := loginSession(t, c, srv.URL(), testnas.DefaultUsername, testnas.DefaultPassword)
	if status != http.StatusOK {
		t.Fatalf("login failed: %d", status)
	}

	// 1. ExpireSession causes next request to return 401 once.
	srv.ExpireSession()
	resp, err := c.Get(srv.URL() + "/proxy/drive/api/v1/drives?includeNFSIsolated=true")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after ExpireSession, got %d", resp.StatusCode)
	}
	// Re-login succeeds cleanly.
	status, csrf := loginSession(t, c, srv.URL(), testnas.DefaultUsername, testnas.DefaultPassword)
	if status != http.StatusOK {
		t.Fatalf("re-login failed: %d", status)
	}

	// 2. DropDrive + ReplaceDriveID + MutateDrive + MutateNFS.
	if !srv.DropDrive("d-docs") {
		t.Fatal("expected DropDrive(d-docs) to return true")
	}
	if srv.DropDrive("d-does-not-exist") {
		t.Fatal("expected DropDrive(missing) to return false")
	}
	if !srv.ReplaceDriveID("d-media", "d-media-v2") {
		t.Fatal("expected ReplaceDriveID to return true")
	}
	if !srv.MutateDrive("d-backups", func(d *testnas.Drive) { d.Quota = 999 }) {
		t.Fatal("expected MutateDrive to return true")
	}
	srv.MutateNFS(func(n *testnas.NFSSettings) {
		n.Connections[0].Async = true
	})

	drives := srv.Drives()
	foundReplaced := false
	foundMutated := false
	for _, d := range drives {
		if d.ID == "d-docs" {
			t.Fatal("d-docs should have been dropped")
		}
		if d.ID == "d-media-v2" && d.Name == "Media" {
			foundReplaced = true
		}
		if d.ID == "d-backups" && d.Quota == 999 {
			foundMutated = true
		}
	}
	if !foundReplaced || !foundMutated {
		t.Fatalf("mutations not reflected: drives=%+v", drives)
	}
	if !srv.NFS().Connections[0].Async {
		t.Fatal("expected MutateNFS change to persist")
	}

	// 3. FailNextCreateAfterWrite(502): drive IS created on NAS, HTTP returns 502.
	srv.FailNextCreateAfterWrite(http.StatusBadGateway)
	createReq, err := http.NewRequest(http.MethodPost, srv.URL()+"/proxy/drive/api/v1/shared",
		strings.NewReader(`{"name":"ambiguous1","storagePoolId":"pool-1","quota":-1,"members":[],"groups":[],"security":"none","sambaRecycleEnabled":false,"isDuplicate":false}`))
	if err != nil {
		t.Fatal(err)
	}
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("X-CSRF-Token", csrf)
	createResp, err := c.Do(createReq)
	if err != nil {
		t.Fatal(err)
	}
	if next := createResp.Header.Get("X-Updated-Csrf-Token"); next != "" {
		csrf = next
	}
	_ = createResp.Body.Close()
	if createResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 after FailNextCreateAfterWrite, got %d", createResp.StatusCode)
	}
	createdOnNAS := false
	for _, d := range srv.Drives() {
		if d.Name == "ambiguous1" {
			createdOnNAS = true
		}
	}
	if !createdOnNAS {
		t.Fatal("drive should exist on NAS after FailNextCreateAfterWrite")
	}

	// 4. FailNextCreateAfterWrite(0): drive IS created on NAS, TCP connection dropped.
	srv.FailNextCreateAfterWrite(0)
	dropReq, err := http.NewRequest(http.MethodPost, srv.URL()+"/proxy/drive/api/v1/shared",
		strings.NewReader(`{"name":"ambiguous2","storagePoolId":"pool-1","quota":-1,"members":[],"groups":[],"security":"none","sambaRecycleEnabled":false,"isDuplicate":false}`))
	if err != nil {
		t.Fatal(err)
	}
	dropReq.Header.Set("Content-Type", "application/json")
	dropReq.Header.Set("X-CSRF-Token", csrf)
	if dropResp, dropErr := c.Do(dropReq); dropErr == nil {
		_ = dropResp.Body.Close()
		t.Fatalf("expected transport EOF/reset error, got HTTP %d", dropResp.StatusCode)
	}
	created2 := false
	for _, d := range srv.Drives() {
		if d.Name == "ambiguous2" {
			created2 = true
		}
	}
	if !created2 {
		t.Fatal("ambiguous2 should exist on NAS after hijacked post-write disconnect")
	}

	// 5. InjectRawBody and InjectStatus + ClearPathFault.
	srv.InjectRawBody("/proxy/drive/api/v1/drives", http.StatusOK, `{"unexpected":"drift"}`)
	resp, err = c.Get(srv.URL() + "/proxy/drive/api/v1/drives?includeNFSIsolated=true")
	if err != nil {
		t.Fatal(err)
	}
	rawBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(rawBody) != `{"unexpected":"drift"}` {
		t.Fatalf("unexpected InjectRawBody response: %d %s", resp.StatusCode, rawBody)
	}

	srv.InjectStatus("/proxy/drive/api/v1/services/nfs/advanced-settings", http.StatusServiceUnavailable)
	resp, err = c.Get(srv.URL() + "/proxy/drive/api/v1/services/nfs/advanced-settings")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 from InjectStatus, got %d", resp.StatusCode)
	}

	srv.ClearFaults()
	resp, err = c.Get(srv.URL() + "/proxy/drive/api/v1/services/nfs/advanced-settings")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after ClearFaults, got %d", resp.StatusCode)
	}
}

func TestConcurrentAccessRaceSafe(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTLSClient(t, srv.CAPEM())
	status, _ := loginSession(t, c, srv.URL(), testnas.DefaultUsername, testnas.DefaultPassword)
	if status != http.StatusOK {
		t.Fatalf("login failed: %d", status)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := c.Get(srv.URL() + "/proxy/drive/api/v1/drives?includeNFSIsolated=true")
			if err != nil {
				t.Errorf("GET drives: %v", err)
				return
			}
			_ = resp.Body.Close()
			_ = srv.Drives()
			_ = srv.NFS()
			_ = srv.Requests()
		}()
	}
	wg.Wait()
}

func TestOptionsAndStateInspectionHelpers(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t,
		testnas.WithCredentials("admin", "secret123"),
		testnas.WithAPIKey("custom-key"),
		testnas.WithAPIKeyV1Drives500(true),
		testnas.WithDrives([]testnas.Drive{
			{ID: "d-1", Name: "My Share", Type: "shared", Status: "active", NFSIsolated: testnas.BoolPtr(false), StoragePoolID: "p-1"},
			{ID: "d-2", Name: "Iso", Type: "shared", Status: "active", NFSIsolated: testnas.BoolPtr(true), StoragePoolID: "p-1"},
		}),
		testnas.WithNFS(testnas.NFSSettings{
			Connections: []testnas.NFSConnection{
				{Client: "192.0.2.50", SharedDrives: []testnas.NFSSharedDrive{{ID: "d-2", Permission: "rw", NoRootSquash: true}}},
			},
		}),
		testnas.WithDeviceInfo(testnas.DeviceInfo{Model: "UNASPRO", Name: "UNAS Pro Custom", FirmwareVersion: "6.0.20", Version: "4.6.4"}),
		testnas.WithStorageOverview(testnas.StorageOverview{Pools: []testnas.StoragePool{{ID: "p-1", Number: 1, Status: "fullyOperational"}}}),
	)

	c := newTLSClient(t, srv.CAPEM())
	status, csrf := loginSession(t, c, srv.URL(), "admin", "secret123")
	if status != http.StatusOK {
		t.Fatalf("custom credential login failed: %d", status)
	}

	// Valid POST /shared + reject_400 sentinel.
	doJSON := func(method, path, body string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL()+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", csrf)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if next := resp.Header.Get("X-Updated-Csrf-Token"); next != "" {
			csrf = next
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(b)
	}

	if code, body := doJSON(http.MethodPost, "/proxy/drive/api/v1/shared", `{"name":"reject_400"}`); code != http.StatusBadRequest || !strings.Contains(body, "invalid shared drive name") {
		t.Fatalf("expected 400 sentinel, got %d %s", code, body)
	}
	if code, body := doJSON(http.MethodPost, "/proxy/drive/api/v1/shared", `{"name":"models","storagePoolId":"p-1","quota":-1,"members":[],"groups":[],"security":"none","sambaRecycleEnabled":false,"isDuplicate":false}`); code != http.StatusOK {
		t.Fatalf("expected 200 create, got %d %s", code, body)
	}
	if got := srv.CreatedNames(); len(got) != 1 || got[0] != "models" {
		t.Fatalf("CreatedNames=%v", got)
	}
	if got := srv.Creates(); len(got) != 1 || got[0]["name"] != "models" {
		t.Fatalf("Creates=%v", got)
	}

	// Escaped rename with space.
	if code, body := doJSON(http.MethodPatch, "/proxy/drive/api/v1/shared/My%20Share", `{"name":"MyShare"}`); code != http.StatusOK {
		t.Fatalf("expected 200 rename, got %d %s", code, body)
	}
	// Valid NFS PATCH preserving isolation on d-2.
	if code, body := doJSON(http.MethodPatch, "/proxy/drive/api/v1/services/nfs/advanced-settings",
		`{"connections":[{"client":"192.0.2.50","async":true,"sharedDrives":[{"id":"d-2","permission":"ro","noRootSquash":true}]}]}`); code != http.StatusOK {
		t.Fatalf("expected 200 NFS patch, got %d %s", code, body)
	}
	if len(srv.Patches()) != 1 || len(srv.RawPatches()) != 1 {
		t.Fatalf("patches=%d rawPatches=%d", len(srv.Patches()), len(srv.RawPatches()))
	}

	// Unknown write recorded in OtherWrites.
	if code, _ := doJSON(http.MethodDelete, "/proxy/drive/api/v1/shared/models", `{}`); code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown route, got %d", code)
	}
	if got := srv.OtherWrites(); len(got) != 1 || got[0] != "DELETE /shared/models" {
		t.Fatalf("OtherWrites=%v", got)
	}

	// Short path fault injection + ClearPathFault.
	srv.InjectRawBody("/drives", http.StatusOK, `{"drives":[]}`)
	resp, err := c.Get(srv.URL() + "/proxy/drive/api/v1/drives?includeNFSIsolated=true")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(b) != `{"drives":[]}` {
		t.Fatalf("expected injected short-path drives body, got %s", b)
	}
	srv.ClearPathFault("/drives")

	// Setters + idempotent Close.
	srv.SetPassword("newpass")
	srv.SetAPIKey("newkey")
	srv.SetStrictValidation(false)
	srv.SetDrives(testnas.DefaultDrives())
	srv.SetNFS(testnas.DefaultNFSSettings())
	if len(srv.Drives()) != 5 || len(srv.NFS().Connections) != 2 {
		t.Fatalf("unexpected state after SetDrives/SetNFS")
	}
	srv.Close()
	srv.Close()
}

func TestCreateRenameRecreateUniqueDriveIDs(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTLSClient(t, srv.CAPEM())
	status, csrf := loginSession(t, c, srv.URL(), testnas.DefaultUsername, testnas.DefaultPassword)
	if status != http.StatusOK {
		t.Fatalf("login failed: %d", status)
	}

	doJSON := func(method, path, body string) int {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL()+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", csrf)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if next := resp.Header.Get("X-Updated-Csrf-Token"); next != "" {
			csrf = next
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// 1. Create "alpha".
	if code := doJSON(http.MethodPost, "/proxy/drive/api/v1/shared", `{"name":"alpha","storagePoolId":"pool-1","quota":-1,"members":[],"groups":[],"security":"none","sambaRecycleEnabled":false,"isDuplicate":false}`); code != http.StatusOK {
		t.Fatalf("create alpha failed: %d", code)
	}
	var firstID string
	for _, d := range srv.Drives() {
		if d.Name == "alpha" {
			firstID = d.ID
		}
	}
	if firstID == "" {
		t.Fatal("alpha not found after create")
	}

	// 2. Rename "alpha" -> "beta".
	if code := doJSON(http.MethodPatch, "/proxy/drive/api/v1/shared/alpha", `{"name":"beta"}`); code != http.StatusOK {
		t.Fatalf("rename alpha->beta failed: %d", code)
	}

	// 3. Create "alpha" again — must allocate a new unique ID without colliding with firstID.
	if code := doJSON(http.MethodPost, "/proxy/drive/api/v1/shared", `{"name":"alpha","storagePoolId":"pool-1","quota":-1,"members":[],"groups":[],"security":"none","sambaRecycleEnabled":false,"isDuplicate":false}`); code != http.StatusOK {
		t.Fatalf("recreate alpha failed: %d", code)
	}

	var betaID, secondAlphaID string
	seenIDs := map[string]bool{}
	for _, d := range srv.Drives() {
		if seenIDs[d.ID] {
			t.Fatalf("duplicate drive ID %q found in %+v", d.ID, srv.Drives())
		}
		seenIDs[d.ID] = true
		switch d.Name {
		case "beta":
			betaID = d.ID
		case "alpha":
			secondAlphaID = d.ID
		}
	}
	if betaID != firstID {
		t.Fatalf("renamed drive ID changed: got %q, want %q", betaID, firstID)
	}
	if secondAlphaID == "" || secondAlphaID == firstID {
		t.Fatalf("expected new unique ID for recreated alpha, got first=%q second=%q", firstID, secondAlphaID)
	}
}

func TestRenameSinglePathDecodeSpacesAndLiteralPercent20(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t, testnas.WithDrives([]testnas.Drive{
		{ID: "d-space", Name: "My Docs", Type: "shared", Status: "active", NFSIsolated: testnas.BoolPtr(false)},
		{ID: "d-pct20", Name: "My%20Docs", Type: "shared", Status: "active", NFSIsolated: testnas.BoolPtr(false)},
	}))
	c := newTLSClient(t, srv.CAPEM())
	status, csrf := loginSession(t, c, srv.URL(), testnas.DefaultUsername, testnas.DefaultPassword)
	if status != http.StatusOK {
		t.Fatalf("login failed: %d", status)
	}

	patchRename := func(escapedName, newName string) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodPatch, srv.URL()+"/proxy/drive/api/v1/shared/"+escapedName, strings.NewReader(`{"name":"`+newName+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", csrf)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if next := resp.Header.Get("X-Updated-Csrf-Token"); next != "" {
			csrf = next
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// Single decode: %2520 -> literal %20, targeting ONLY d-pct20.
	if code := patchRename("My%2520Docs", "LiteralRenamed"); code != http.StatusOK {
		t.Fatalf("rename literal %%20 drive failed: %d", code)
	}
	for _, d := range srv.Drives() {
		if d.ID == "d-space" && d.Name != "My Docs" {
			t.Fatalf("space drive was unexpectedly modified: %+v", d)
		}
		if d.ID == "d-pct20" && d.Name != "LiteralRenamed" {
			t.Fatalf("literal %%20 drive was not renamed: %+v", d)
		}
	}

	// Single decode: %20 -> space, targeting ONLY d-space.
	if code := patchRename("My%20Docs", "SpaceRenamed"); code != http.StatusOK {
		t.Fatalf("rename space drive failed: %d", code)
	}
	for _, d := range srv.Drives() {
		if d.ID == "d-space" && d.Name != "SpaceRenamed" {
			t.Fatalf("space drive was not renamed: %+v", d)
		}
	}
}

func TestLoginFaultCountsAttemptAndMethodSpecificFaults(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTLSClient(t, srv.CAPEM())

	// Login fault must still increment LoginAttempts.
	srv.InjectStatus("/api/auth/login", http.StatusServiceUnavailable)
	status, _ := loginSession(t, c, srv.URL(), testnas.DefaultUsername, testnas.DefaultPassword)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on faulted login, got %d", status)
	}
	if srv.LoginAttempts() != 1 || srv.LoginCount() != 0 {
		t.Fatalf("attempts=%d logins=%d, want 1/0", srv.LoginAttempts(), srv.LoginCount())
	}

	srv.ClearPathFault("/api/auth/login")
	status, csrf := loginSession(t, c, srv.URL(), testnas.DefaultUsername, testnas.DefaultPassword)
	if status != http.StatusOK {
		t.Fatalf("login after ClearPathFault failed: %d", status)
	}
	if srv.LoginAttempts() != 2 || srv.LoginCount() != 1 {
		t.Fatalf("attempts=%d logins=%d, want 2/1", srv.LoginAttempts(), srv.LoginCount())
	}

	// Method-specific GET fault does not swallow PATCH requests on the same path.
	srv.InjectMethodRawBody(http.MethodGet, "/proxy/drive/api/v1/services/nfs/advanced-settings", http.StatusOK, `{"broken":true}`)
	resp, err := c.Get(srv.URL() + "/proxy/drive/api/v1/services/nfs/advanced-settings")
	if err != nil {
		t.Fatal(err)
	}
	if next := resp.Header.Get("X-Updated-Csrf-Token"); next != "" {
		csrf = next
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != `{"broken":true}` {
		t.Fatalf("expected GET fault body, got %s", body)
	}

	patchReq, err := http.NewRequest(http.MethodPatch, srv.URL()+"/proxy/drive/api/v1/services/nfs/advanced-settings",
		strings.NewReader(`{"connections":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	patchReq.Header.Set("Content-Type", "application/json")
	patchReq.Header.Set("X-CSRF-Token", csrf)
	patchResp, err := c.Do(patchReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = patchResp.Body.Close()
	if patchResp.StatusCode != http.StatusOK || len(srv.Patches()) != 1 {
		t.Fatalf("expected PATCH to bypass GET-only fault, status=%d patches=%d", patchResp.StatusCode, len(srv.Patches()))
	}
}

func TestFailLoginWithMFAAndSeededDriveIDCounter(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t, testnas.WithDrives([]testnas.Drive{
		{ID: "d-new-1", Name: "Existing", Type: "shared", Status: "active", NFSIsolated: testnas.BoolPtr(false), StoragePoolID: "pool-1"},
	}))
	c := newTLSClient(t, srv.CAPEM())

	srv.FailLoginWithMFA()
	status, _ := loginSession(t, c, srv.URL(), testnas.DefaultUsername, testnas.DefaultPassword)
	if status != 499 {
		t.Fatalf("expected HTTP 499 on FailLoginWithMFA, got %d", status)
	}

	srv.ClearFaults()
	srv.FailLoginWithRateLimit()
	status, _ = loginSession(t, c, srv.URL(), testnas.DefaultUsername, testnas.DefaultPassword)
	if status != http.StatusTooManyRequests {
		t.Fatalf("expected HTTP 429 on FailLoginWithRateLimit, got %d", status)
	}

	srv.ClearFaults()
	status, csrf := loginSession(t, c, srv.URL(), testnas.DefaultUsername, testnas.DefaultPassword)
	if status != http.StatusOK {
		t.Fatalf("expected login success after ClearFaults, got %d", status)
	}

	// Creating a drive must skip pre-seeded ID "d-new-1" and allocate "d-new-2".
	req, err := http.NewRequest(http.MethodPost, srv.URL()+"/proxy/drive/api/v1/shared",
		strings.NewReader(`{"name":"fresh","storagePoolId":"pool-1","quota":-1,"members":[],"groups":[],"security":"none","sambaRecycleEnabled":false,"isDuplicate":false}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrf)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create failed: %d", resp.StatusCode)
	}
	var gotID string
	for _, d := range srv.Drives() {
		if d.Name == "fresh" {
			gotID = d.ID
		}
	}
	if gotID != "d-new-2" {
		t.Fatalf("expected counter to skip seeded d-new-1 and allocate d-new-2, got %q", gotID)
	}

	// Dropping a seeded ID ("d-new-1") or SetDrives ID ("d-new-3") must NEVER
	// cause create to reissue that ID.
	srv2 := testnas.New(t, testnas.WithDrives([]testnas.Drive{
		{ID: "d-new-1", Name: "SeededOne", Type: "shared", Status: "active", NFSIsolated: testnas.BoolPtr(false), StoragePoolID: "pool-1"},
	}))
	if !srv2.DropDrive("d-new-1") {
		t.Fatal("expected DropDrive(d-new-1) to succeed")
	}
	c2 := newTLSClient(t, srv2.CAPEM())
	status, csrf2 := loginSession(t, c2, srv2.URL(), testnas.DefaultUsername, testnas.DefaultPassword)
	if status != http.StatusOK {
		t.Fatalf("srv2 login failed: %d", status)
	}
	createOnSrv2 := func(name string) string {
		t.Helper()
		r, err := http.NewRequest(http.MethodPost, srv2.URL()+"/proxy/drive/api/v1/shared",
			strings.NewReader(`{"name":"`+name+`","storagePoolId":"pool-1","quota":-1,"members":[],"groups":[],"security":"none","sambaRecycleEnabled":false,"isDuplicate":false}`))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", csrf2)
		rp, err := c2.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		if next := rp.Header.Get("X-Updated-Csrf-Token"); next != "" {
			csrf2 = next
		}
		_ = rp.Body.Close()
		if rp.StatusCode != http.StatusOK {
			t.Fatalf("create %s failed: %d", name, rp.StatusCode)
		}
		for _, d := range srv2.Drives() {
			if d.Name == name {
				return d.ID
			}
		}
		t.Fatalf("created drive %s not found", name)
		return ""
	}
	if id := createOnSrv2("after_drop_one"); id != "d-new-2" {
		t.Fatalf("expected d-new-2 after dropping seeded d-new-1, got %q", id)
	}
	srv2.SetDrives([]testnas.Drive{
		{ID: "d-new-3", Name: "SeededThree", Type: "shared", Status: "active", NFSIsolated: testnas.BoolPtr(false), StoragePoolID: "pool-1"},
	})
	if !srv2.DropDrive("d-new-3") {
		t.Fatal("expected DropDrive(d-new-3) to succeed")
	}
	if id := createOnSrv2("after_drop_three"); id != "d-new-4" {
		t.Fatalf("expected d-new-4 after dropping SetDrives d-new-3, got %q", id)
	}
}

func TestPostConstructionConfigDeepCloneIsolation(t *testing.T) {
	t.Parallel()
	usbMap := map[string]any{"port": "usb1"}
	expMap := map[string]any{"unit": "exp1"}
	cacheElem := map[string]any{"slot": "nvme0"}
	estMap := map[string]any{"seconds": 10}

	devInfo := testnas.DefaultDeviceInfo()
	devInfo.USBs = usbMap
	storage := testnas.DefaultStorageOverview()
	storage.Expansions = expMap
	storage.CacheSlots = []any{cacheElem}
	storage.Pools[0].DataScrubbing.Estimate = estMap

	srv := testnas.New(t,
		testnas.WithDeviceInfo(devInfo),
		testnas.WithStorageOverview(storage),
	)
	c := newTLSClient(t, srv.CAPEM())

	// Mutate caller's original maps concurrently while HTTP GETs encode server state.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			usbMap["port"] = fmt.Sprintf("mutated-%d", i)
			expMap["unit"] = fmt.Sprintf("mutated-%d", i)
			cacheElem["slot"] = fmt.Sprintf("mutated-%d", i)
			estMap["seconds"] = i + 100
		}
	}()
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, p := range []string{"/proxy/drive/api/v2/systems/device-info", "/proxy/drive/api/v2/storage"} {
				req, err := http.NewRequest(http.MethodGet, srv.URL()+p, nil)
				if err != nil {
					t.Errorf("request %s: %v", p, err)
					return
				}
				req.Header.Set("X-API-KEY", testnas.DefaultAPIKey)
				resp, err := c.Do(req)
				if err != nil {
					t.Errorf("GET %s: %v", p, err)
					return
				}
				b, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if strings.Contains(string(b), "mutated-") {
					t.Errorf("post-construction caller mutation leaked into %s: %s", p, b)
				}
			}
		}()
	}
	wg.Wait()
}

func TestUsersV2EnvelopeMatchesGoldenFixture(t *testing.T) {
	t.Parallel()
	goldenPath := filepath.Join("..", "..", "testdata", "fixtures", "unas-pro-6.0.20-drive-4.6.4", "api-key", "fixtures", "v2_unifi_users.json")
	goldenRaw, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read golden fixture: %v", err)
	}
	var golden map[string]any
	if err := json.Unmarshal(goldenRaw, &golden); err != nil {
		t.Fatalf("unmarshal golden fixture: %v", err)
	}

	srv := testnas.New(t)
	c := newTLSClient(t, srv.CAPEM())
	req, err := http.NewRequest(http.MethodGet, srv.URL()+"/proxy/users/api/v2/users", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-API-KEY", testnas.DefaultAPIKey)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	simRaw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var sim map[string]any
	if err := json.Unmarshal(simRaw, &sim); err != nil {
		t.Fatalf("unmarshal simulated response: %v", err)
	}

	if len(sim) != len(golden) {
		t.Fatalf("simulated envelope keys (%d) != golden envelope keys (%d): sim=%v golden=%v", len(sim), len(golden), sim, golden)
	}
	for k, gv := range golden {
		sv, ok := sim[k]
		if !ok {
			t.Fatalf("simulated /proxy/users/api/v2/users missing golden envelope key %q", k)
		}
		if fmt.Sprintf("%T", sv) != fmt.Sprintf("%T", gv) {
			t.Fatalf("envelope key %q type mismatch: sim=%T (%v), golden=%T (%v)", k, sv, sv, gv, gv)
		}
	}
}

func TestDrive464RoutesSnapshotPruneAndDeleteWipe(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	srv.MutateDrive("d-media", func(d *testnas.Drive) {
		d.Snapshot = &testnas.DriveSnapshotConfig{
			SettingID: "set-1",
			Enabled:   true,
			MaxCount:  10,
			Records: []testnas.SnapshotRecord{
				{ID: "s1", Locked: false},
				{ID: "s2", Locked: true},
				{ID: "s3", Locked: false},
				{ID: "s4", Locked: false},
			},
		}
	})

	c := newTLSClient(t, srv.CAPEM())
	loginStatus, csrf := loginSession(t, c, srv.URL(), testnas.DefaultUsername, testnas.DefaultPassword)
	if loginStatus != http.StatusOK || csrf == "" {
		t.Fatalf("login failed: status=%d csrf=%q", loginStatus, csrf)
	}

	doSession := func(method, path, body string, extraHeaders map[string]string) (int, string) {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, srv.URL()+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if method != http.MethodGet {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if upd := resp.Header.Get("X-Updated-Csrf-Token"); upd != "" {
			csrf = upd
		}
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	// API key must be rejected on session-only v2 routes (/v2/drives, /v2/acl/settings).
	for _, p := range []string{"/proxy/drive/api/v2/drives", "/proxy/drive/api/v2/acl/settings"} {
		req, _ := http.NewRequest(http.MethodGet, srv.URL()+p, nil)
		req.Header.Set("X-API-KEY", testnas.DefaultAPIKey)
		resp, err := newTLSClient(t, srv.CAPEM()).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for API key on %s, got %d", p, resp.StatusCode)
		}
	}

	// GET /v2/drives, /v2/drives/d-media, /v1/shared, /v1/systems/info, /v2/acl/settings.
	for _, p := range []string{
		"/proxy/drive/api/v2/drives",
		"/proxy/drive/api/v2/drives/d-media",
		"/proxy/drive/api/v1/shared",
		"/proxy/drive/api/v1/systems/info",
		"/proxy/drive/api/v1/systems/snapshot",
		"/proxy/drive/api/v1/snapshots/shared/Media",
		"/proxy/drive/api/v1/services/smb/settings",
		"/proxy/drive/api/v1/services/smb/advanced-settings",
		"/proxy/drive/api/v1/services/time-machine/settings",
		"/proxy/drive/api/v1/services/nfs/settings",
		"/proxy/drive/api/v1/file-sharing/info",
		"/proxy/drive/api/v1/file-sharing/settings",
		"/proxy/drive/api/v1/file-sharing/links",
		"/proxy/drive/api/v2/acl/settings",
	} {
		if st, body := doSession(http.MethodGet, p, "", nil); st != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", p, st, body)
		}
	}

	// PUT /v1/snapshot-settings/shared/Media with maxSnapshots=2 prunes oldest UNLOCKED snapshots (s1, s3), preserving locked s2 and newest s4.
	if st, body := doSession(http.MethodPut, "/proxy/drive/api/v1/snapshot-settings/shared/Media",
		`{"name":"Media","enabled":true,"maxSnapshots":2,"schedule":{"enable":false,"weekdays":"","monthdays":"","firstRunTime":"","lastRunTime":"","interval":0}}`, nil); st != http.StatusOK {
		t.Fatalf("PUT snapshot-settings = %d: %s", st, body)
	}
	_, listAfterPut := doSession(http.MethodGet, "/proxy/drive/api/v1/snapshots/shared/Media", "", nil)
	if !strings.Contains(listAfterPut, `"s2"`) || !strings.Contains(listAfterPut, `"s4"`) || strings.Contains(listAfterPut, `"s1"`) {
		t.Fatalf("expected locked s2 and newest s4 preserved after prune, got %s", listAfterPut)
	}

	// DELETE /v1/snapshot-settings/shared/Media wipes ALL snapshots including locked s2!
	if st, body := doSession(http.MethodDelete, "/proxy/drive/api/v1/snapshot-settings/shared/Media", "", nil); st != http.StatusOK {
		t.Fatalf("DELETE snapshot-settings = %d: %s", st, body)
	}
	_, listAfterDel := doSession(http.MethodGet, "/proxy/drive/api/v1/snapshots/shared/Media", "", nil)
	if strings.Contains(listAfterDel, `"s2"`) || strings.Contains(listAfterDel, `"s4"`) {
		t.Fatalf("expected DELETE snapshot-settings to wipe all snapshots including locked, got %s", listAfterDel)
	}
	if len(srv.SnapshotSettingDeletes()) != 1 || srv.SnapshotSettingDeletes()[0] != "Media" {
		t.Fatalf("expected recorded SnapshotSettingDeletes=[Media], got %v", srv.SnapshotSettingDeletes())
	}

	// Encrypted POST /v1/shared requires valid Bearer token from POST /v1/encryption/storage/pools/pool-1/auth.
	if st, _ := doSession(http.MethodPost, "/proxy/drive/api/v1/shared",
		`{"name":"enc_no_tok","storagePoolId":"pool-1","quota":-1,"members":[],"groups":[],"security":"encryption","sambaRecycleEnabled":false,"isDuplicate":false}`, nil); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 for encrypted create without Bearer token, got %d", st)
	}
	st, authBody := doSession(http.MethodPost, "/proxy/drive/api/v1/encryption/storage/pools/pool-1/auth", `{"password":"`+testnas.DefaultPoolEncryptionPassword+`"}`, nil)
	if st != http.StatusOK {
		t.Fatalf("pool auth = %d: %s", st, authBody)
	}
	var authEnv struct {
		Data struct {
			AccessToken string `json:"accessToken"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(authBody), &authEnv); err != nil || authEnv.Data.AccessToken == "" {
		t.Fatalf("missing accessToken in %s", authBody)
	}
	if st, body := doSession(http.MethodPost, "/proxy/drive/api/v1/shared",
		`{"name":"enc_with_tok","storagePoolId":"pool-1","quota":-1,"members":[],"groups":[],"security":"encryption","sambaRecycleEnabled":false,"isDuplicate":false}`,
		map[string]string{"Authorization": "Bearer " + authEnv.Data.AccessToken}); st != http.StatusOK {
		t.Fatalf("encrypted create with Bearer = %d: %s", st, body)
	}
	if len(srv.PoolAuthRequests()) != 1 || srv.PoolAuthRequests()[0] != "pool-1" {
		t.Fatalf("expected PoolAuthRequests=[pool-1], got %v", srv.PoolAuthRequests())
	}
}

func TestDrive464WireShapesMatchSessionGoldenFixtures(t *testing.T) {
	t.Parallel()
	readJSONMap := func(rel string) map[string]any {
		t.Helper()
		p := filepath.Join("..", "..", "testdata", "fixtures", "unas-pro-6.0.20-drive-4.6.4", "session", rel)
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read golden fixture %s: %v", p, err)
		}
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("unmarshal golden fixture %s: %v", p, err)
		}
		return out
	}

	srv := testnas.New(t)
	c := newTLSClient(t, srv.CAPEM())
	loginStatus, _ := loginSession(t, c, srv.URL(), testnas.DefaultUsername, testnas.DefaultPassword)
	if loginStatus != http.StatusOK {
		t.Fatalf("login failed: %d", loginStatus)
	}

	getJSONMap := func(path string) map[string]any {
		t.Helper()
		resp, err := c.Get(srv.URL() + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", path, resp.StatusCode, raw)
		}
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("unmarshal GET %s: %v", path, err)
		}
		return out
	}

	assertSameKeys := func(label string, got, want map[string]any) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s key count mismatch: got %d (%v) vs want %d (%v)", label, len(got), keysOf(got), len(want), keysOf(want))
		}
		for k := range want {
			if _, ok := got[k]; !ok {
				t.Fatalf("%s missing key %q (got keys: %v)", label, k, keysOf(got))
			}
		}
	}

	// 1. GET /v1/drives?expand=*,groups&includeNFSIsolated=true (shared item has groups:[], NO security).
	gV1Drives := readJSONMap(filepath.Join("fixtures", "v1_drives.json"))
	sV1Drives := getJSONMap("/proxy/drive/api/v1/drives?expand=*,groups&includeNFSIsolated=true")
	assertSameKeys("v1/drives shared item", findSharedItem(t, sV1Drives["drives"]), findSharedItem(t, gV1Drives["drives"]))

	// 2. GET /v2/drives unexpanded omits "groups" and "security".
	gV2Drives := readJSONMap(filepath.Join("extra", "v2_drives.json"))
	sV2Drives := getJSONMap("/proxy/drive/api/v2/drives")
	sUnexpanded := findSharedItem(t, sV2Drives["drives"])
	assertSameKeys("v2/drives unexpanded shared item", sUnexpanded, findSharedItem(t, gV2Drives["drives"]))
	if _, hasGroups := sUnexpanded["groups"]; hasGroups {
		t.Fatal("unexpanded GET /v2/drives must omit groups")
	}
	if _, hasSec := sUnexpanded["security"]; hasSec {
		t.Fatal("GET /v2/drives must omit security")
	}

	// 3. GET /v2/drives?expand=*,groups includes "groups": [] and omits "security".
	gV2Exp := readJSONMap(filepath.Join("extra", "v2_drives_expanded.json"))
	sV2Exp := getJSONMap("/proxy/drive/api/v2/drives?expand=*,groups&includeNFSIsolated=true")
	assertSameKeys("v2/drives expanded shared item", findSharedItem(t, sV2Exp["drives"]), findSharedItem(t, gV2Exp["drives"]))

	// 4. GET /v2/drives/:id matches extra/v2_drive_by_id.json exact keys.
	gV2ByID := readJSONMap(filepath.Join("extra", "v2_drive_by_id.json"))
	sV2ByID := getJSONMap("/proxy/drive/api/v2/drives/d-media")
	assertSameKeys("v2/drives/:id", sV2ByID, gV2ByID)

	// 5. GET /v1/shared envelope & shared drive item & snapshot summary (snapshot MUST omit lockedCount!).
	gV1Shared := readJSONMap(filepath.Join("extra", "v1_shared.json"))
	sV1Shared := getJSONMap("/proxy/drive/api/v1/shared")
	assertSameKeys("v1/shared envelope", sV1Shared, gV1Shared)
	gSharedItem := mustType[map[string]any](t, mustType[[]any](t, gV1Shared["data"])[0])
	sSharedItem := mustType[map[string]any](t, mustType[[]any](t, sV1Shared["data"])[0])
	assertSameKeys("v1/shared item", sSharedItem, gSharedItem)
	assertSameKeys("v1/shared snapshot summary", mustType[map[string]any](t, sSharedItem["snapshot"]), mustType[map[string]any](t, gSharedItem["snapshot"]))

	// 6. GET /v1/systems/snapshot shared entry (MUST include lockedCount!).
	gSysSnap := readJSONMap(filepath.Join("fixtures", "v1_systems_snapshot.json"))
	sSysSnap := getJSONMap("/proxy/drive/api/v1/systems/snapshot")
	assertSameKeys("v1/systems/snapshot envelope", sSysSnap, gSysSnap)
	gSnapEntry := mustType[map[string]any](t, mustType[[]any](t, mustType[map[string]any](t, gSysSnap["data"])["shared"])[0])
	sSnapEntry := mustType[map[string]any](t, mustType[[]any](t, mustType[map[string]any](t, sSysSnap["data"])["shared"])[0])
	assertSameKeys("v1/systems/snapshot shared entry", sSnapEntry, gSnapEntry)
}

func mustType[T any](t *testing.T, v any) T {
	t.Helper()
	got, ok := v.(T)
	if !ok {
		var zero T
		t.Fatalf("unexpected type %T, want %T", v, zero)
	}
	return got
}

func findSharedItem(t *testing.T, raw any) map[string]any {
	t.Helper()
	arr, ok := raw.([]any)
	if !ok {
		t.Fatalf("expected drives array, got %T", raw)
	}
	for _, elem := range arr {
		m, ok := elem.(map[string]any)
		if ok && m["type"] == "shared" {
			return m
		}
	}
	t.Fatal("no shared drive item found")
	return nil
}

func keysOf(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
