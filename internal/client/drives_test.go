package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func TestRenameSharedDrive(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()
	// Name with a space: addressed by name in the URL, so it must be escaped.
	if err := c.RenameSharedDrive(ctx, "d-docs", "Docs"); err != nil {
		t.Fatal(err)
	}
	if err := c.RenameSharedDrive(ctx, "d-media", "Media_new"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(srv.Renames(), ",") != "My Docs->Docs,Media->Media_new" {
		t.Fatalf("renames: %v", srv.Renames())
	}
	// Same name: nothing is sent.
	if err := c.RenameSharedDrive(ctx, "d-media", "Media_new"); err != nil || len(srv.Renames()) != 2 {
		t.Fatalf("useless rename sent: %v %v", err, srv.Renames())
	}
}

func TestRenameSharedDriveRejected(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()
	cases := []struct{ id, name, want string }{
		{"d-personal", "X", "not a shared drive"},
		{"d-media", "BACKUPS", "already exists"},
		{"d-media", " ", "invalid"},
		{"d-media", "a/b", "invalid"},
		{"d-media", "..", "invalid"},
		{"d-media", ".", "invalid"},
		{"d-media", " X", "invalid"},
		{"d-media", "X ", "invalid"},
		{"d-media", "a%2f", "invalid"},
		{"d-media", "a?b", "invalid"},
		{"d-media", "a#b", "invalid"},
		{"d-media", "a\nb", "invalid"},
		{"d-media", "my-share", "'-' forbidden"},
		{"d-media", "a b", "space"},
		{"d-media", ".cache", "dot"},
		{"d-media", "ROOT", "reserved"},
		{"d-media", "unifi-drive", "forbidden"},
		{"d-media", strings.Repeat("a", 64), "bytes"},
	}
	for _, tc := range cases {
		err := c.RenameSharedDrive(ctx, tc.id, tc.name)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s -> %q: expected rejection %q, got %v", tc.id, tc.name, tc.want, err)
		}
	}
	if err := c.RenameSharedDrive(ctx, "d-unknown", "X"); !errors.Is(err, ErrDriveNotFound) {
		t.Fatalf("expected not found, got %v", err)
	}
	if len(srv.Renames()) != 0 {
		t.Fatalf("rename sent despite the rejection: %v", srv.Renames())
	}
}

func TestCreateSharedDrive(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	d, err := c.CreateSharedDrive(context.Background(), "projects", "")
	if err != nil {
		t.Fatal(err)
	}
	if d.ID == "" || d.Name != "projects" || d.Type != "shared" {
		t.Fatalf("drive read back: %+v", d)
	}
	creates := srv.Creates()
	if len(creates) != 1 {
		t.Fatalf("%d POST, expected 1", len(creates))
	}
	got := creates[0]
	want := map[string]any{
		"name": "projects", "storagePoolId": "pool-1", "quota": float64(-1),
		"members": []any{}, "groups": []any{}, "security": "none",
		"sambaRecycleEnabled": false, "isDuplicate": false,
	}
	if len(got) != len(want) {
		t.Fatalf("POST keys: %v", got)
	}
	for k, v := range want {
		if fmt.Sprint(got[k]) != fmt.Sprint(v) {
			t.Fatalf("POST %s = %v, expected %v", k, got[k], v)
		}
	}
}

func TestCreateFirstSharedDriveOnEmptyNAS(t *testing.T) {
	t.Parallel()
	// NAS with 0 existing drives (no template drive to copy from), resolved
	// directly from GET /proxy/drive/api/v2/storage.
	srv := testnas.New(t, testnas.WithDrives([]testnas.Drive{}))
	c := newTestClient(t, srv, testnas.DefaultPassword)

	d, err := c.CreateSharedDrive(context.Background(), "models", "")
	if err != nil {
		t.Fatalf("creating first shared drive failed: %v", err)
	}
	if d.ID == "" || d.Name != "models" || d.StoragePoolID != "pool-1" || d.Type != "shared" {
		t.Fatalf("unexpected created drive: %+v", d)
	}
	creates := srv.Creates()
	if len(creates) != 1 {
		t.Fatalf("expected 1 create, got %d", len(creates))
	}
	for _, omitted := range []string{"dataSync", "recordSize", "compressionLevel", "deduplication"} {
		if _, present := creates[0][omitted]; present {
			t.Fatalf("expected %q to be omitted when resolving pool from v2/storage, got %v", omitted, creates[0])
		}
	}
}

func TestCreateSharedDriveLegacyFallbackWithoutV2Storage(t *testing.T) {
	t.Parallel()
	// Legacy mock without /proxy/drive/api/v2/storage (returns 404) falls back
	// to discovering the pool and template fields from existing shared drives.
	srv := testnas.New(t)
	srv.InjectStatus("/proxy/drive/api/v2/storage", http.StatusNotFound)
	c := newTestClient(t, srv, testnas.DefaultPassword)

	d, err := c.CreateSharedDrive(context.Background(), "legacy_share", "")
	if err != nil {
		t.Fatalf("legacy fallback create failed: %v", err)
	}
	if d.StoragePoolID != "pool-1" {
		t.Fatalf("unexpected pool: %+v", d)
	}
	creates := srv.Creates()
	if len(creates) != 1 || creates[0]["dataSync"] != "standard" || creates[0]["recordSize"] != "128K" ||
		creates[0]["compressionLevel"] != "lz4" || creates[0]["deduplication"] != "off" {
		t.Fatalf("expected legacy template options in fallback mode, got %v", creates)
	}
}

func TestPlanCreateSharedDriveWithPools(t *testing.T) {
	t.Parallel()
	pools := []StoragePool{
		{ID: "p-op-1", Status: "fullyOperational", DataStatus: "fullyOperational"},
		{ID: "p-deg", Status: "degraded", DataStatus: "degraded"},
	}
	// 0 existing drives + 1 operational + 1 degraded -> picks the sole operational pool.
	chosen, tmpl, err := PlanCreateSharedDriveWithPools(nil, pools, "models", "")
	if err != nil || chosen != "p-op-1" || tmpl.ID != "" {
		t.Fatalf("expected p-op-1 with empty template, got chosen=%q tmpl=%+v err=%v", chosen, tmpl, err)
	}

	// Explicit non-operational (degraded) pool must be rejected.
	if _, _, err := PlanCreateSharedDriveWithPools(nil, pools, "models", "p-deg"); !IsKind(err, KindPreconditionFailed) || !strings.Contains(err.Error(), "not operational") {
		t.Fatalf("expected KindPreconditionFailed for degraded explicit pool, got %v", err)
	}

	// Unknown explicit pool rejected.
	if _, _, err := PlanCreateSharedDriveWithPools(nil, pools, "models", "p-missing"); err == nil || !strings.Contains(err.Error(), "unknown pool") {
		t.Fatalf("expected unknown pool rejection, got %v", err)
	}

	// Authoritative empty storage inventory ([]StoragePool{}, non-nil) must NOT
	// fall back to existing shared drive templates for either automatic or explicit pool selection.
	existingDrives := []Drive{{ID: "d-1", Name: "Media", Type: "shared", StoragePoolID: "pool-1"}}
	if _, _, err := PlanCreateSharedDriveWithPools(existingDrives, []StoragePool{}, "models", ""); err == nil || !strings.Contains(err.Error(), "no storage pools") {
		t.Fatalf("expected rejection for authoritative empty pools (auto), got %v", err)
	}
	if _, _, err := PlanCreateSharedDriveWithPools(existingDrives, []StoragePool{}, "models", "pool-1"); err == nil || !strings.Contains(err.Error(), "unknown pool") {
		t.Fatalf("expected rejection for authoritative empty pools (explicit), got %v", err)
	}

	// Pool with dangling activeRaidGroupId is not operational and rejected.
	dangling := []StoragePool{{ID: "p-dangling", Status: "fullyOperational", ActiveRAIDGroupID: "rg-missing", RAIDGroups: []RAIDGroup{{ID: "rg-1"}}}}
	if _, _, err := PlanCreateSharedDriveWithPools(nil, dangling, "models", "p-dangling"); !IsKind(err, KindPreconditionFailed) {
		t.Fatalf("expected KindPreconditionFailed for pool with dangling activeRaidGroupId, got %v", err)
	}

	// Multiple operational pools require explicit storage pool ID.
	twoOp := []StoragePool{
		{ID: "p1", Status: "fullyOperational"},
		{ID: "p2", Status: "fullyOperational"},
	}
	if _, _, err := PlanCreateSharedDriveWithPools(nil, twoOp, "models", ""); err == nil || !strings.Contains(err.Error(), "specify a storage pool ID") {
		t.Fatalf("expected specify a storage pool ID error, got %v", err)
	}

	// Zero operational pools rejected when pool is empty.
	onlyDeg := []StoragePool{{ID: "p-deg", Status: "degraded"}}
	if _, _, err := PlanCreateSharedDriveWithPools(nil, onlyDeg, "models", ""); err == nil || !strings.Contains(err.Error(), "no operational storage pool") {
		t.Fatalf("expected no operational storage pool error, got %v", err)
	}

	// Diagnostics must sanitize synthetic emails/secrets in external pool IDs.
	const secretEmail = "pool.owner@private.example"
	const secretToken = "Bearer_super_secret_token_abcdefghijklmnopqrstuvwxyz123456"
	secretPools := []StoragePool{{ID: secretEmail, Status: "degraded"}, {ID: secretToken, Status: "degraded"}}
	if _, _, err := PlanCreateSharedDriveWithPools(nil, secretPools, "models", ""); err == nil || strings.Contains(err.Error(), secretEmail) || strings.Contains(err.Error(), secretToken) {
		t.Fatalf("pool diagnostic leaked sensitive identifier: %v", err)
	}
	if _, _, err := PlanCreateSharedDriveWithPools(nil, secretPools, "models", secretEmail); err == nil || strings.Contains(err.Error(), secretEmail) {
		t.Fatalf("explicit pool diagnostic leaked sensitive identifier: %v", err)
	}
}

func TestCreateSharedDriveRejectsDegradedPoolAuthoritativeEmptyAndNonFallbackErrors(t *testing.T) {
	t.Parallel()
	// 1. Degraded explicit pool -> rejected with zero POST /shared calls.
	t.Run("degraded_explicit_pool_zero_writes", func(t *testing.T) {
		srv := testnas.New(t, testnas.WithStorageOverview(testnas.StorageOverview{
			Pools: []testnas.StoragePool{
				{ID: "pool-1", Number: 1, Status: "degraded", DataStatus: "degraded"},
			},
		}))
		c := newTestClient(t, srv, testnas.DefaultPassword)
		if _, err := c.CreateSharedDrive(context.Background(), "models", "pool-1"); !IsKind(err, KindPreconditionFailed) {
			t.Fatalf("expected KindPreconditionFailed on degraded pool, got %v", err)
		}
		if len(srv.Creates()) != 0 {
			t.Fatalf("expected 0 POST /shared requests, got %d", len(srv.Creates()))
		}
	})

	// 2. Authoritative empty {"pools":[]} -> rejected (no legacy fallback to existing drives) with zero writes.
	t.Run("authoritative_empty_pools_no_legacy_fallback", func(t *testing.T) {
		srv := testnas.New(t, testnas.WithStorageOverview(testnas.StorageOverview{
			Pools: []testnas.StoragePool{},
			Disks: []testnas.StorageDisk{},
		}))
		c := newTestClient(t, srv, testnas.DefaultPassword)
		if _, err := c.CreateSharedDrive(context.Background(), "models", ""); err == nil || !strings.Contains(err.Error(), "no storage pools") {
			t.Fatalf("expected rejection for authoritative empty pools (auto), got %v", err)
		}
		if _, err := c.CreateSharedDrive(context.Background(), "models", "pool-1"); err == nil || !strings.Contains(err.Error(), "unknown pool") {
			t.Fatalf("expected rejection for authoritative empty pools (explicit), got %v", err)
		}
		if len(srv.Creates()) != 0 {
			t.Fatalf("expected 0 POST /shared requests, got %d", len(srv.Creates()))
		}
	})

	// 3. HTTP 501 on /v2/storage must NOT fall back to legacy template; zero writes.
	t.Run("storage_501_no_fallback_zero_writes", func(t *testing.T) {
		srv := testnas.New(t)
		srv.InjectStatus("/proxy/drive/api/v2/storage", http.StatusNotImplemented)
		c := newTestClient(t, srv, testnas.DefaultPassword)
		if _, err := c.CreateSharedDrive(context.Background(), "models", ""); !IsKind(err, KindUnsupported) {
			t.Fatalf("expected KindUnsupported propagated on HTTP 501, got %v", err)
		}
		if len(srv.Creates()) != 0 {
			t.Fatalf("expected 0 POST /shared requests on HTTP 501, got %d", len(srv.Creates()))
		}
	})

	// 4. HTTP 404 from /api/auth/login during storage refresh must NOT trigger legacy fallback; zero writes.
	t.Run("login_404_no_fallback_zero_writes", func(t *testing.T) {
		var loginCalls atomic.Int32
		var storageCalls atomic.Int32
		var creates atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/auth/login":
				if loginCalls.Add(1) == 1 {
					http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "s1", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
					w.Header().Set("X-CSRF-Token", "c1")
					w.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(w, `{}`)
					return
				}
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"message":"login route missing"}`)
			case "/proxy/drive/api/v1/drives":
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"drives": []Drive{
					{ID: "d-media", Name: "Media", Type: "shared", Status: "active", NFSIsolated: ptr(false), StoragePoolID: "pool-1"},
				}})
			case "/proxy/drive/api/v2/storage":
				storageCalls.Add(1)
				// Force re-login via 401 -> second login returns HTTP 404 on /api/auth/login.
				w.WriteHeader(http.StatusUnauthorized)
			case "/proxy/drive/api/v1/shared":
				creates.Add(1)
				w.WriteHeader(http.StatusOK)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)

		c, err := New(Config{URL: srv.URL, Username: "u", Password: "p", InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.CreateSharedDrive(context.Background(), "models", "")
		var ce *Error
		if !errors.As(err, &ce) || ce.Path != loginPath || ce.Status != http.StatusNotFound {
			t.Fatalf("expected /api/auth/login 404 to propagate without fallback, got %v", err)
		}
		if creates.Load() != 0 {
			t.Fatalf("expected 0 POST /shared calls when login returned 404, got %d", creates.Load())
		}
	})

	// 5. HTTP 405 on /v2/storage IS a confirmed missing route and allows legacy fallback.
	t.Run("storage_405_allows_legacy_fallback", func(t *testing.T) {
		srv := testnas.New(t)
		srv.InjectStatus("/proxy/drive/api/v2/storage", http.StatusMethodNotAllowed)
		c := newTestClient(t, srv, testnas.DefaultPassword)
		d, err := c.CreateSharedDrive(context.Background(), "legacy405", "")
		if err != nil || d.StoragePoolID != "pool-1" {
			t.Fatalf("expected legacy fallback on storage 405, got d=%+v err=%v", d, err)
		}
	})
}

func TestGetBlacklistGoldenFixtureAndBothAuthModes(t *testing.T) {
	t.Parallel()
	fixture := loadGoldenFixture(t, "v1_blacklist.json")
	srv := testnas.New(t)
	srv.InjectRawBody("/proxy/drive/api/v1/blacklist", http.StatusOK, fixture)

	apiClient, err := New(Config{URL: srv.URL(), APIKey: testnas.DefaultAPIKey, CAPEM: srv.CAPEM()})
	if err != nil {
		t.Fatal(err)
	}
	sessionClient := newTestClient(t, srv, testnas.DefaultPassword)

	for _, c := range []*Client{apiClient, sessionClient} {
		names, err := c.GetBlacklist(context.Background())
		if err != nil {
			t.Fatalf("GetBlacklist (%s): %v", c.AuthMode(), err)
		}
		if len(names) != 132 {
			t.Fatalf("expected 132 reserved names in UNAS Pro fixture, got %d", len(names))
		}
		has := map[string]bool{}
		for _, n := range names {
			has[n] = true
		}
		for _, want := range []string{"root", "home", "homes", "personal-drive", "sambashare", "unifi-drive"} {
			if !has[want] {
				t.Fatalf("expected %q in blacklist", want)
			}
		}
	}

	// Null data, null elements, empty entries, and whitespace entries fail closed under both auth modes.
	badBodies := []struct {
		name string
		body string
	}{
		{"null_data", `{"type":"single","err":null,"data":null}`},
		{"null_entry", `{"type":"single","err":null,"data":["root",null]}`},
		{"empty_entry", `{"type":"single","err":null,"data":["root",""]}`},
		{"whitespace_entry", `{"type":"single","err":null,"data":["root","   "]}`},
	}
	for _, tc := range badBodies {
		srv.InjectRawBody("/proxy/drive/api/v1/blacklist", http.StatusOK, tc.body)
		for _, c := range []*Client{apiClient, sessionClient} {
			if _, err := c.GetBlacklist(context.Background()); !IsKind(err, KindContractDrift) {
				t.Fatalf("%s (%s): expected KindContractDrift, got %v", tc.name, c.AuthMode(), err)
			}
		}
	}
}

func TestCreateSharedDriveRejected(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()
	cases := []struct{ name, pool, want string }{
		{"media", "", "already exists"},
		{"..", "", "invalid"},
		{"scratch", "pool-x", "unknown pool"},
	}
	for _, tc := range cases {
		if _, err := c.CreateSharedDrive(ctx, tc.name, tc.pool); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%q/%q: expected rejection %q, got %v", tc.name, tc.pool, tc.want, err)
		}
	}
	if len(srv.Creates()) != 0 {
		t.Fatalf("POST sent despite the rejection: %v", srv.Creates())
	}
}

func TestPlanCreateSharedDriveSeveralPools(t *testing.T) {
	t.Parallel()
	ds := []Drive{
		{ID: "a", Name: "A", Type: "shared", StoragePoolID: "p1"},
		{ID: "b", Name: "B", Type: "shared", StoragePoolID: "p2"},
	}
	if _, _, err := PlanCreateSharedDrive(ds, "C", ""); err == nil || !strings.Contains(err.Error(), "specify a storage pool ID") {
		t.Fatalf("expected a rejection, got %v", err)
	}
	if p, m, err := PlanCreateSharedDrive(ds, "C", "p2"); err != nil || p != "p2" || m.ID != "b" {
		t.Fatalf("expected p2: %v %v %v", p, m, err)
	}
}

// A 400 without an {err} envelope keeps its body in the error.
func TestCreateSharedDrive400KeepsBody(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	_, err := c.CreateSharedDrive(context.Background(), "reject_400", "")
	if err == nil || !strings.Contains(err.Error(), "HTTP 400") || !strings.Contains(err.Error(), "invalid shared drive name") {
		t.Fatalf("expected the 400 body in the error, got %v", err)
	}
}

func TestSanitizeErrorBodyIsTruncatedAndAllowListed(t *testing.T) {
	t.Parallel()
	longProse := strings.Repeat("invalid request field; ", 30)
	_, got := SanitizeErrorBody([]byte(`{"message":"` + longProse + `"}`))
	if len(got) != maxSanitizedErrorLen {
		t.Fatalf("sanitized error length %d, expected %d", len(got), maxSanitizedErrorLen)
	}
	longOpaqueToken := strings.Repeat("x", 100)
	_, gotToken := SanitizeErrorBody([]byte(`{"message":"` + longOpaqueToken + `"}`))
	if gotToken != redactedValue {
		t.Fatalf("expected long opaque token to be redacted, got %q", gotToken)
	}
	_, got = SanitizeErrorBody([]byte(`{"message":"a\n  b"}`))
	if got != "a b" {
		t.Fatalf("sanitized error not on one line: %q", got)
	}
	_, got = SanitizeErrorBody([]byte(`{"secret":"should-not-leak","users":[{"name":"alice"}]}`))
	if got != "" {
		t.Fatalf("non-allowlisted payload leaked: %q", got)
	}
}

func TestDriveByName(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()
	d, err := c.DriveByName(ctx, "Media")
	if err != nil || d.ID != "d-media" {
		t.Fatalf("expected d-media, got %+v, %v", d, err)
	}
	if _, err := c.DriveByName(ctx, "missing"); err == nil || !strings.Contains(err.Error(), "no drive named") {
		t.Fatalf("expected not found, got %v", err)
	}
}

func TestValidNames(t *testing.T) {
	t.Parallel()
	for _, n := range []string{"projects", "Media", "media", "backups", "scratch", "a.b", strings.Repeat("a", 63)} {
		if err := ValidateSharedDriveName(n); err != nil {
			t.Fatalf("%q rejected: %v", n, err)
		}
	}
}

func TestLookupDriveByIDNotFoundVsIdentityMismatch(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()

	// Exact ID found.
	d, err := c.LookupDriveByID(ctx, "d-media", "Media")
	if err != nil || d.ID != "d-media" {
		t.Fatalf("expected d-media, got %+v, %v", d, err)
	}

	// Dropped drive with no name collision -> KindNotFound & ErrDriveNotFound.
	if !srv.DropDrive("d-docs") {
		t.Fatal("expected DropDrive(d-docs) to succeed")
	}
	_, err = c.LookupDriveByID(ctx, "d-docs", "My Docs")
	if !IsKind(err, KindNotFound) || !errors.Is(err, ErrDriveNotFound) {
		t.Fatalf("expected KindNotFound/ErrDriveNotFound, got %v", err)
	}

	// Replaced ID with same name (case-insensitively) -> KindIdentityMismatch.
	if !srv.ReplaceDriveID("d-media", "d-media-recreated") {
		t.Fatal("expected ReplaceDriveID to succeed")
	}
	_, err = c.LookupDriveByID(ctx, "d-media", "MEDIA")
	var ce *Error
	if !errors.As(err, &ce) || ce.Kind != KindIdentityMismatch || ce.ConflictingID != "d-media-recreated" {
		t.Fatalf("expected KindIdentityMismatch with ConflictingID=d-media-recreated, got %v", err)
	}
	if errors.Is(err, ErrDriveNotFound) {
		t.Fatal("KindIdentityMismatch must not match ErrDriveNotFound")
	}
}

func TestRenameSharedDriveWithOptionsPreconditionAndConvergence(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()

	d, err := c.DriveByID(ctx, "d-media")
	if err != nil {
		t.Fatal(err)
	}
	digest := DriveDigest(d)

	// External mutation on NAS causes digest mismatch -> KindPreconditionFailed, zero PATCHes.
	srv.MutateDrive("d-media", func(dr *testnas.Drive) { dr.Quota = 12345 })
	if err := c.RenameSharedDriveWithOptions(ctx, "d-media", "Media2", digest); !IsKind(err, KindPreconditionFailed) {
		t.Fatalf("expected KindPreconditionFailed after external mutation, got %v", err)
	}
	if len(srv.Renames()) != 0 {
		t.Fatalf("PATCH sent despite digest mismatch: %v", srv.Renames())
	}

	// Fresh digest succeeds and verifies convergence.
	d, err = c.DriveByID(ctx, "d-media")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.RenameSharedDriveWithOptions(ctx, "d-media", "Media2", DriveDigest(d)); err != nil {
		t.Fatalf("expected rename with matching digest to succeed, got %v", err)
	}
	if renames := srv.Renames(); len(renames) != 1 || renames[0] != "Media->Media2" {
		t.Fatalf("unexpected renames: %v", renames)
	}

	// Non-converging rename (PATCH answers 200 without changing drive name) -> KindContractDrift.
	staleSrv := testnas.New(t, testnas.WithDrives([]testnas.Drive{
		{ID: "d-1", Name: "OldName", Type: "shared", Status: "active", NFSIsolated: testnas.BoolPtr(false)},
	}))
	staleSrv.InjectRawBody("/proxy/drive/api/v1/shared/OldName", http.StatusOK, `{"err":null,"type":"single","data":null}`)
	sc := newTestClient(t, staleSrv, testnas.DefaultPassword)
	if err := sc.RenameSharedDriveWithOptions(ctx, "d-1", "NewName", ""); !IsKind(err, KindContractDrift) {
		t.Fatalf("expected KindContractDrift when rename does not converge, got %v", err)
	}
}

func TestCreateSharedDriveAmbiguousWriteReconciles(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		setup       func(*testnas.Server)
		wantKind    ErrorKind
		wantCreated bool
		wantLists   int
	}{
		{
			name:        "502_but_created",
			setup:       func(s *testnas.Server) { s.FailNextCreateAfterWrite(http.StatusBadGateway) },
			wantKind:    KindAmbiguousWrite,
			wantCreated: true,
			wantLists:   2,
		},
		{
			name:        "eof_but_created",
			setup:       func(s *testnas.Server) { s.FailNextCreateAfterWrite(0) },
			wantKind:    KindAmbiguousWrite,
			wantCreated: true,
			wantLists:   2,
		},
		{
			name:        "502_not_created",
			setup:       func(s *testnas.Server) { s.InjectStatus("/proxy/drive/api/v1/shared", http.StatusBadGateway) },
			wantKind:    KindUnavailable,
			wantCreated: false,
			wantLists:   2,
		},
		{
			name:        "429_never_reconciled_as_ambiguous",
			setup:       func(s *testnas.Server) { s.InjectStatus("/proxy/drive/api/v1/shared", http.StatusTooManyRequests) },
			wantKind:    KindUnavailable,
			wantCreated: false,
			wantLists:   1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := testnas.New(t)
			tc.setup(srv)

			c := newTestClient(t, srv, testnas.DefaultPassword)
			_, err := c.CreateSharedDrive(context.Background(), "projects", "pool-1")
			var ce *Error
			if !errors.As(err, &ce) || ce.Kind != tc.wantKind {
				t.Fatalf("expected kind %q, got %v", tc.wantKind, err)
			}
			if tc.wantCreated {
				var wantID string
				for _, dr := range srv.Drives() {
					if dr.Name == "projects" && dr.Type == "shared" {
						wantID = dr.ID
					}
				}
				if wantID == "" || ce.CreatedID != wantID {
					t.Fatalf("CreatedID = %q, want %q", ce.CreatedID, wantID)
				}
				if !strings.Contains(ce.Detail, "reconcile") || !strings.Contains(ce.Detail, wantID) {
					t.Fatalf("expected reconciliation guidance with drive id %q in Detail, got %q", wantID, ce.Detail)
				}
			} else if ce.CreatedID != "" {
				t.Fatalf("expected empty CreatedID, got %q", ce.CreatedID)
			}
			listCalls := 0
			for _, req := range srv.Requests() {
				if req.Method == http.MethodGet && req.Path == "/proxy/drive/api/v1/drives" {
					listCalls++
				}
			}
			if listCalls != tc.wantLists {
				t.Fatalf("expected %d ListDrives calls, got %d", tc.wantLists, listCalls)
			}
		})
	}
}

func TestListDrivesInventoryValidationAndRoute404(t *testing.T) {
	t.Parallel()
	// Route-level HTTP 404 on /drives must NOT match ErrDriveNotFound.
	srv404 := testnas.New(t)
	srv404.InjectStatus("/proxy/drive/api/v1/drives", http.StatusNotFound)
	c404 := newTestClient(t, srv404, testnas.DefaultPassword)
	_, err := c404.LookupDriveByID(context.Background(), "d-media", "Media")
	if !IsKind(err, KindNotFound) {
		t.Fatalf("expected KindNotFound for HTTP 404 on /drives, got %v", err)
	}
	if errors.Is(err, ErrDriveNotFound) {
		t.Fatal("HTTP 404 on /drives inventory route must NOT match ErrDriveNotFound")
	}

	// Empty drive ID rejected with KindContractDrift.
	srvEmpty := testnas.New(t)
	srvEmpty.InjectRawBody("/proxy/drive/api/v1/drives", http.StatusOK, `{"drives":[{"id":"","name":"bad","type":"shared"}]}`)
	cEmpty := newTestClient(t, srvEmpty, testnas.DefaultPassword)
	if _, err := cEmpty.ListDrives(context.Background()); !IsKind(err, KindContractDrift) {
		t.Fatalf("expected KindContractDrift for empty drive ID, got %v", err)
	}

	// Duplicate drive ID rejected with KindContractDrift.
	srvDup := testnas.New(t)
	srvDup.InjectRawBody("/proxy/drive/api/v1/drives", http.StatusOK, `{"drives":[{"id":"d-1","name":"A","type":"shared"},{"id":"d-1","name":"B","type":"shared"}]}`)
	cDup := newTestClient(t, srvDup, testnas.DefaultPassword)
	if _, err := cDup.ListDrives(context.Background()); !IsKind(err, KindContractDrift) {
		t.Fatalf("expected KindContractDrift for duplicate drive ID, got %v", err)
	}
}

func TestRenameCurrentNameSafety(t *testing.T) {
	t.Parallel()
	// Unsafe current name containing "/" or ".." is rejected with KindContractDrift.
	for _, badName := range []string{"../etc", "a/b", `a\b`, "."} {
		srv := testnas.New(t, testnas.WithDrives([]testnas.Drive{
			{ID: "d-bad", Name: badName, Type: "shared", Status: "active", NFSIsolated: testnas.BoolPtr(false)},
		}))
		c := newTestClient(t, srv, testnas.DefaultPassword)
		if err := c.RenameSharedDrive(context.Background(), "d-bad", "SafeName"); !IsKind(err, KindContractDrift) {
			t.Fatalf("current name %q: expected KindContractDrift, got %v", badName, err)
		}
		if len(srv.Renames()) != 0 {
			t.Fatalf("PATCH sent for unsafe current name %q", badName)
		}
	}

	// Duplicate current name among shared drives is rejected with KindConflict.
	srvDup := testnas.New(t, testnas.WithDrives([]testnas.Drive{
		{ID: "d-1", Name: "Shared", Type: "shared", Status: "active", NFSIsolated: testnas.BoolPtr(false)},
		{ID: "d-2", Name: "shared", Type: "shared", Status: "active", NFSIsolated: testnas.BoolPtr(false)},
	}))
	cDup := newTestClient(t, srvDup, testnas.DefaultPassword)
	var ce *Error
	err := cDup.RenameSharedDrive(context.Background(), "d-1", "UniqueName")
	if !errors.As(err, &ce) || ce.Kind != KindConflict || ce.ConflictingID != "d-2" {
		t.Fatalf("expected KindConflict with ConflictingID=d-2, got %v", err)
	}
	if len(srvDup.Renames()) != 0 {
		t.Fatal("PATCH sent despite duplicate current name")
	}
}

func TestCreateAmbiguousReconciliationFailurePreservesAmbiguousWrite(t *testing.T) {
	t.Parallel()
	// End-to-end: preflight GET /drives succeeds, POST /shared returns 502,
	// and reconciliation GET /drives returns 503 -> must return KindAmbiguousWrite.
	var listCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/auth/login":
			http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "s1", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			w.Header().Set("X-CSRF-Token", "c1")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{}`)
		case r.URL.Path == "/proxy/drive/api/v1/drives" && r.Method == http.MethodGet:
			if listCalls.Add(1) == 1 {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"drives": []Drive{
					{ID: "d-media", Name: "Media", Type: "shared", Status: "active", NFSIsolated: ptr(false), StoragePoolID: "pool-1"},
				}})
				return
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		case r.URL.Path == "/proxy/drive/api/v1/shared" && r.Method == http.MethodPost:
			w.WriteHeader(http.StatusBadGateway)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	c, err := New(Config{URL: srv.URL, Username: "u", Password: "p", InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.CreateSharedDrive(context.Background(), "projects", "pool-1")
	if !IsKind(err, KindAmbiguousWrite) {
		t.Fatalf("expected KindAmbiguousWrite when reconciliation GET fails, got %v", err)
	}
	if !IsKind(err, KindUnavailable) {
		t.Fatalf("expected wrapped KindUnavailable in chain, got %v", err)
	}

	// Verify matchCreatedDrive rejects preflight IDs, wrong pools, and duplicate matches.
	preflight := map[string]bool{"d-existing": true}
	if _, found, err := matchCreatedDrive([]Drive{
		{ID: "d-existing", Name: "projects", Type: "shared", StoragePoolID: "pool-1"},
		{ID: "d-wrong-pool", Name: "projects", Type: "shared", StoragePoolID: "pool-2"},
	}, preflight, "projects", "pool-1"); err != nil || found {
		t.Fatalf("expected no match for preflight ID / wrong pool, got found=%v err=%v", found, err)
	}
	if _, _, err := matchCreatedDrive([]Drive{
		{ID: "d-new-1", Name: "projects", Type: "shared", StoragePoolID: "pool-1"},
		{ID: "d-new-2", Name: "projects", Type: "shared", StoragePoolID: "pool-1"},
	}, preflight, "projects", "pool-1"); !IsKind(err, KindContractDrift) {
		t.Fatalf("expected KindContractDrift for duplicate newly created drives, got %v", err)
	}
}

func TestRenameGuardedAuthRetryRechecksDigest(t *testing.T) {
	t.Parallel()
	// If PATCH returns 401 (expired session) and the drive mutated on the NAS
	// before re-attempting, RenameSharedDriveWithOptions must abort with
	// KindPreconditionFailed instead of replaying a stale PATCH.
	var (
		mu         sync.Mutex
		quota      int64 = -1
		patchCalls int
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/api/auth/login":
			http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "s-fresh", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			w.Header().Set("X-CSRF-Token", "c-fresh")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{}`)
		case r.URL.Path == "/proxy/drive/api/v1/drives" && r.Method == http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"drives": []Drive{
				{ID: "d-1", Name: "Media", Type: "shared", Status: "active", Quota: quota, NFSIsolated: ptr(false), StoragePoolID: "pool-1"},
			}})
		case strings.HasPrefix(r.URL.Path, "/proxy/drive/api/v1/shared/") && r.Method == http.MethodPatch:
			patchCalls++
			// First PATCH sees expired session AND concurrent external drift on NAS.
			quota = 999999
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	c, err := New(Config{URL: srv.URL, Username: "u", Password: "p", InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	d, err := c.DriveByID(ctx, "d-1")
	if err != nil {
		t.Fatal(err)
	}
	err = c.RenameSharedDriveWithOptions(ctx, "d-1", "Media2", DriveDigest(d))
	if !IsKind(err, KindPreconditionFailed) {
		t.Fatalf("expected KindPreconditionFailed when NAS mutated before guarded retry, got %v", err)
	}
	mu.Lock()
	gotPatches := patchCalls
	mu.Unlock()
	if gotPatches != 1 {
		t.Fatalf("expected exactly 1 PATCH before precondition abort, got %d", gotPatches)
	}
}

func TestConcurrentDriveOperationsRaceSafe(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()

	var wg sync.WaitGroup
	// Concurrent creates of distinct drives serialized by createDriveMu.
	errs := make(chan error, 12)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if _, err := c.CreateSharedDrive(ctx, fmt.Sprintf("share_%d", idx), "pool-1"); err != nil {
				errs <- err
			}
		}(i)
	}
	// Concurrent renames on the same drive serialized by driveMu("d-backups").
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if err := c.RenameSharedDrive(ctx, "d-backups", fmt.Sprintf("backups_%d", idx)); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestCreateAndRenameRecheckBlacklistAcrossAuthRetry(t *testing.T) {
	t.Parallel()
	t.Run("create_blacklist_mutated_between_auth_retry", func(t *testing.T) {
		var (
			mu         sync.Mutex
			postCalls  int
			blacklists = [][]string{{"root"}, {"root", "late_reserved"}}
			blIdx      int
		)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			switch {
			case r.URL.Path == "/api/auth/login":
				http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "tok", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
				w.Header().Set("X-CSRF-Token", "csrf-1")
				w.WriteHeader(http.StatusOK)
			case r.URL.Path == "/proxy/drive/api/v1/drives":
				_ = json.NewEncoder(w).Encode(map[string]any{"drives": []Drive{}})
			case r.URL.Path == "/proxy/drive/api/v2/storage":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"pools": []StoragePool{{
						ID: "pool-1", Number: 1, Status: "fullyOperational", DataStatus: "fullyOperational",
						Capacity: 1000, Usage: 100,
					}},
					"disks": []StorageDisk{},
				})
			case r.URL.Path == "/proxy/drive/api/v1/blacklist":
				cur := blacklists[len(blacklists)-1]
				if blIdx < len(blacklists) {
					cur = blacklists[blIdx]
					blIdx++
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"type": "single", "err": nil, "data": cur})
			case r.URL.Path == "/proxy/drive/api/v1/shared" && r.Method == http.MethodPost:
				postCalls++
				if postCalls == 1 {
					// First attempt rejected before execution due to expired session;
					// retry must re-read blacklist and abort before a second POST.
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				w.WriteHeader(http.StatusOK)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)

		c, err := New(Config{URL: srv.URL, Username: "u", Password: "p", InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.CreateSharedDrive(context.Background(), "late_reserved", "pool-1")
		var ce *Error
		if !errors.As(err, &ce) || ce.Kind != KindConflict || ce.Code != "blacklisted_name" {
			t.Fatalf("expected KindConflict blacklisted_name on retry, got %v", err)
		}
		mu.Lock()
		gotPosts := postCalls
		mu.Unlock()
		if gotPosts != 1 {
			t.Fatalf("expected only the 401-rejected first POST and zero retried POSTs, got %d", gotPosts)
		}
	})

	t.Run("rename_blacklist_mutated_between_auth_retry", func(t *testing.T) {
		var (
			mu         sync.Mutex
			patchCalls int
			blacklists = [][]string{{"root"}, {"root", "Media_reserved"}}
			blIdx      int
		)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			switch {
			case r.URL.Path == "/api/auth/login":
				http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "tok", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
				w.Header().Set("X-CSRF-Token", "csrf-1")
				w.WriteHeader(http.StatusOK)
			case r.URL.Path == "/proxy/drive/api/v1/drives":
				_ = json.NewEncoder(w).Encode(map[string]any{"drives": []Drive{
					{ID: "d-1", Name: "Media", Type: "shared", Status: "active", NFSIsolated: ptr(false), StoragePoolID: "pool-1"},
				}})
			case r.URL.Path == "/proxy/drive/api/v1/blacklist":
				cur := blacklists[len(blacklists)-1]
				if blIdx < len(blacklists) {
					cur = blacklists[blIdx]
					blIdx++
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"type": "single", "err": nil, "data": cur})
			case strings.HasPrefix(r.URL.Path, "/proxy/drive/api/v1/shared/") && r.Method == http.MethodPatch:
				patchCalls++
				if patchCalls == 1 {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				w.WriteHeader(http.StatusOK)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)

		c, err := New(Config{URL: srv.URL, Username: "u", Password: "p", InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		err = c.RenameSharedDriveWithOptions(context.Background(), "d-1", "Media_reserved", "")
		var ce *Error
		if !errors.As(err, &ce) || ce.Kind != KindConflict || ce.Code != "blacklisted_name" {
			t.Fatalf("expected KindConflict blacklisted_name on retry, got %v", err)
		}
		mu.Lock()
		gotPatches := patchCalls
		mu.Unlock()
		if gotPatches != 1 {
			t.Fatalf("expected only the 401-rejected first PATCH and zero retried PATCHs, got %d", gotPatches)
		}
	})
}

func TestCreateSharedDriveStrictStorageFallbackPredicate(t *testing.T) {
	t.Parallel()
	t.Run("storage_405_allows_legacy_fallback", func(t *testing.T) {
		srv := testnas.New(t)
		srv.InjectStatus("/proxy/drive/api/v2/storage", http.StatusMethodNotAllowed)
		defer srv.ClearFaults()

		c := newTestClient(t, srv, testnas.DefaultPassword)
		d, err := c.CreateSharedDrive(context.Background(), "legacy_405", "")
		if err != nil {
			t.Fatalf("expected legacy fallback on storage HTTP 405, got %v", err)
		}
		if d.StoragePoolID != "pool-1" {
			t.Fatalf("expected legacy pool-1, got %q", d.StoragePoolID)
		}
	})

	t.Run("wrong_path_and_non_missing_kinds_rejected", func(t *testing.T) {
		if IsMissingRouteError(&Error{Kind: KindNotFound, Status: http.StatusNotFound, Path: "/api/auth/login"}, storagePath, apiV2Prefix+storagePath) {
			t.Fatal("login 404 must never match storage missing-route predicate")
		}
		if IsMissingRouteError(&Error{Kind: KindUnavailable, Status: http.StatusNotFound, Path: storagePath}, storagePath, apiV2Prefix+storagePath) {
			t.Fatal("KindUnavailable on 404 must never match missing-route predicate")
		}
		if IsMissingRouteError(&Error{Kind: KindContractDrift, Status: http.StatusMethodNotAllowed, Path: storagePath}, storagePath, apiV2Prefix+storagePath) {
			t.Fatal("KindContractDrift on 405 must never match missing-route predicate")
		}
	})

	t.Run("storage_404_mid_body_read_failure_no_fallback_zero_writes", func(t *testing.T) {
		var postCalls int
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/auth/login":
				http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "tok", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
				w.Header().Set("X-CSRF-Token", "csrf-1")
				w.WriteHeader(http.StatusOK)
			case "/proxy/drive/api/v1/drives":
				_ = json.NewEncoder(w).Encode(map[string]any{"drives": []Drive{
					{ID: "d-1", Name: "Media", Type: "shared", Status: "active", StoragePoolID: "pool-1"},
				}})
			case "/proxy/drive/api/v2/storage":
				w.Header().Set("Content-Length", "1024")
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"err":"truncated`))
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
					}
				}
			case "/proxy/drive/api/v1/shared":
				postCalls++
				w.WriteHeader(http.StatusOK)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)

		c, err := New(Config{URL: srv.URL, Username: "u", Password: "p", InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.CreateSharedDrive(context.Background(), "projects", ""); !IsKind(err, KindUnavailable) {
			t.Fatalf("expected KindUnavailable on truncated 404 body (no fallback), got %v", err)
		}
		if postCalls != 0 {
			t.Fatalf("expected zero POST /shared writes on truncated storage 404, got %d", postCalls)
		}
	})

	t.Run("storage_405_oversized_response_no_fallback_zero_writes", func(t *testing.T) {
		var postCalls int
		chunk := strings.Repeat("a", 1<<20)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/auth/login":
				http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "tok", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
				w.Header().Set("X-CSRF-Token", "csrf-1")
				w.WriteHeader(http.StatusOK)
			case "/proxy/drive/api/v1/drives":
				_ = json.NewEncoder(w).Encode(map[string]any{"drives": []Drive{
					{ID: "d-1", Name: "Media", Type: "shared", Status: "active", StoragePoolID: "pool-1"},
				}})
			case "/proxy/drive/api/v2/storage":
				w.WriteHeader(http.StatusMethodNotAllowed)
				for i := 0; i < 33; i++ {
					if _, err := w.Write([]byte(chunk)); err != nil {
						return
					}
				}
			case "/proxy/drive/api/v1/shared":
				postCalls++
				w.WriteHeader(http.StatusOK)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)

		c, err := New(Config{URL: srv.URL, Username: "u", Password: "p", InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.CreateSharedDrive(context.Background(), "projects", ""); !IsKind(err, KindContractDrift) {
			t.Fatalf("expected KindContractDrift on oversized 405 body (no fallback), got %v", err)
		}
		if postCalls != 0 {
			t.Fatalf("expected zero POST /shared writes on oversized storage 405, got %d", postCalls)
		}
	})
}
