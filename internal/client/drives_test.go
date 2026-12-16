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
		"dataSync": "standard", "recordSize": "128K", "compressionLevel": "lz4", "deduplication": "off",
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

func TestCreateSharedDriveRejected(t *testing.T) {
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
	ds := []Drive{
		{ID: "a", Name: "A", Type: "shared", StoragePoolID: "p1"},
		{ID: "b", Name: "B", Type: "shared", StoragePoolID: "p2"},
	}
	if _, _, err := PlanCreateSharedDrive(ds, "C", ""); err == nil || !strings.Contains(err.Error(), "set storage_pool_id") {
		t.Fatalf("expected a rejection, got %v", err)
	}
	if p, m, err := PlanCreateSharedDrive(ds, "C", "p2"); err != nil || p != "p2" || m.ID != "b" {
		t.Fatalf("expected p2: %v %v %v", p, m, err)
	}
}

// A 400 without an {err} envelope keeps its body in the error.
func TestCreateSharedDrive400KeepsBody(t *testing.T) {
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	_, err := c.CreateSharedDrive(context.Background(), "reject_400", "")
	if err == nil || !strings.Contains(err.Error(), "HTTP 400") || !strings.Contains(err.Error(), "invalid shared drive name") {
		t.Fatalf("expected the 400 body in the error, got %v", err)
	}
}

func TestSanitizeErrorBodyIsTruncatedAndAllowListed(t *testing.T) {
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
	for _, n := range []string{"projects", "Media", "media", "backups", "scratch", "a.b", strings.Repeat("a", 63)} {
		if err := ValidateSharedDriveName(n); err != nil {
			t.Fatalf("%q rejected: %v", n, err)
		}
	}
}

func TestLookupDriveByIDNotFoundVsIdentityMismatch(t *testing.T) {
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
				if !strings.Contains(ce.Detail, "import") {
					t.Fatalf("expected import guidance in Detail, got %q", ce.Detail)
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
	// End-to-end: preflight GET /drives succeeds, POST /shared returns 502,
	// and reconciliation GET /drives returns 503 -> must return KindAmbiguousWrite.
	var listCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/auth/login":
			http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "s1", Path: "/"})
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
			http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "s-fresh", Path: "/"})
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
