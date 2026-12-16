package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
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
	if d.ID != "d-new-projects" || d.Type != "shared" {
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
		wantCreated string
	}{
		{
			name:        "502_but_created",
			setup:       func(s *testnas.Server) { s.FailNextCreateAfterWrite(http.StatusBadGateway) },
			wantKind:    KindAmbiguousWrite,
			wantCreated: "d-new-projects",
		},
		{
			name:        "eof_but_created",
			setup:       func(s *testnas.Server) { s.FailNextCreateAfterWrite(0) },
			wantKind:    KindAmbiguousWrite,
			wantCreated: "d-new-projects",
		},
		{
			name:        "502_not_created",
			setup:       func(s *testnas.Server) { s.InjectStatus("/proxy/drive/api/v1/shared", http.StatusBadGateway) },
			wantKind:    KindUnavailable,
			wantCreated: "",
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
			if ce.CreatedID != tc.wantCreated {
				t.Fatalf("CreatedID = %q, want %q", ce.CreatedID, tc.wantCreated)
			}
			if tc.wantCreated != "" && !strings.Contains(ce.Detail, "import") {
				t.Fatalf("expected import guidance in Detail, got %q", ce.Detail)
			}
			// Exactly 2 ListDrives calls: 1 pre-flight + 1 reconciliation check.
			listCalls := 0
			for _, req := range srv.Requests() {
				if req.Method == http.MethodGet && req.Path == "/proxy/drive/api/v1/drives" {
					listCalls++
				}
			}
			if listCalls != 2 {
				t.Fatalf("expected exactly 2 ListDrives calls (pre-flight + 1 check), got %d", listCalls)
			}
		})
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
