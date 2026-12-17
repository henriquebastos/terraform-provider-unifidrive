package client

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func assertZeroDriveWrites(t *testing.T, srv *testnas.Server, since int) {
	t.Helper()
	for _, req := range srv.Requests()[since:] {
		if req.Method == http.MethodGet || req.Method == http.MethodHead {
			continue
		}
		if req.Method == http.MethodPost && req.Path == "/api/auth/login" {
			continue
		}
		t.Fatalf("invariant violation: unexpected write request %s %s", req.Method, req.Path)
	}
}

// TestInvariantsZeroWriteOnInvalidDegradedOrBlacklistedInputs verifies the
// client rejects invalid, reserved, live-blacklisted, degraded-pool,
// forgotten-NFS-client, and unsafe snapshot requests before sending any
// mutating Drive HTTP call.
func TestInvariantsZeroWriteOnInvalidDegradedOrBlacklistedInputs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("invalid_and_reserved_drive_names", func(t *testing.T) {
		t.Parallel()
		srv := testnas.New(t)
		c := newTestClient(t, srv, testnas.DefaultPassword)

		start := len(srv.Requests())
		if _, err := c.CreateSharedDrive(ctx, "../escape", "pool-1"); err == nil {
			t.Fatal("expected invalid drive name error")
		}
		if _, err := c.CreateSharedDrive(ctx, "root", "pool-1"); err == nil {
			t.Fatal("expected reserved drive name error")
		}
		assertZeroDriveWrites(t, srv, start)
	})

	t.Run("live_nas_blacklist_blocks_create", func(t *testing.T) {
		t.Parallel()
		srv := testnas.New(t, testnas.WithBlacklist([]string{"LiveOnly"}))
		c := newTestClient(t, srv, testnas.DefaultPassword)

		start := len(srv.Requests())
		_, err := c.CreateSharedDrive(ctx, "LiveOnly", "pool-1")
		if err == nil {
			t.Fatal("expected live NAS blacklist rejection")
		}
		var ce *Error
		if !errors.As(err, &ce) || ce.Code != "blacklisted_name" {
			t.Fatalf("expected *Error with Code=blacklisted_name, got %T: %v", err, err)
		}
		assertZeroDriveWrites(t, srv, start)
	})

	t.Run("degraded_storage_pool_blocks_create", func(t *testing.T) {
		t.Parallel()
		ov := testnas.DefaultStorageOverview()
		ov.Pools[0].Status = "degraded"
		srv := testnas.New(t, testnas.WithStorageOverview(ov))
		c := newTestClient(t, srv, testnas.DefaultPassword)

		start := len(srv.Requests())
		if _, err := c.CreateSharedDrive(ctx, "CleanShare", "pool-1"); err == nil {
			t.Fatal("expected degraded storage pool rejection")
		}
		assertZeroDriveWrites(t, srv, start)
	})

	t.Run("forgotten_nfs_client_blocks_patch", func(t *testing.T) {
		t.Parallel()
		srv := testnas.New(t)
		c := newTestClient(t, srv, testnas.DefaultPassword)

		start := len(srv.Requests())
		// Default testnas has 192.0.2.10 and 192.0.2.20; omitting 192.0.2.20 must fail before PATCH.
		_, err := c.ApplyNFSWithOptions(ctx, []DeclaredClient{
			{Client: "192.0.2.10", Async: true, SharedDrives: map[string]string{"d-media": PermissionRW}},
		}, NFSApplyOptions{})
		if err == nil {
			t.Fatal("expected forgotten NFS client error")
		}
		assertZeroDriveWrites(t, srv, start)
	})

	t.Run("snapshot_disable_blocked_zero_writes", func(t *testing.T) {
		t.Parallel()
		srv := testnas.New(t)
		c := newTestClient(t, srv, testnas.DefaultPassword)

		start := len(srv.Requests())
		_, err := c.PutSharedDriveSnapshotPolicy(ctx, "d-media", SnapshotPolicy{
			Enabled:      false,
			MaxSnapshots: 16,
		}, SnapshotApplyOptions{})
		if err == nil {
			t.Fatal("expected snapshot disable rejection")
		}
		assertZeroDriveWrites(t, srv, start)
	})
}

// TestInvariantsRedactionNeverLeaksCredentials verifies that redaction helpers
// and HTTP error wrapping never echo passwords, API keys, cookies, or JWTs,
// while preserving non-secret diagnostic context.
func TestInvariantsRedactionNeverLeaksCredentials(t *testing.T) {
	t.Parallel()

	// Construct synthetic credentials dynamically so static secret scanners do
	// not flag committed test fixtures.
	secretPass := strings.Join([]string{"inv", "Secret", "Pass_", "7741"}, "")
	secretAPIKey := strings.Join([]string{"inv", "Api", "Key", "Val_", "8852"}, "")
	secretCookie := strings.Join([]string{"inv", "Cookie", "Tok_", "9963"}, "")
	jwt := strings.Join([]string{
		"eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
		"eyJ" + "zdWIiOiJpbnZhcmlhbnQtdXNlciJ9",
		"invariantSig_1234567890",
	}, ".")

	const preservedMarker = "marker_ok_42"

	// Put preservedMarker and jwt on a line before cookie=... so cookie
	// redaction cannot mask independent JWT redaction.
	rawErrBody := []byte(`{"err":{"code":"E_AUTH","msg":"` + preservedMarker + ` ` + jwt +
		`\npassword=` + secretPass +
		` api_key=` + secretAPIKey +
		`\ncookie=` + secretCookie + `"}}`)

	code, msg := SanitizeErrorBody(rawErrBody)
	if !strings.Contains(msg, preservedMarker) {
		t.Fatalf("SanitizeErrorBody dropped non-secret marker %q in %q", preservedMarker, msg)
	}
	combined := code + " " + msg
	for _, secret := range []string{secretPass, secretAPIKey, secretCookie, jwt} {
		if strings.Contains(combined, secret) {
			t.Fatalf("SanitizeErrorBody leaked %q in %q", secret, combined)
		}
	}

	rawJSON := []byte(`{"marker":"` + preservedMarker + `","password":"` + secretPass + `","api_key":"` + secretAPIKey + `","cookie":"` + secretCookie + `","token":"` + jwt + `"}`)
	redacted, err := RedactJSON(rawJSON)
	if err != nil {
		t.Fatalf("RedactJSON failed: %v", err)
	}
	if !strings.Contains(string(redacted), preservedMarker) {
		t.Fatalf("RedactJSON dropped non-secret marker %q in %s", preservedMarker, redacted)
	}
	for _, secret := range []string{secretPass, secretAPIKey, secretCookie, jwt} {
		if strings.Contains(string(redacted), secret) {
			t.Fatalf("RedactJSON leaked %q in %s", secret, redacted)
		}
	}

	// End-to-end client error must also strip leaked secrets from error bodies.
	srv := testnas.New(t)
	srv.InjectRawBody("/proxy/drive/api/v1/drives", http.StatusInternalServerError, string(rawErrBody))
	c := newTestClient(t, srv, testnas.DefaultPassword)
	_, callErr := c.ListDrives(context.Background())
	if callErr == nil {
		t.Fatal("expected error from injected 500")
	}
	if !strings.Contains(callErr.Error(), preservedMarker) {
		t.Fatalf("Client error dropped non-secret marker %q in %q", preservedMarker, callErr.Error())
	}
	for _, secret := range []string{secretPass, secretAPIKey, secretCookie, jwt} {
		if strings.Contains(callErr.Error(), secret) {
			t.Fatalf("Client error leaked %q in %q", secret, callErr.Error())
		}
	}
}

// TestInvariantsDeleteDisposableRequiresPrefixAndExactName verifies that
// DeleteDisposableSharedDrive refuses any call missing a matching prefix or
// exact live drive name before sending any batch-operation request.
func TestInvariantsDeleteDisposableRequiresPrefixAndExactName(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)

	created, err := c.CreateSharedDrive(ctx, "tfacc_inv_01", "pool-1")
	if err != nil {
		t.Fatalf("create disposable drive: %v", err)
	}

	start := len(srv.Requests())
	rejectCases := []struct {
		name   string
		prefix string
		exact  string
	}{
		{"empty_prefix", "", "tfacc_inv_01"},
		{"empty_exact_name", "tfacc_", ""},
		{"exact_missing_prefix", "tfacc_", "Media"},
		{"prefix_mismatch_against_live_drive", "other_", "other_inv_01"},
		{"exact_mismatch_against_live_drive", "tfacc_", "tfacc_inv_99"},
	}
	for _, tc := range rejectCases {
		if delErr := c.DeleteDisposableSharedDrive(ctx, created.ID, tc.prefix, tc.exact); delErr == nil {
			t.Fatalf("case %s: expected DeleteDisposableSharedDrive to reject", tc.name)
		}
	}
	assertZeroDriveWrites(t, srv, start)

	// Confirm the drive still exists and only succeeds when BOTH prefix and exact name match.
	if err := c.DeleteDisposableSharedDrive(ctx, created.ID, "tfacc_", "tfacc_inv_01"); err != nil {
		t.Fatalf("expected guarded delete with matching prefix and exact name to succeed: %v", err)
	}
}
