package main

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

// TestInvariantsRunProbeStrictlyReadOnly verifies RunProbe never issues any
// POST/PATCH/PUT/DELETE Drive API call (only GET plus optional POST /api/auth/login
// under session auth) and writes artifacts atomically with mode 0600.
func TestInvariantsRunProbeStrictlyReadOnly(t *testing.T) {
	t.Parallel()

	modes := []struct {
		name   string
		cfgFor func(*testnas.Server) client.Config
	}{
		{
			name: "session_auth",
			cfgFor: func(srv *testnas.Server) client.Config {
				return client.Config{
					URL:      srv.URL(),
					Username: testnas.DefaultUsername,
					Password: testnas.DefaultPassword,
					CAPEM:    srv.CAPEM(),
				}
			},
		},
		{
			name: "api_key_auth",
			cfgFor: func(srv *testnas.Server) client.Config {
				return client.Config{
					URL:    srv.URL(),
					APIKey: testnas.DefaultAPIKey,
					CAPEM:  srv.CAPEM(),
				}
			},
		},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := testnas.New(t)
			c, err := client.New(tc.cfgFor(srv))
			if err != nil {
				t.Fatalf("client.New: %v", err)
			}

			outDir := filepath.Join(t.TempDir(), "probe-out")
			report, err := RunProbe(context.Background(), c, RunOptions{
				OutDir:    outDir,
				RedactIPs: true,
			})
			if err != nil {
				t.Fatalf("RunProbe: %v", err)
			}
			if !report.ReadOnly {
				t.Fatal("expected report.ReadOnly = true")
			}

			for _, req := range srv.Requests() {
				if req.Method == http.MethodGet {
					continue
				}
				if tc.name == "session_auth" && req.Method == http.MethodPost && req.Path == "/api/auth/login" {
					continue
				}
				t.Fatalf("read-only invariant violated: unexpected HTTP %s %s", req.Method, req.Path)
			}
			if len(srv.Creates()) != 0 || len(srv.Patches()) != 0 || len(srv.Renames()) != 0 || len(srv.OtherWrites()) != 0 {
				t.Fatalf("read-only invariant violated: server recorded writes (creates=%d patches=%d renames=%d other=%d)",
					len(srv.Creates()), len(srv.Patches()), len(srv.Renames()), len(srv.OtherWrites()))
			}

			for _, rel := range []string{"probe-summary.json", "probe-summary.md"} {
				info, statErr := os.Stat(filepath.Join(outDir, rel))
				if statErr != nil {
					t.Fatalf("stat %s: %v", rel, statErr)
				}
				if perm := info.Mode().Perm(); perm != 0o600 {
					t.Fatalf("%s perm = %o, want 0600", rel, perm)
				}
			}
		})
	}
}
