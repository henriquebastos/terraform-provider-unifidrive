package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func mapEnv(vals map[string]string) func(string) string {
	return func(k string) string { return vals[k] }
}

func TestRunProbeSessionReadOnlyAndRedaction(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)

	// Inject realistic candidate endpoints with sensitive data, 500 error, and non-JSON HTML 404.
	const (
		secretPass     = "super-secret-pass-98765"
		secretJWT      = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c" //nolint:gosec // G101: synthetic redaction test fixture
		secretEmail    = "alice@private.example.com"
		secretMAC      = "aa:bb:cc:dd:ee:ff" //nolint:gosec // G101: synthetic redaction test fixture
		secretSerial   = "SN-UNAS-987654321"
		secretRecovery = "RECOV-KEY-ABCDEF123456" //nolint:gosec // G101: synthetic redaction test fixture
		secretAPIKey   = "ak_live_1234567890abcdef1234567890abcdef1234567890abcdef"
	)
	srv.InjectRawBody("/proxy/drive/api/v1/users", http.StatusOK, `{
		"err": null,
		"type": "list",
		"data": {
			"users": [{
				"id": "u-1",
				"name": "alice",
				"email": "`+secretEmail+`",
				"password": "`+secretPass+`",
				"recoveryKey": "`+secretRecovery+`",
				"apiKey": "`+secretAPIKey+`",
				"macAddress": "`+secretMAC+`",
				"serial": "`+secretSerial+`",
				"note": "Authorization: Bearer `+secretJWT+`"
			}]
		}
	}`)
	srv.InjectStatus("/proxy/drive/api/v1/snapshots", http.StatusInternalServerError)
	srv.InjectRawBody("/proxy/drive/api/v1/services/smb", http.StatusNotFound, `<html><body>404 Not Found</body></html>`)

	caFile := filepath.Join(t.TempDir(), "nas-ca.pem")
	if err := os.WriteFile(caFile, srv.CAPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(t.TempDir(), "out")

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--out", outDir, "--redact-ips=true"}, mapEnv(map[string]string{
		envURL:        srv.URL(),
		envUsername:   testnas.DefaultUsername,
		envPassword:   testnas.DefaultPassword,
		envCACertFile: caFile,
	}), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d; stderr=%s", code, stderr.String())
	}

	// Strictly read-only: ZERO writes to Drive routes; only POST allowed is /api/auth/login.
	for _, req := range srv.Requests() {
		if req.Method == http.MethodGet {
			continue
		}
		if req.Method == http.MethodPost && req.Path == "/api/auth/login" {
			continue
		}
		t.Fatalf("probe issued non-read-only request: %+v", req)
	}
	if len(srv.Creates()) != 0 || len(srv.Renames()) != 0 || len(srv.Patches()) != 0 || len(srv.OtherWrites()) != 0 {
		t.Fatalf("probe mutated NAS state: creates=%d renames=%d patches=%d others=%d",
			len(srv.Creates()), len(srv.Renames()), len(srv.Patches()), len(srv.OtherWrites()))
	}

	// Verify probe-summary.json.
	summaryBytes, err := os.ReadFile(filepath.Join(outDir, "probe-summary.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report SummaryReport
	if err := json.Unmarshal(summaryBytes, &report); err != nil {
		t.Fatalf("unmarshal probe-summary.json: %v", err)
	}
	if !report.ReadOnly || report.AuthMode != "session" || !report.RedactIPs {
		t.Fatalf("unexpected report header: %+v", report)
	}
	if report.Total != len(DefaultEndpoints()) {
		t.Fatalf("total=%d, want %d", report.Total, len(DefaultEndpoints()))
	}

	byName := make(map[string]EndpointReport, len(report.Endpoints))
	for _, ep := range report.Endpoints {
		byName[ep.Name] = ep
	}
	if !byName["v2_device_info"].Supported || byName["v2_device_info"].EnvelopeShape != "unwrapped" {
		t.Fatalf("unexpected v2_device_info: %+v", byName["v2_device_info"])
	}
	if !byName["v2_storage"].Supported {
		t.Fatalf("unexpected v2_storage: %+v", byName["v2_storage"])
	}
	if !byName["v1_drives"].Supported || byName["v1_drives"].EnvelopeShape != "unwrapped" {
		t.Fatalf("unexpected v1_drives: %+v", byName["v1_drives"])
	}
	if !byName["v1_nfs_advanced_settings"].Supported || byName["v1_nfs_advanced_settings"].EnvelopeShape != "enveloped" {
		t.Fatalf("unexpected v1_nfs_advanced_settings: %+v", byName["v1_nfs_advanced_settings"])
	}
	if byName["v1_snapshots"].Status != http.StatusInternalServerError || byName["v1_snapshots"].Supported {
		t.Fatalf("expected graceful 500 on v1_snapshots: %+v", byName["v1_snapshots"])
	}
	if byName["v1_services_smb"].Status != http.StatusNotFound || byName["v1_services_smb"].EnvelopeShape != "non-json" || byName["v1_services_smb"].FixtureFile != "" {
		t.Fatalf("expected non-json 404 without fixture on v1_services_smb: %+v", byName["v1_services_smb"])
	}

	// Verify probe-summary.md exists and contains markdown table.
	mdBytes, err := os.ReadFile(filepath.Join(outDir, "probe-summary.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mdBytes), "# UniFi Drive Read-Only Probe Summary") || !strings.Contains(string(mdBytes), "`v1_drives`") {
		t.Fatalf("unexpected markdown summary:\n%s", string(mdBytes))
	}

	// Scan EVERY file written under outDir to guarantee zero secret/PII/IP leaks.
	forbidden := []string{
		testnas.DefaultPassword,
		secretPass,
		secretJWT,
		secretEmail,
		secretMAC,
		secretSerial,
		secretRecovery,
		secretAPIKey,
		"192.0.2.20",
		"192.0.2.10",
		srv.URL(),
	}
	outRoot, err := os.OpenRoot(outDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = outRoot.Close() }()
	var scanned int
	err = filepath.WalkDir(outDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		scanned++
		rel, relErr := filepath.Rel(outDir, path)
		if relErr != nil {
			return relErr
		}
		data, readErr := outRoot.ReadFile(rel)
		if readErr != nil {
			return readErr
		}
		content := string(data)
		for _, needle := range forbidden {
			if strings.Contains(content, needle) {
				t.Errorf("secret/PII %q leaked into %s", needle, path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned < 6 {
		t.Fatalf("expected fixtures + summaries to be written, scanned only %d files", scanned)
	}

	// Confirm the redacted users fixture still preserves valid JSON and redaction markers.
	usersFixture, err := os.ReadFile(filepath.Join(outDir, "fixtures", "v1_users.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(usersFixture) || !strings.Contains(string(usersFixture), "[REDACTED]") {
		t.Fatalf("unexpected redacted users fixture:\n%s", string(usersFixture))
	}
}

func TestRunProbeAPIKeyMode(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t, testnas.WithAPIKeyV1Drives500(true))
	outDir := filepath.Join(t.TempDir(), "out-apikey")

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--out", outDir, "--redact-ips=false", "--timeout", "10s"}, mapEnv(map[string]string{
		envURL:       srv.URL(),
		envAPIKey:    testnas.DefaultAPIKey,
		envCACertPEM: string(srv.CAPEM()),
	}), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d; stderr=%s", code, stderr.String())
	}

	// In API key mode, ZERO non-GET requests (not even /api/auth/login) are issued.
	for _, req := range srv.Requests() {
		if req.Method != http.MethodGet {
			t.Fatalf("API key probe sent non-GET request: %+v", req)
		}
	}
	if srv.LoginAttempts() != 0 {
		t.Fatalf("expected 0 login attempts in API key mode, got %d", srv.LoginAttempts())
	}

	summaryBytes, err := os.ReadFile(filepath.Join(outDir, "probe-summary.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(summaryBytes), testnas.DefaultAPIKey) {
		t.Fatal("API key leaked into probe-summary.json")
	}

	var report SummaryReport
	if err := json.Unmarshal(summaryBytes, &report); err != nil {
		t.Fatal(err)
	}
	if report.AuthMode != "api_key" || report.Succeeded != 5 {
		t.Fatalf("expected api_key mode with 5 supported endpoints (matching UNAS Pro hardware), got mode=%s succeeded=%d", report.AuthMode, report.Succeeded)
	}

	byName := make(map[string]EndpointReport, len(report.Endpoints))
	for _, ep := range report.Endpoints {
		byName[ep.Name] = ep
	}
	for _, name := range []string{"v2_device_info", "v2_storage", "v2_unifi_users", "v2_unifi_user_groups", "v1_blacklist"} {
		if byName[name].Status != http.StatusOK || !byName[name].Supported {
			t.Fatalf("expected 200/supported on %s under api_key: %+v", name, byName[name])
		}
	}
	if byName["v1_drives"].Status != http.StatusInternalServerError {
		t.Fatalf("expected 500 on v1_drives, got %+v", byName["v1_drives"])
	}
	if byName["v1_nfs_advanced_settings"].Status != http.StatusForbidden || !strings.Contains(byName["v1_nfs_advanced_settings"].EnvelopeErrMsg, "invalid auth user ID") {
		t.Fatalf("expected 403 invalid auth user ID on v1_nfs_advanced_settings, got %+v", byName["v1_nfs_advanced_settings"])
	}
}

func TestRunProbeCLIConfigAndAuthFailure(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)

	// --version succeeds without env vars.
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"--version"}, mapEnv(nil), &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "unifidrive-probe") {
		t.Fatalf("unexpected --version result: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// Missing URL fails cleanly.
	stdout.Reset()
	stderr.Reset()
	if code := run(context.Background(), []string{"--out", t.TempDir()}, mapEnv(nil), &stdout, &stderr); code != 1 {
		t.Fatalf("expected exit 1 for missing config, got %d", code)
	}

	// Mutually exclusive CA env vars rejected.
	stdout.Reset()
	stderr.Reset()
	if code := run(context.Background(), []string{"--out", t.TempDir()}, mapEnv(map[string]string{
		envURL:        srv.URL(),
		envAPIKey:     testnas.DefaultAPIKey,
		envCACertFile: "/tmp/a.pem",
		envCACertPEM:  string(srv.CAPEM()),
	}), &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "mutually exclusive") {
		t.Fatalf("expected exit 1 for mutually exclusive CA env vars, got code=%d stderr=%q", code, stderr.String())
	}

	// Invalid bool/timeout env vars rejected.
	stdout.Reset()
	stderr.Reset()
	if code := run(context.Background(), []string{"--out", t.TempDir()}, mapEnv(map[string]string{
		envURL:                srv.URL(),
		envAPIKey:             testnas.DefaultAPIKey,
		envInsecureSkipVerify: "maybe",
	}), &stdout, &stderr); code != 1 {
		t.Fatalf("expected exit 1 for invalid insecure flag, got %d", code)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run(context.Background(), []string{"--out", t.TempDir()}, mapEnv(map[string]string{
		envURL:     srv.URL(),
		envAPIKey:  testnas.DefaultAPIKey,
		envTimeout: "not-a-duration",
	}), &stdout, &stderr); code != 1 {
		t.Fatalf("expected exit 1 for invalid timeout, got %d", code)
	}

	// Wrong session password fails with exit 1 and NEVER leaks password to stderr or files.
	outDir := filepath.Join(t.TempDir(), "bad-auth")
	badPass := "wrong-top-secret-password"
	stdout.Reset()
	stderr.Reset()
	code := run(context.Background(), []string{"--out", outDir}, mapEnv(map[string]string{
		envURL:       srv.URL(),
		envUsername:  testnas.DefaultUsername,
		envPassword:  badPass,
		envCACertPEM: string(srv.CAPEM()),
	}), &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit 1 on failed login, got %d", code)
	}
	if strings.Contains(stderr.String(), badPass) || strings.Contains(stdout.String(), badPass) {
		t.Fatal("password leaked into CLI output")
	}
	summaryBytes, err := os.ReadFile(filepath.Join(outDir, "probe-summary.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(summaryBytes), badPass) {
		t.Fatal("password leaked into probe-summary.json")
	}
}

func TestRunProbeSilentCLIErrorsAndExplicitTimeoutValidation(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	outDir := t.TempDir()

	// 1. Invalid flag value must NEVER be echoed to stderr.
	const flagSecret = "flag-secret-value-999"
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--timeout=" + flagSecret}, mapEnv(nil), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("expected exit 2 on invalid flag, got %d", code)
	}
	if strings.Contains(stderr.String(), flagSecret) || strings.Contains(stdout.String(), flagSecret) {
		t.Fatalf("invalid flag value leaked: stderr=%q", stderr.String())
	}

	// 2. Unexpected positional argument must NEVER be echoed to stderr.
	const posSecret = "positional-secret-token-777"
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{"--out", outDir, posSecret}, mapEnv(nil), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("expected exit 2 on positional arg, got %d", code)
	}
	if strings.Contains(stderr.String(), posSecret) || strings.Contains(stdout.String(), posSecret) {
		t.Fatalf("positional argument value leaked: stderr=%q", stderr.String())
	}

	// 3. Invalid env var values must NEVER be echoed to stderr.
	const envSecret = "env-secret-value-888"
	for _, tc := range []struct {
		name string
		env  map[string]string
	}{
		{
			name: "bad_insecure_bool",
			env: map[string]string{
				envURL:                srv.URL(),
				envAPIKey:             testnas.DefaultAPIKey,
				envInsecureSkipVerify: envSecret,
			},
		},
		{
			name: "bad_timeout_env",
			env: map[string]string{
				envURL:     srv.URL(),
				envAPIKey:  testnas.DefaultAPIKey,
				envTimeout: envSecret,
			},
		},
		{
			name: "bad_ca_file",
			env: map[string]string{
				envURL:        srv.URL(),
				envAPIKey:     testnas.DefaultAPIKey,
				envCACertFile: "/nonexistent/" + envSecret + ".pem",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stdout.Reset()
			stderr.Reset()
			c := run(context.Background(), []string{"--out", outDir}, mapEnv(tc.env), &stdout, &stderr)
			if c != 1 {
				t.Fatalf("expected exit 1, got %d", c)
			}
			if strings.Contains(stderr.String(), envSecret) || strings.Contains(stdout.String(), envSecret) {
				t.Fatalf("env var value leaked into output: stderr=%q", stderr.String())
			}
		})
	}

	// 4. Explicit --timeout=0s or negative must be rejected even if UNIFIDRIVE_TIMEOUT is valid.
	for _, rawTimeout := range []string{"0s", "-5s", "2s", "500s"} {
		stdout.Reset()
		stderr.Reset()
		code = run(context.Background(), []string{"--out", outDir, "--timeout=" + rawTimeout}, mapEnv(map[string]string{
			envURL:       srv.URL(),
			envAPIKey:    testnas.DefaultAPIKey,
			envCACertPEM: string(srv.CAPEM()),
			envTimeout:   "15s",
		}), &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit 1 for explicit --timeout=%s, got %d", rawTimeout, code)
		}
	}
}

func TestRunProbeSupportedClassificationSummaryRedactionAndPermissions(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	// 200 HTML must NOT be classified as Supported.
	srv.InjectRawBody("/proxy/drive/api/v1/services", http.StatusOK, `<html><body>login portal</body></html>`)
	// 200 JSON with non-null err (even without msg string) must NOT be classified as Supported.
	srv.InjectRawBody("/proxy/drive/api/v1/blacklist", http.StatusOK, `{"err":{"code":5001},"type":"single|pipe 192.0.2.99","data":null}`)
	// 403 JSON with IP in err.msg must redact IP in summary when --redact-ips=true.
	srv.InjectRawBody("/proxy/drive/api/v1/links", http.StatusForbidden, `{"err":{"code":"DENIED","msg":"blocked client 198.51.100.42 and fe80::1 | note"},"type":"err|box","data":null}`)

	outDir := filepath.Join(t.TempDir(), "secure-out")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Pre-create probe-summary.json with looser 0644 mode to confirm atomic rename enforces 0600.
	summaryPath := filepath.Join(outDir, "probe-summary.json")
	if err := os.WriteFile(summaryPath, []byte("{}"), 0o644); err != nil { //nolint:gosec // G306: intentionally creates looser permissions to verify probe tightens file mode to 0600
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--out", outDir, "--redact-ips=true"}, mapEnv(map[string]string{
		envURL:       srv.URL(),
		envUsername:  testnas.DefaultUsername,
		envPassword:  testnas.DefaultPassword,
		envCACertPEM: string(srv.CAPEM()),
	}), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d; stderr=%s", code, stderr.String())
	}

	// Verify directory permissions are 0700 and file permissions are 0600.
	for _, dir := range []string{outDir, filepath.Join(outDir, "fixtures")} {
		info, err := os.Lstat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o700 {
			t.Fatalf("dir %s perm = %o, want 0700", dir, perm)
		}
	}
	for _, f := range []string{
		summaryPath,
		filepath.Join(outDir, "probe-summary.md"),
		filepath.Join(outDir, "fixtures", "v2_device_info.json"),
	} {
		info, err := os.Lstat(f)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("file %s perm = %o, want 0600", f, perm)
		}
	}

	// Verify Supported classification and summary IP redaction + Markdown pipe escaping.
	rawJSON, err := os.ReadFile(summaryPath)
	if err != nil {
		t.Fatal(err)
	}
	rawMD, err := os.ReadFile(filepath.Join(outDir, "probe-summary.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, leakedIP := range []string{"192.0.2.99", "198.51.100.42", "fe80::1"} {
		if strings.Contains(string(rawJSON), leakedIP) {
			t.Fatalf("IP %q leaked into probe-summary.json:\n%s", leakedIP, rawJSON)
		}
		if strings.Contains(string(rawMD), leakedIP) {
			t.Fatalf("IP %q leaked into probe-summary.md:\n%s", leakedIP, rawMD)
		}
	}
	if !strings.Contains(string(rawMD), `single\|pipe`) || !strings.Contains(string(rawMD), `err\|box`) {
		t.Fatalf("expected pipe characters escaped in probe-summary.md:\n%s", rawMD)
	}

	var report SummaryReport
	if err := json.Unmarshal(rawJSON, &report); err != nil {
		t.Fatal(err)
	}
	byName := make(map[string]EndpointReport, len(report.Endpoints))
	for _, ep := range report.Endpoints {
		byName[ep.Name] = ep
	}
	if byName["v1_services"].Supported {
		t.Fatalf("200 HTML must not be Supported: %+v", byName["v1_services"])
	}
	if byName["v1_blacklist"].Supported || !byName["v1_blacklist"].EnvelopeHasError {
		t.Fatalf("200 JSON with non-null err must not be Supported: %+v", byName["v1_blacklist"])
	}
}

func TestRunProbeRejectsSymlinksAndSurfacesArtifactWriteErrors(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	base := t.TempDir()

	// 1. Symlink output directory rejected cleanly.
	realDir := filepath.Join(base, "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(base, "link-out")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--out", linkDir}, mapEnv(map[string]string{
		envURL:       srv.URL(),
		envAPIKey:    testnas.DefaultAPIKey,
		envCACertPEM: string(srv.CAPEM()),
	}), &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit 1 for symlink outDir, got %d", code)
	}

	// 2. Symlink fixture destination fails artifact write (exit 1) while still probing remaining endpoints.
	outDir := filepath.Join(base, "out-with-bad-fixture")
	fixturesDir := filepath.Join(outDir, "fixtures")
	if err := os.MkdirAll(fixturesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(base, "do-not-overwrite.txt")
	if err := os.WriteFile(target, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(fixturesDir, "v2_device_info.json")); err != nil {
		t.Fatal(err)
	}

	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{"--out", outDir}, mapEnv(map[string]string{
		envURL:       srv.URL(),
		envAPIKey:    testnas.DefaultAPIKey,
		envCACertPEM: string(srv.CAPEM()),
	}), &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit 1 when a fixture fails to write, got %d; stderr=%s", code, stderr.String())
	}
	// Symlink target must remain untouched.
	gotTarget, err := os.ReadFile(target)
	if err != nil || string(gotTarget) != "untouched" {
		t.Fatalf("symlink target was modified: %q err=%v", gotTarget, err)
	}
	// Remaining endpoints (like v2_storage) must STILL have been probed and written.
	if _, err := os.Stat(filepath.Join(fixturesDir, "v2_storage.json")); err != nil {
		t.Fatalf("expected remaining endpoint fixture v2_storage.json to be written: %v", err)
	}
}

type fakeProber struct {
	mode client.AuthMode
	fn   func(ctx context.Context, path string) (client.ProbeResult, error)
}

func (f fakeProber) AuthMode() client.AuthMode { return f.mode }
func (f fakeProber) ProbeGET(ctx context.Context, p string) (client.ProbeResult, error) {
	return f.fn(ctx, p)
}

func TestRunProbeAcceptsNarrowProberInterface(t *testing.T) {
	t.Parallel()
	outDir := filepath.Join(t.TempDir(), "probe-fake")
	fp := fakeProber{
		mode: client.AuthModeAPIKey,
		fn: func(_ context.Context, p string) (client.ProbeResult, error) {
			return client.ProbeResult{
				Path:        p,
				Status:      http.StatusOK,
				ContentType: "application/json",
				RawSize:     14,
				IsJSON:      true,
				Body:        json.RawMessage(`{"ok":true}`),
			}, nil
		},
	}

	report, err := RunProbe(context.Background(), fp, RunOptions{
		OutDir: outDir,
		Endpoints: []EndpointSpec{
			{Name: "custom_check", Category: "system", Path: "/proxy/drive/api/v2/systems/device-info"},
		},
	})
	if err != nil {
		t.Fatalf("RunProbe: %v", err)
	}
	if report.AuthMode != string(client.AuthModeAPIKey) || report.Succeeded != 1 || report.Total != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
}

func TestBuildClientConfigInjectedReadFile(t *testing.T) {
	t.Parallel()
	var seenPath string
	cfg, err := buildClientConfig(
		mapEnv(map[string]string{
			envURL:        "https://nas.example.local",
			envAPIKey:     testnas.DefaultAPIKey,
			envCACertFile: "/virtual/ca/../ca.pem",
		}),
		func(p string) ([]byte, error) {
			seenPath = p
			return []byte("FAKE-PEM"), nil
		},
		0,
		false,
	)
	if err != nil {
		t.Fatalf("buildClientConfig: %v", err)
	}
	if seenPath != filepath.FromSlash("/virtual/ca.pem") {
		t.Fatalf("readFile path = %q, want %q", seenPath, filepath.FromSlash("/virtual/ca.pem"))
	}
	if string(cfg.CAPEM) != "FAKE-PEM" {
		t.Fatalf("CAPEM = %q, want FAKE-PEM", string(cfg.CAPEM))
	}

	_, err = buildClientConfig(
		mapEnv(map[string]string{
			envURL:        "https://nas.example.local",
			envAPIKey:     testnas.DefaultAPIKey,
			envCACertFile: "/virtual/missing.pem",
		}),
		func(string) ([]byte, error) {
			return nil, errors.New("boom")
		},
		0,
		false,
	)
	if err == nil ||
		!strings.Contains(err.Error(), envCACertFile) ||
		strings.Contains(err.Error(), "/virtual/missing.pem") ||
		strings.Contains(err.Error(), filepath.FromSlash("/virtual/missing.pem")) ||
		strings.Contains(err.Error(), "missing.pem") {
		t.Fatalf("expected sanitized readFile error referencing %s without path, got: %v", envCACertFile, err)
	}
}

func TestRunProbeRejectsTypedNilClientWithoutCreatingOutDir(t *testing.T) {
	t.Parallel()
	outDir := filepath.Join(t.TempDir(), "should-not-exist")
	var nilClient *client.Client
	_, err := RunProbe(context.Background(), nilClient, RunOptions{OutDir: outDir})
	if err == nil || !strings.Contains(err.Error(), "nil client") {
		t.Fatalf("expected nil client error, got: %v", err)
	}
	if _, statErr := os.Stat(outDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected OutDir not to be created on typed-nil client, stat err=%v", statErr)
	}
}
