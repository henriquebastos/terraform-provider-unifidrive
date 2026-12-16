package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func mapEnv(vals map[string]string) func(string) string {
	return func(k string) string { return vals[k] }
}

func TestRunProbeSessionReadOnlyAndRedaction(t *testing.T) {
	srv := testnas.New(t)

	// Inject realistic candidate endpoints with sensitive data, 500 error, and non-JSON HTML 404.
	const (
		secretPass     = "super-secret-pass-98765"
		secretJWT      = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
		secretEmail    = "alice@private.example.com"
		secretMAC      = "aa:bb:cc:dd:ee:ff"
		secretSerial   = "SN-UNAS-987654321"
		secretRecovery = "RECOV-KEY-ABCDEF123456"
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
	var scanned int
	err = filepath.WalkDir(outDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		scanned++
		data, readErr := os.ReadFile(path)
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
	if report.AuthMode != "api_key" || report.Succeeded != 2 {
		t.Fatalf("expected api_key mode with 2 supported v2 endpoints, got mode=%s succeeded=%d", report.AuthMode, report.Succeeded)
	}

	byName := make(map[string]EndpointReport, len(report.Endpoints))
	for _, ep := range report.Endpoints {
		byName[ep.Name] = ep
	}
	if byName["v2_device_info"].Status != http.StatusOK || byName["v2_storage"].Status != http.StatusOK {
		t.Fatalf("expected 200 on v2 routes: device=%+v storage=%+v", byName["v2_device_info"], byName["v2_storage"])
	}
	if byName["v1_drives"].Status != http.StatusInternalServerError {
		t.Fatalf("expected 500 on v1_drives, got %+v", byName["v1_drives"])
	}
	if byName["v1_nfs_advanced_settings"].Status != http.StatusForbidden || !strings.Contains(byName["v1_nfs_advanced_settings"].EnvelopeErrMsg, "invalid auth user ID") {
		t.Fatalf("expected 403 invalid auth user ID on v1_nfs_advanced_settings, got %+v", byName["v1_nfs_advanced_settings"])
	}
}

func TestRunProbeCLIConfigAndAuthFailure(t *testing.T) {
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
