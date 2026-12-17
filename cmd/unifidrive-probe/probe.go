package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

// prober is the narrow, read-only client surface required by RunProbe.
type prober interface {
	AuthMode() client.AuthMode
	ProbeGET(context.Context, string) (client.ProbeResult, error)
}

var _ prober = (*client.Client)(nil)

// EndpointSpec describes one strictly read-only GET endpoint to probe.
type EndpointSpec struct {
	Name     string `json:"name"`
	Category string `json:"category"`
	Path     string `json:"path"`
}

// DefaultEndpoints returns the candidate read-only UniFi Drive / UniFi OS
// endpoints inspected during the hardware contract checkpoint.
func DefaultEndpoints() []EndpointSpec {
	return []EndpointSpec{
		{Name: "v2_device_info", Category: "system", Path: "/proxy/drive/api/v2/systems/device-info"},
		{Name: "v2_storage", Category: "storage", Path: "/proxy/drive/api/v2/storage"},
		{Name: "v1_drives", Category: "drives", Path: "/proxy/drive/api/v1/drives?expand=*,groups&includeNFSIsolated=true"},
		{Name: "v1_nfs_advanced_settings", Category: "nfs", Path: "/proxy/drive/api/v1/services/nfs/advanced-settings"},
		{Name: "v1_services", Category: "services", Path: "/proxy/drive/api/v1/services"},
		{Name: "v1_services_smb", Category: "smb", Path: "/proxy/drive/api/v1/services/smb"},
		{Name: "v1_services_smb_advanced_settings", Category: "smb", Path: "/proxy/drive/api/v1/services/smb/advanced-settings"},
		{Name: "v1_systems_snapshot", Category: "snapshots", Path: "/proxy/drive/api/v1/systems/snapshot"},
		{Name: "v1_snapshots", Category: "snapshots", Path: "/proxy/drive/api/v1/snapshots"},
		{Name: "v1_users", Category: "identities", Path: "/proxy/drive/api/v1/users"},
		{Name: "v1_groups", Category: "identities", Path: "/proxy/drive/api/v1/groups"},
		{Name: "v2_unifi_users", Category: "identities", Path: "/proxy/users/api/v2/users"},
		{Name: "v2_unifi_user_groups", Category: "identities", Path: "/proxy/users/api/v2/user_groups"},
		{Name: "v1_blacklist", Category: "validation", Path: "/proxy/drive/api/v1/blacklist"},
		{Name: "v1_shared_links", Category: "sharing", Path: "/proxy/drive/api/v1/shared/links"},
		{Name: "v1_links", Category: "sharing", Path: "/proxy/drive/api/v1/links"},
	}
}

// EndpointReport records the sanitized observation of a single GET probe.
type EndpointReport struct {
	Name             string   `json:"name"`
	Category         string   `json:"category"`
	Path             string   `json:"path"`
	Status           int      `json:"status"`
	Supported        bool     `json:"supported"`
	ContentType      string   `json:"content_type,omitempty"`
	IsJSON           bool     `json:"is_json"`
	EnvelopeShape    string   `json:"envelope_shape"`
	EnvelopeType     string   `json:"envelope_type,omitempty"`
	EnvelopeHasError bool     `json:"envelope_has_error,omitempty"`
	EnvelopeErrCode  string   `json:"envelope_err_code,omitempty"`
	EnvelopeErrMsg   string   `json:"envelope_err_msg,omitempty"`
	TopLevelKeys     []string `json:"top_level_keys,omitempty"`
	RawSize          int      `json:"raw_size"`
	FixtureFile      string   `json:"fixture_file,omitempty"`
	Error            string   `json:"error,omitempty"`
	ArtifactError    string   `json:"artifact_error,omitempty"`
}

// SummaryReport is written to probe-summary.json and rendered to probe-summary.md.
type SummaryReport struct {
	GeneratedAt string           `json:"generated_at"`
	ToolVersion string           `json:"tool_version"`
	ReadOnly    bool             `json:"read_only"`
	AuthMode    string           `json:"auth_mode"`
	RedactIPs   bool             `json:"redact_ips"`
	Total       int              `json:"total"`
	Succeeded   int              `json:"succeeded"`
	Endpoints   []EndpointReport `json:"endpoints"`
}

// RunOptions controls a read-only probe execution.
type RunOptions struct {
	OutDir    string
	RedactIPs bool
	Endpoints []EndpointSpec
	Now       func() time.Time
}

// RunProbe executes read-only GET probes across all configured endpoints,
// writes redacted JSON fixtures to <OutDir>/fixtures/, and saves
// probe-summary.json and probe-summary.md.
//
// It handles 403/404/500 and per-endpoint errors gracefully without aborting
// the remaining probes. Local fixture or summary write failures are tracked
// separately and returned as an error after all endpoints finish so callers
// exit non-zero on artifact loss.
func RunProbe(ctx context.Context, c prober, opts RunOptions) (SummaryReport, error) {
	if c == nil {
		return SummaryReport{}, errors.New("unifidrive-probe: nil client")
	}
	if rc, ok := c.(*client.Client); ok && rc == nil {
		return SummaryReport{}, errors.New("unifidrive-probe: nil client")
	}
	outDir := strings.TrimSpace(opts.OutDir)
	if outDir == "" {
		return SummaryReport{}, errors.New("unifidrive-probe: output directory (--out) is required")
	}
	endpoints := opts.Endpoints
	if len(endpoints) == 0 {
		endpoints = DefaultEndpoints()
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	if err := ensureSecureDir(outDir); err != nil {
		return SummaryReport{}, fmt.Errorf("prepare output directory: %w", err)
	}
	fixturesDir := filepath.Join(outDir, "fixtures")
	if err := ensureSecureDir(fixturesDir); err != nil {
		return SummaryReport{}, fmt.Errorf("prepare fixtures directory: %w", err)
	}

	redactOpts := client.RedactOptions{RedactIPs: opts.RedactIPs}
	report := SummaryReport{
		GeneratedAt: nowFn().UTC().Format(time.RFC3339),
		ToolVersion: fmt.Sprintf("%s (%s)", version, commit),
		ReadOnly:    true,
		AuthMode:    string(c.AuthMode()),
		RedactIPs:   opts.RedactIPs,
		Total:       len(endpoints),
		Endpoints:   make([]EndpointReport, 0, len(endpoints)),
	}

	var artifactErrs []error
	for _, ep := range endpoints {
		entry, artifactErr := probeOne(ctx, c, ep, outDir, fixturesDir, redactOpts)
		if entry.Supported {
			report.Succeeded++
		}
		if artifactErr != nil {
			artifactErrs = append(artifactErrs, fmt.Errorf("%s: %w", ep.Name, artifactErr))
		}
		report.Endpoints = append(report.Endpoints, entry)
	}

	summaryJSON, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		artifactErrs = append(artifactErrs, fmt.Errorf("marshal probe-summary.json: %w", err))
	} else {
		summaryJSON = append(summaryJSON, '\n')
		if writeErr := writeFileAtomic0600(filepath.Join(outDir, "probe-summary.json"), summaryJSON); writeErr != nil {
			artifactErrs = append(artifactErrs, fmt.Errorf("write probe-summary.json: %w", writeErr))
		}
	}

	summaryMD := renderMarkdownSummary(report)
	if writeErr := writeFileAtomic0600(filepath.Join(outDir, "probe-summary.md"), []byte(summaryMD)); writeErr != nil {
		artifactErrs = append(artifactErrs, fmt.Errorf("write probe-summary.md: %w", writeErr))
	}

	if len(artifactErrs) > 0 {
		return report, fmt.Errorf("failed to write %d probe artifact(s): %w", len(artifactErrs), errors.Join(artifactErrs...))
	}
	return report, nil
}

func probeOne(ctx context.Context, c prober, ep EndpointSpec, outDir, fixturesDir string, redactOpts client.RedactOptions) (EndpointReport, error) {
	entry := EndpointReport{
		Name:          ep.Name,
		Category:      ep.Category,
		Path:          ep.Path,
		EnvelopeShape: "error",
	}

	res, err := c.ProbeGET(ctx, ep.Path)
	if err != nil {
		entry.Status = res.Status
		entry.Error = sanitizeProbeError(err, redactOpts)
		return entry, nil
	}

	entry.Status = res.Status
	entry.ContentType = sanitizeSummaryField(res.ContentType, redactOpts)
	entry.IsJSON = res.IsJSON
	entry.EnvelopeType = sanitizeSummaryField(res.EnvelopeType, redactOpts)
	entry.EnvelopeHasError = res.EnvelopeHasError
	if res.IsJSON && len(res.Body) > 0 && (res.HasEnvelope || res.EnvelopeHasError || res.Status >= 400) {
		entry.EnvelopeErrCode, entry.EnvelopeErrMsg = client.SanitizeErrorBodyWithOptions(res.Body, redactOpts)
	} else {
		entry.EnvelopeErrCode = sanitizeSummaryField(res.EnvelopeErrCode, redactOpts)
		entry.EnvelopeErrMsg = sanitizeSummaryField(res.EnvelopeErrMsg, redactOpts)
	}
	entry.RawSize = res.RawSize
	entry.Supported = res.Status >= 200 && res.Status < 300 && res.IsJSON && !res.EnvelopeHasError

	switch {
	case res.RawSize == 0:
		entry.EnvelopeShape = "empty"
	case !res.IsJSON:
		entry.EnvelopeShape = "non-json"
	case res.HasEnvelope:
		entry.EnvelopeShape = "enveloped"
	default:
		entry.EnvelopeShape = "unwrapped"
	}

	if res.IsJSON && len(res.Body) > 0 {
		redacted, redactErr := redactFixture(res.Body, redactOpts)
		if redactErr != nil {
			entry.ArtifactError = "redaction failed: " + sanitizeProbeError(redactErr, redactOpts)
			return entry, fmt.Errorf("redaction failed: %w", redactErr)
		}
		entry.TopLevelKeys = extractTopLevelKeys(redacted)
		redacted = append(redacted, '\n')

		fixtureName := safeFilename(ep.Name) + ".json"
		fixtureAbs := filepath.Join(fixturesDir, fixtureName)
		if writeErr := writeFileAtomic0600(fixtureAbs, redacted); writeErr != nil {
			entry.ArtifactError = "write fixture failed: " + sanitizeProbeError(writeErr, redactOpts)
			return entry, writeErr
		}
		if rel, relErr := filepath.Rel(outDir, fixtureAbs); relErr == nil {
			entry.FixtureFile = filepath.ToSlash(rel)
		} else {
			entry.FixtureFile = filepath.ToSlash(filepath.Join("fixtures", fixtureName))
		}
	}

	return entry, nil
}

func ensureSecureDir(dir string) error {
	clean := filepath.Clean(dir)
	info, err := os.Lstat(clean)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to use symlink directory %s", filepath.Base(clean))
		}
		if !info.IsDir() {
			return fmt.Errorf("destination %s exists and is not a directory", filepath.Base(clean))
		}
		return os.Chmod(clean, 0o700)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return err
	}
	return os.Chmod(clean, 0o700)
}

func writeFileAtomic0600(dest string, data []byte) error {
	clean := filepath.Clean(dest)
	if info, err := os.Lstat(clean); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite symlink or non-regular file %s", filepath.Base(clean))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	tmp, err := os.CreateTemp(filepath.Dir(clean), ".unifidrive-probe-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, clean); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func redactFixture(raw []byte, opts client.RedactOptions) ([]byte, error) {
	if opts.RedactIPs {
		return client.RedactJSONWithOptions(raw, opts)
	}
	return client.RedactJSON(raw)
}

func extractTopLevelKeys(raw []byte) []string {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sanitizeSummaryField(s string, opts client.RedactOptions) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	// Pass through RedactStringWithOptions so tokens, cookies, emails, MACs,
	// and (when configured) IPs are consistently redacted across summaries.
	cleaned := client.RedactStringWithOptions(s, opts)
	return strings.Join(strings.Fields(cleaned), " ")
}

func sanitizeProbeError(err error, opts client.RedactOptions) string {
	var ce *client.Error
	if errors.As(err, &ce) {
		return sanitizeSummaryField(ce.Error(), opts)
	}
	return sanitizeSummaryField(err.Error(), opts)
}

func safeFilename(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "endpoint"
	}
	return b.String()
}

func renderMarkdownSummary(r SummaryReport) string {
	var b strings.Builder
	b.WriteString("# UniFi Drive Read-Only Probe Summary\n\n")
	fmt.Fprintf(&b, "- **Generated at:** %s\n", escapeMDCell(r.GeneratedAt))
	fmt.Fprintf(&b, "- **Tool version:** %s\n", escapeMDCell(r.ToolVersion))
	b.WriteString("- **Mode:** strictly read-only (`GET` only; `POST /api/auth/login` when using session auth)\n")
	fmt.Fprintf(&b, "- **Auth mode:** `%s`\n", escapeMDCell(r.AuthMode))
	fmt.Fprintf(&b, "- **IP redaction:** `%t`\n", r.RedactIPs)
	fmt.Fprintf(&b, "- **Supported (2xx JSON without envelope error):** %d / %d\n\n", r.Succeeded, r.Total)

	b.WriteString("| Endpoint | Category | Path | HTTP | Shape | Top-Level Keys | Error / Note | Fixture |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|\n")
	for _, ep := range r.Endpoints {
		keys := "-"
		if len(ep.TopLevelKeys) > 0 {
			escapedKeys := make([]string, 0, len(ep.TopLevelKeys))
			for _, k := range ep.TopLevelKeys {
				escapedKeys = append(escapedKeys, "`"+escapeMDCell(k)+"`")
			}
			keys = strings.Join(escapedKeys, ", ")
		}
		note := "-"
		switch {
		case ep.Error != "":
			note = escapeMDCell(ep.Error)
		case ep.ArtifactError != "":
			note = escapeMDCell(ep.ArtifactError)
		case ep.EnvelopeErrCode != "" || ep.EnvelopeErrMsg != "":
			parts := make([]string, 0, 2)
			if ep.EnvelopeErrCode != "" {
				parts = append(parts, ep.EnvelopeErrCode)
			}
			if ep.EnvelopeErrMsg != "" {
				parts = append(parts, ep.EnvelopeErrMsg)
			}
			note = escapeMDCell(strings.Join(parts, ": "))
		case ep.EnvelopeHasError:
			note = "envelope error"
		}
		fixture := "-"
		if ep.FixtureFile != "" {
			fixture = "`" + escapeMDCell(ep.FixtureFile) + "`"
		}
		shape := escapeMDCell(ep.EnvelopeShape)
		if ep.EnvelopeType != "" {
			shape += " (" + escapeMDCell(ep.EnvelopeType) + ")"
		}
		fmt.Fprintf(&b, "| `%s` | %s | `%s` | %d | %s | %s | %s | %s |\n",
			escapeMDCell(ep.Name),
			escapeMDCell(ep.Category),
			escapeMDCell(ep.Path),
			ep.Status,
			shape,
			keys,
			note,
			fixture,
		)
	}
	return b.String()
}

func escapeMDCell(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", `\|`)
	return s
}
