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
	Name            string   `json:"name"`
	Category        string   `json:"category"`
	Path            string   `json:"path"`
	Status          int      `json:"status"`
	Supported       bool     `json:"supported"`
	ContentType     string   `json:"content_type,omitempty"`
	IsJSON          bool     `json:"is_json"`
	EnvelopeShape   string   `json:"envelope_shape"`
	EnvelopeType    string   `json:"envelope_type,omitempty"`
	EnvelopeErrCode string   `json:"envelope_err_code,omitempty"`
	EnvelopeErrMsg  string   `json:"envelope_err_msg,omitempty"`
	TopLevelKeys    []string `json:"top_level_keys,omitempty"`
	RawSize         int      `json:"raw_size"`
	FixtureFile     string   `json:"fixture_file,omitempty"`
	Error           string   `json:"error,omitempty"`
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
// the remaining probes.
func RunProbe(ctx context.Context, c *client.Client, opts RunOptions) (SummaryReport, error) {
	if c == nil {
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

	fixturesDir := filepath.Join(outDir, "fixtures")
	if err := os.MkdirAll(fixturesDir, 0o750); err != nil {
		return SummaryReport{}, fmt.Errorf("create output directory: %w", err)
	}

	report := SummaryReport{
		GeneratedAt: nowFn().UTC().Format(time.RFC3339),
		ToolVersion: fmt.Sprintf("%s (%s)", version, commit),
		ReadOnly:    true,
		AuthMode:    string(c.AuthMode()),
		RedactIPs:   opts.RedactIPs,
		Total:       len(endpoints),
		Endpoints:   make([]EndpointReport, 0, len(endpoints)),
	}

	for _, ep := range endpoints {
		entry := probeOne(ctx, c, ep, outDir, fixturesDir, opts.RedactIPs)
		if entry.Supported {
			report.Succeeded++
		}
		report.Endpoints = append(report.Endpoints, entry)
	}

	summaryJSON, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return SummaryReport{}, fmt.Errorf("marshal probe summary: %w", err)
	}
	summaryJSON = append(summaryJSON, '\n')
	if err := os.WriteFile(filepath.Join(outDir, "probe-summary.json"), summaryJSON, 0o600); err != nil {
		return SummaryReport{}, fmt.Errorf("write probe-summary.json: %w", err)
	}

	summaryMD := renderMarkdownSummary(report)
	if err := os.WriteFile(filepath.Join(outDir, "probe-summary.md"), []byte(summaryMD), 0o600); err != nil {
		return SummaryReport{}, fmt.Errorf("write probe-summary.md: %w", err)
	}

	return report, nil
}

func probeOne(ctx context.Context, c *client.Client, ep EndpointSpec, outDir, fixturesDir string, redactIPs bool) EndpointReport {
	entry := EndpointReport{
		Name:          ep.Name,
		Category:      ep.Category,
		Path:          ep.Path,
		EnvelopeShape: "error",
	}

	res, err := c.ProbeGET(ctx, ep.Path)
	if err != nil {
		entry.Status = res.Status
		entry.Error = sanitizeProbeError(err, redactIPs)
		return entry
	}

	entry.Status = res.Status
	entry.ContentType = res.ContentType
	entry.IsJSON = res.IsJSON
	entry.EnvelopeType = res.EnvelopeType
	entry.EnvelopeErrCode = res.EnvelopeErrCode
	entry.EnvelopeErrMsg = res.EnvelopeErrMsg
	entry.RawSize = res.RawSize
	entry.Supported = res.Status >= 200 && res.Status < 300 && res.EnvelopeErrCode == "" && res.EnvelopeErrMsg == ""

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
		redacted, redactErr := redactFixture(res.Body, redactIPs)
		if redactErr != nil {
			entry.Error = "redaction failed: " + sanitizeProbeError(redactErr, redactIPs)
			return entry
		}
		entry.TopLevelKeys = extractTopLevelKeys(redacted)
		redacted = append(redacted, '\n')

		fixtureName := safeFilename(ep.Name) + ".json"
		fixtureAbs := filepath.Join(fixturesDir, fixtureName)
		if writeErr := os.WriteFile(fixtureAbs, redacted, 0o600); writeErr != nil {
			entry.Error = "write fixture failed: " + writeErr.Error()
			return entry
		}
		if rel, relErr := filepath.Rel(outDir, fixtureAbs); relErr == nil {
			entry.FixtureFile = filepath.ToSlash(rel)
		} else {
			entry.FixtureFile = filepath.ToSlash(filepath.Join("fixtures", fixtureName))
		}
	}

	return entry
}

func redactFixture(raw []byte, redactIPs bool) ([]byte, error) {
	if redactIPs {
		return client.RedactJSONWithOptions(raw, client.RedactOptions{RedactIPs: true})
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

func sanitizeProbeError(err error, redactIPs bool) string {
	var ce *client.Error
	if errors.As(err, &ce) {
		// client.Error messages are already sanitized and never include raw credentials.
		return ce.Error()
	}
	// Redact any accidental secret strings in transport/system errors via RedactJSON.
	wrapped, marshalErr := json.Marshal(map[string]string{"error": err.Error()})
	if marshalErr != nil {
		return "probe error"
	}
	cleaned, redactErr := redactFixture(wrapped, redactIPs)
	if redactErr != nil {
		return "probe error"
	}
	var out struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(cleaned, &out) == nil && out.Error != "" {
		return out.Error
	}
	return "probe error"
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
	fmt.Fprintf(&b, "- **Generated at:** %s\n", r.GeneratedAt)
	fmt.Fprintf(&b, "- **Tool version:** %s\n", r.ToolVersion)
	fmt.Fprintf(&b, "- **Mode:** strictly read-only (`GET` only; `POST /api/auth/login` when using session auth)\n")
	fmt.Fprintf(&b, "- **Auth mode:** `%s`\n", r.AuthMode)
	fmt.Fprintf(&b, "- **IP redaction:** `%t`\n", r.RedactIPs)
	fmt.Fprintf(&b, "- **Supported (2xx without envelope error):** %d / %d\n\n", r.Succeeded, r.Total)

	b.WriteString("| Endpoint | Category | Path | HTTP | Shape | Top-Level Keys | Error / Note | Fixture |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|\n")
	for _, ep := range r.Endpoints {
		keys := "-"
		if len(ep.TopLevelKeys) > 0 {
			keys = "`" + strings.Join(ep.TopLevelKeys, "`, `") + "`"
		}
		note := "-"
		switch {
		case ep.Error != "":
			note = escapeMDCell(ep.Error)
		case ep.EnvelopeErrCode != "" || ep.EnvelopeErrMsg != "":
			parts := make([]string, 0, 2)
			if ep.EnvelopeErrCode != "" {
				parts = append(parts, ep.EnvelopeErrCode)
			}
			if ep.EnvelopeErrMsg != "" {
				parts = append(parts, ep.EnvelopeErrMsg)
			}
			note = escapeMDCell(strings.Join(parts, ": "))
		}
		fixture := "-"
		if ep.FixtureFile != "" {
			fixture = "`" + ep.FixtureFile + "`"
		}
		shape := ep.EnvelopeShape
		if ep.EnvelopeType != "" {
			shape += " (" + ep.EnvelopeType + ")"
		}
		fmt.Fprintf(&b, "| `%s` | %s | `%s` | %d | %s | %s | %s | %s |\n",
			ep.Name, ep.Category, ep.Path, ep.Status, shape, keys, note, fixture)
	}
	return b.String()
}

func escapeMDCell(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", `\|`)
	return s
}
