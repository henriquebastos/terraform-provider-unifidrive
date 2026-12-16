// Command unifidrive-probe performs strictly read-only GET probes against a
// UniFi Drive / UniFi OS NAS to capture redacted contract fixtures and a
// factual capability summary before implementing new provider resources.
//
// It NEVER sends POST, PATCH, PUT, or DELETE requests to Drive routes (only
// POST /api/auth/login when authenticating with a local username/password).
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

var (
	version = "dev"
	commit  = "none"
)

const (
	envURL                = "UNIFIDRIVE_URL"
	envUsername           = "UNIFIDRIVE_USERNAME"
	envPassword           = "UNIFIDRIVE_PASSWORD"
	envAPIKey             = "UNIFIDRIVE_API_KEY"
	envCACertFile         = "UNIFIDRIVE_CA_CERT_FILE"
	envCACertPEM          = "UNIFIDRIVE_CA_CERT_PEM"
	envInsecureSkipVerify = "UNIFIDRIVE_INSECURE_SKIP_VERIFY"
	envTimeout            = "UNIFIDRIVE_TIMEOUT"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("unifidrive-probe", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		outDir      string
		redactIPs   bool
		timeoutFlag time.Duration
		showVersion bool
	)
	fs.StringVar(&outDir, "out", "./probe-output", "output directory for redacted JSON fixtures and probe summaries")
	fs.BoolVar(&redactIPs, "redact-ips", true, "redact IP addresses in captured JSON fixtures")
	fs.DurationVar(&timeoutFlag, "timeout", 0, "per-request timeout (5s..300s, overrides UNIFIDRIVE_TIMEOUT)")
	fs.BoolVar(&showVersion, "version", false, "print version information and exit")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if showVersion {
		_, _ = fmt.Fprintf(stdout, "unifidrive-probe %s (%s)\n", version, commit)
		return 0
	}

	cfg, err := buildClientConfig(getenv, timeoutFlag)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "configuration error: %v\n", err)
		return 1
	}

	c, err := client.New(cfg)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "client initialization error: %v\n", err)
		return 1
	}

	report, err := RunProbe(ctx, c, RunOptions{
		OutDir:    outDir,
		RedactIPs: redactIPs,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "probe failed: %v\n", err)
		return 1
	}

	_, _ = fmt.Fprintf(stdout, "unifidrive-probe complete (read-only, auth=%s): %d/%d endpoints supported; wrote %s and %s\n",
		report.AuthMode,
		report.Succeeded,
		report.Total,
		filepath.Join(outDir, "probe-summary.json"),
		filepath.Join(outDir, "probe-summary.md"),
	)

	receivedAnyHTTP := false
	for _, ep := range report.Endpoints {
		if ep.Status > 0 {
			receivedAnyHTTP = true
			break
		}
	}
	if !receivedAnyHTTP {
		_, _ = fmt.Fprintf(stderr, "probe completed with zero HTTP responses (check connectivity or credentials)\n")
		return 1
	}
	return 0
}

func buildClientConfig(getenv func(string) string, timeoutOverride time.Duration) (client.Config, error) {
	cfg := client.Config{
		URL:      strings.TrimSpace(getenv(envURL)),
		Username: strings.TrimSpace(getenv(envUsername)),
		Password: getenv(envPassword),
		APIKey:   strings.TrimSpace(getenv(envAPIKey)),
	}

	caFile := strings.TrimSpace(getenv(envCACertFile))
	caPEM := strings.TrimSpace(getenv(envCACertPEM))
	if caFile != "" && caPEM != "" {
		return client.Config{}, fmt.Errorf("%s and %s are mutually exclusive", envCACertFile, envCACertPEM)
	}
	if caFile != "" {
		data, err := os.ReadFile(filepath.Clean(caFile)) //nolint:gosec // user-configured CA certificate path
		if err != nil {
			return client.Config{}, fmt.Errorf("read %s: %w", envCACertFile, err)
		}
		cfg.CAPEM = data
	} else if caPEM != "" {
		cfg.CAPEM = []byte(caPEM)
	}

	if rawInsecure := strings.TrimSpace(getenv(envInsecureSkipVerify)); rawInsecure != "" {
		v, err := strconv.ParseBool(rawInsecure)
		if err != nil {
			return client.Config{}, fmt.Errorf("invalid %s value %q: %w", envInsecureSkipVerify, rawInsecure, err)
		}
		cfg.InsecureSkipVerify = v
	}

	if timeoutOverride > 0 {
		cfg.Timeout = timeoutOverride
	} else if rawTimeout := strings.TrimSpace(getenv(envTimeout)); rawTimeout != "" {
		d, err := time.ParseDuration(rawTimeout)
		if err != nil {
			return client.Config{}, fmt.Errorf("invalid %s value %q: %w", envTimeout, rawTimeout, err)
		}
		cfg.Timeout = d
	}

	return cfg, nil
}
