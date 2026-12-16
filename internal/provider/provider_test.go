package provider

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	fwprovider "github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func providerTestDrives() []testnas.Drive {
	return []testnas.Drive{
		{
			ID:          "d-personal",
			Name:        "jdoe",
			Type:        "personal",
			Status:      "active",
			Quota:       0,
			Protections: testnas.Protections{EncryptionStatus: ""},
		},
		{
			ID:               "d-media",
			Name:             "Media",
			Type:             "shared",
			Status:           "active",
			NFSIsolated:      testnas.BoolPtr(false),
			Quota:            0,
			StoragePoolID:    "pool-1",
			DataSync:         "standard",
			RecordSize:       "128K",
			CompressionLevel: "lz4",
			Deduplication:    "off",
			Protections: testnas.Protections{
				EncryptionStatus:    "unencrypted",
				SnapshotEnabled:     false,
				RemoteBackupEnabled: true,
			},
		},
		{
			ID:          "d-isolated",
			Name:        "Isolated",
			Type:        "shared",
			Status:      "active",
			NFSIsolated: testnas.BoolPtr(true),
			Quota:       -1,
			Protections: testnas.Protections{EncryptionStatus: "unencrypted"},
		},
		{
			ID:            "d-backups",
			Name:          "backups",
			Type:          "shared",
			Status:        "active",
			NFSIsolated:   testnas.BoolPtr(false),
			Quota:         500,
			StoragePoolID: "pool-1",
			Protections: testnas.Protections{
				EncryptionStatus:    "unencrypted",
				SnapshotEnabled:     true,
				RemoteBackupEnabled: false,
			},
		},
	}
}

func providerTestNFS() testnas.NFSSettings {
	return testnas.NFSSettings{
		Connections: []testnas.NFSConnection{
			{
				Client: "192.0.2.10",
				Async:  true,
				SharedDrives: []testnas.NFSSharedDrive{
					{ID: "d-media", Permission: "rw"},
					{ID: "d-backups", Permission: "ro"},
				},
			},
			{
				Client: "192.0.2.20",
				SharedDrives: []testnas.NFSSharedDrive{
					{ID: "d-backups", Permission: "rw"},
				},
			},
		},
	}
}

func startNAS(t *testing.T, opts ...testnas.Option) *testnas.Server {
	t.Helper()
	clearProviderEnv(t)
	allOpts := make([]testnas.Option, 0, len(opts)+2)
	allOpts = append(allOpts,
		testnas.WithDrives(providerTestDrives()),
		testnas.WithNFS(providerTestNFS()),
	)
	allOpts = append(allOpts, opts...)
	return testnas.New(t, allOpts...)
}

func clearProviderEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		envURL,
		envUsername,
		envPassword,
		envAPIKey,
		envCACertFile,
		envCACertPEM,
		envInsecureSkipVerify,
		envTimeoutSeconds,
	} {
		t.Setenv(k, "")
	}
}

func providerFactories() map[string]func() (tfprotov6.ProviderServer, error) {
	return map[string]func() (tfprotov6.ProviderServer, error){
		"unifidrive": providerserver.NewProtocol6WithError(New("test")()),
	}
}

func providerConfig(srv *testnas.Server) string {
	return `
provider "unifidrive" {
  url         = "` + srv.URL() + `"
  username    = "` + testnas.DefaultUsername + `"
  password    = "` + testnas.DefaultPassword + `"
  ca_cert_pem = <<-EOT
` + strings.TrimSpace(string(srv.CAPEM())) + `
  EOT
}
`
}

func TestDataSourcesReadOnly(t *testing.T) {
	srv := startNAS(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{{
			Config: providerConfig(srv) + `
data "unifidrive_drives" "all" {}
data "unifidrive_nfs_clients" "all" {}
`,
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.#", "4"),
				// sorted by name (byte order): Isolated (0), Media (1), backups (2), jdoe (3)
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.0.name", "Isolated"),
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.0.nfs_isolated", "true"),
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.0.quota", "-1"),
				resource.TestCheckNoResourceAttr("data.unifidrive_drives.all", "drives.0.quota_bytes"),
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.0.quota_unlimited", "true"),
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.0.quota_known", "true"),

				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.1.name", "Media"),
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.1.storage_pool_id", "pool-1"),
				resource.TestCheckNoResourceAttr("data.unifidrive_drives.all", "drives.1.quota_bytes"),
				resource.TestCheckNoResourceAttr("data.unifidrive_drives.all", "drives.1.quota_unlimited"),
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.1.quota_known", "false"),
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.1.snapshot_enabled", "false"),
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.1.remote_backup_enabled", "true"),

				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.2.name", "backups"),
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.2.quota", "500"),
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.2.quota_bytes", "500"),
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.2.quota_unlimited", "false"),
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.2.quota_known", "true"),
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.2.nfs_isolated", "false"),
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.2.encryption_status", "unencrypted"),
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.2.storage_pool_id", "pool-1"),
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.2.snapshot_enabled", "true"),
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.2.remote_backup_enabled", "false"),

				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.3.type", "personal"),
				resource.TestCheckNoResourceAttr("data.unifidrive_drives.all", "drives.3.nfs_isolated"),

				resource.TestCheckResourceAttr("data.unifidrive_nfs_clients.all", "clients.#", "2"),
				resource.TestCheckResourceAttr("data.unifidrive_nfs_clients.all", "clients.0.client", "192.0.2.10"),
				resource.TestCheckResourceAttr("data.unifidrive_nfs_clients.all", "clients.0.async", "true"),
				resource.TestCheckResourceAttr("data.unifidrive_nfs_clients.all", "clients.0.shares.#", "2"),
				resource.TestCheckResourceAttr("data.unifidrive_nfs_clients.all", "clients.0.shares.0.id", "d-backups"),
				resource.TestCheckResourceAttr("data.unifidrive_nfs_clients.all", "clients.0.shares.0.permission", "ro"),
				resource.TestCheckResourceAttr("data.unifidrive_nfs_clients.all", "clients.0.shares.0.export_path", "/var/nfs/shared/n-d-backups"),
				resource.TestCheckResourceAttr("data.unifidrive_nfs_clients.all", "clients.1.shares.0.name", "n-d-backups"),
				resource.TestCheckResourceAttr("data.unifidrive_nfs_clients.all", "clients.1.shares.0.export_path", "/var/nfs/shared/n-d-backups"),
			),
		}},
	})
	if len(srv.Patches()) != 0 {
		t.Fatalf("a data source wrote: %d PATCH", len(srv.Patches()))
	}
}

// The provider block may be empty: every setting comes from the environment.
func TestProviderConfigFromEnvironment(t *testing.T) {
	srv := startNAS(t)
	t.Setenv(envURL, srv.URL())
	t.Setenv(envUsername, testnas.DefaultUsername)
	t.Setenv(envPassword, testnas.DefaultPassword)
	t.Setenv(envCACertPEM, string(srv.CAPEM()))
	t.Setenv(envTimeoutSeconds, "45")
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{{
			Config: `
provider "unifidrive" {}
data "unifidrive_drives" "all" {}
`,
			Check: resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.#", "4"),
		}},
	})
}

func TestProviderCACertFileAndTimeout(t *testing.T) {
	srv := startNAS(t)
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, srv.CAPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{{
			Config: `
provider "unifidrive" {
  url             = "` + srv.URL() + `"
  username        = "` + testnas.DefaultUsername + `"
  password        = "` + testnas.DefaultPassword + `"
  ca_cert_file    = "` + filepath.ToSlash(caPath) + `"
  timeout_seconds = 15
}
data "unifidrive_drives" "all" {}
`,
			Check: resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.#", "4"),
		}},
	})
}

// API key authentication on Drive v1 endpoints must fail cleanly with an
// AuthModeUnsupported diagnostic (never degrade to an empty drive list).
func TestProviderAPIKeyAuthModeUnsupported(t *testing.T) {
	srv := startNAS(t)
	cfg := `
provider "unifidrive" {
  url         = "` + srv.URL() + `"
  api_key     = "` + testnas.DefaultAPIKey + `"
  ca_cert_pem = <<-EOT
` + strings.TrimSpace(string(srv.CAPEM())) + `
  EOT
}
`
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			{
				Config:      cfg + "\ndata \"unifidrive_drives\" \"all\" {}\n",
				ExpectError: regexp.MustCompile(`Authentication mode unsupported[\s\S]*local UniFi OS session`),
			},
			{
				Config:      cfg + "\ndata \"unifidrive_nfs_clients\" \"all\" {}\n",
				ExpectError: regexp.MustCompile(`Authentication mode unsupported[\s\S]*local UniFi OS session`),
			},
		},
	})
}

func TestProviderConfigErrors(t *testing.T) {
	srv := startNAS(t)
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, srv.CAPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		env  map[string]string
		hcl  string
		want string
	}{
		{
			name: "missing_config",
			hcl:  `provider "unifidrive" {}`,
			want: `Incomplete UniFi Drive configuration`,
		},
		{
			name: "invalid_insecure_env",
			env:  map[string]string{envInsecureSkipVerify: "maybe"},
			hcl:  `provider "unifidrive" {}`,
			want: `Invalid environment variable`,
		},
		{
			name: "invalid_timeout_env_non_int",
			env:  map[string]string{envTimeoutSeconds: "fast"},
			hcl:  `provider "unifidrive" {}`,
			want: `Invalid environment variable[\s\S]*between 5 and 300`,
		},
		{
			name: "invalid_timeout_env_range",
			env:  map[string]string{envTimeoutSeconds: "500"},
			hcl:  `provider "unifidrive" {}`,
			want: `Invalid environment variable[\s\S]*between 5 and 300`,
		},
		{
			name: "timeout_below_min",
			hcl: `
provider "unifidrive" {
  url             = "` + srv.URL() + `"
  username        = "` + testnas.DefaultUsername + `"
  password        = "` + testnas.DefaultPassword + `"
  timeout_seconds = 4
}`,
			want: `value must be between 5 and 300`,
		},
		{
			name: "timeout_above_max",
			hcl: `
provider "unifidrive" {
  url             = "` + srv.URL() + `"
  username        = "` + testnas.DefaultUsername + `"
  password        = "` + testnas.DefaultPassword + `"
  timeout_seconds = 301
}`,
			want: `value must be between 5 and 300`,
		},
		{
			name: "mutually_exclusive_auth_hcl",
			hcl: `
provider "unifidrive" {
  url      = "` + srv.URL() + `"
  username = "` + testnas.DefaultUsername + `"
  password = "` + testnas.DefaultPassword + `"
  api_key  = "` + testnas.DefaultAPIKey + `"
}`,
			want: `Invalid Attribute Combination`,
		},
		{
			name: "mutually_exclusive_auth_env",
			env: map[string]string{
				envURL:      srv.URL(),
				envUsername: testnas.DefaultUsername,
				envPassword: testnas.DefaultPassword,
				envAPIKey:   testnas.DefaultAPIKey,
			},
			hcl:  `provider "unifidrive" {}`,
			want: `Conflicting authentication configuration`,
		},
		{
			name: "mutually_exclusive_ca_hcl",
			hcl: `
provider "unifidrive" {
  url          = "` + srv.URL() + `"
  username     = "` + testnas.DefaultUsername + `"
  password     = "` + testnas.DefaultPassword + `"
  ca_cert_file = "` + filepath.ToSlash(caPath) + `"
  ca_cert_pem  = <<-EOT
` + strings.TrimSpace(string(srv.CAPEM())) + `
  EOT
}`,
			want: `Invalid Attribute Combination`,
		},
		{
			name: "mutually_exclusive_ca_env",
			env: map[string]string{
				envURL:        srv.URL(),
				envUsername:   testnas.DefaultUsername,
				envPassword:   testnas.DefaultPassword,
				envCACertFile: caPath,
				envCACertPEM:  string(srv.CAPEM()),
			},
			hcl:  `provider "unifidrive" {}`,
			want: `Conflicting CA certificate configuration`,
		},
		{
			name: "unreadable_ca_file",
			hcl: `
provider "unifidrive" {
  url          = "` + srv.URL() + `"
  username     = "` + testnas.DefaultUsername + `"
  password     = "` + testnas.DefaultPassword + `"
  ca_cert_file = "/nonexistent/ca.pem"
}`,
			want: `Unreadable CA certificate`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearProviderEnv(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: providerFactories(),
				Steps: []resource.TestStep{{
					Config:      tc.hcl + "\ndata \"unifidrive_drives\" \"all\" {}\n",
					ExpectError: regexp.MustCompile(tc.want),
				}},
			})
		})
	}
}

func TestProviderInsecureSkipVerifyWarning(t *testing.T) {
	srv := startNAS(t)
	ctx := context.Background()
	p := &unifiDriveProvider{version: "test"}

	var schemaResp fwprovider.SchemaResponse
	p.Schema(ctx, fwprovider.SchemaRequest{}, &schemaResp)

	rawVal := tftypes.NewValue(schemaResp.Schema.Type().TerraformType(ctx), map[string]tftypes.Value{
		"url":                  tftypes.NewValue(tftypes.String, srv.URL()),
		"username":             tftypes.NewValue(tftypes.String, testnas.DefaultUsername),
		"password":             tftypes.NewValue(tftypes.String, testnas.DefaultPassword),
		"api_key":              tftypes.NewValue(tftypes.String, nil),
		"ca_cert_file":         tftypes.NewValue(tftypes.String, nil),
		"ca_cert_pem":          tftypes.NewValue(tftypes.String, nil),
		"insecure_skip_verify": tftypes.NewValue(tftypes.Bool, true),
		"timeout_seconds":      tftypes.NewValue(tftypes.Number, nil),
	})

	var cfgResp fwprovider.ConfigureResponse
	p.Configure(ctx, fwprovider.ConfigureRequest{
		Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: rawVal},
	}, &cfgResp)

	if cfgResp.Diagnostics.HasError() {
		t.Fatalf("unexpected configure error: %v", cfgResp.Diagnostics)
	}
	foundWarning := false
	for _, d := range cfgResp.Diagnostics {
		if d.Severity() == diag.SeverityWarning && strings.Contains(d.Summary(), "TLS certificate verification disabled") {
			foundWarning = true
		}
	}
	if !foundWarning {
		t.Fatalf("expected TLS certificate verification disabled warning, got: %v", cfgResp.Diagnostics)
	}
}
