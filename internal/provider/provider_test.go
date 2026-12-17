package provider

import (
	"context"
	"net/http"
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

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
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
				SnapshotEnabled:     testnas.BoolPtr(false),
				RemoteBackupEnabled: testnas.BoolPtr(true),
			},
		},
		{
			ID:          "d-isolated",
			Name:        "Isolated",
			Type:        "shared",
			Status:      "active",
			NFSIsolated: testnas.BoolPtr(true),
			Quota:       -1,
			// Unreported protection flags (nil) and unreported storage_pool_id ("") -> null in Terraform.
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
				SnapshotEnabled:     testnas.BoolPtr(true),
				RemoteBackupEnabled: testnas.BoolPtr(false),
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

func mapEnv(vals map[string]string) func(string) string {
	return func(k string) string { return vals[k] }
}

func startNAS(t *testing.T, opts ...testnas.Option) *testnas.Server {
	t.Helper()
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

func providerFactoriesWithDeps(deps providerDeps) map[string]func() (tfprotov6.ProviderServer, error) {
	return map[string]func() (tfprotov6.ProviderServer, error){
		"unifidrive": providerserver.NewProtocol6WithError(newWithDeps("test", deps)()),
	}
}

func providerFactoriesWithEnv(env map[string]string) map[string]func() (tfprotov6.ProviderServer, error) {
	return providerFactoriesWithDeps(providerDeps{getenv: mapEnv(env)})
}

// providerFactories returns a provider factory isolated from host UNIFIDRIVE_*
// environment variables so unit tests never rely on process-global env clearing.
func providerFactories() map[string]func() (tfprotov6.ProviderServer, error) {
	return providerFactoriesWithEnv(nil)
}

// realEnvProviderFactories returns a provider factory backed by real process
// environment variables for tests that explicitly verify os.Getenv behavior.
func realEnvProviderFactories() map[string]func() (tfprotov6.ProviderServer, error) {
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

func providerConfigAPIKey(srv *testnas.Server) string {
	return `
provider "unifidrive" {
  url         = "` + srv.URL() + `"
  api_key     = "` + testnas.DefaultAPIKey + `"
  ca_cert_pem = <<-EOT
` + strings.TrimSpace(string(srv.CAPEM())) + `
  EOT
}
`
}

func TestDataSourcesReadOnly(t *testing.T) {
	t.Parallel()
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
				// Unreported pool & protection flags stay null rather than "" or false.
				resource.TestCheckNoResourceAttr("data.unifidrive_drives.all", "drives.0.storage_pool_id"),
				resource.TestCheckNoResourceAttr("data.unifidrive_drives.all", "drives.0.snapshot_enabled"),
				resource.TestCheckNoResourceAttr("data.unifidrive_drives.all", "drives.0.remote_backup_enabled"),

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
				resource.TestCheckNoResourceAttr("data.unifidrive_drives.all", "drives.3.storage_pool_id"),
				resource.TestCheckNoResourceAttr("data.unifidrive_drives.all", "drives.3.snapshot_enabled"),
				resource.TestCheckNoResourceAttr("data.unifidrive_drives.all", "drives.3.remote_backup_enabled"),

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

// Explicitly test absent, JSON null, explicit false, and explicit true for
// drive protection flags and storage_pool_id.
func TestDriveObservationPresenceNullVsFalseVsTrue(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	srv.InjectRawBody("/drives", http.StatusOK, `{"drives":[
		{"id":"d-absent","name":"A_absent","type":"shared","status":"active","nfsIsolated":false,"protections":{"encryptionStatus":"unencrypted"}},
		{"id":"d-null","name":"B_null","type":"shared","status":"active","nfsIsolated":false,"storagePoolId":null,"protections":{"encryptionStatus":"unencrypted","snapshotEnabled":null,"remoteBackupEnabled":null}},
		{"id":"d-false","name":"C_false","type":"shared","status":"active","nfsIsolated":false,"storagePoolId":"pool-1","protections":{"encryptionStatus":"unencrypted","snapshotEnabled":false,"remoteBackupEnabled":false}},
		{"id":"d-true","name":"D_true","type":"shared","status":"active","nfsIsolated":false,"storagePoolId":"pool-1","protections":{"encryptionStatus":"unencrypted","snapshotEnabled":true,"remoteBackupEnabled":true}}
	]}`)
	// Simulate legacy firmware without /v1/shared: drives read falls back cleanly
	// and reports unavailable members as null (not empty []).
	srv.InjectStatus("/proxy/drive/api/v1/shared", http.StatusNotFound)
	defer srv.ClearFaults()

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{{
			Config: providerConfig(srv) + `data "unifidrive_drives" "all" {}`,
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.#", "4"),
				// Unavailable /v1/shared keeps members null rather than [].
				resource.TestCheckNoResourceAttr("data.unifidrive_drives.all", "drives.0.members.#"),
				// Absent
				resource.TestCheckNoResourceAttr("data.unifidrive_drives.all", "drives.0.storage_pool_id"),
				resource.TestCheckNoResourceAttr("data.unifidrive_drives.all", "drives.0.snapshot_enabled"),
				resource.TestCheckNoResourceAttr("data.unifidrive_drives.all", "drives.0.remote_backup_enabled"),
				// Explicit JSON null
				resource.TestCheckNoResourceAttr("data.unifidrive_drives.all", "drives.1.storage_pool_id"),
				resource.TestCheckNoResourceAttr("data.unifidrive_drives.all", "drives.1.snapshot_enabled"),
				resource.TestCheckNoResourceAttr("data.unifidrive_drives.all", "drives.1.remote_backup_enabled"),
				// Explicit false
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.2.storage_pool_id", "pool-1"),
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.2.snapshot_enabled", "false"),
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.2.remote_backup_enabled", "false"),
				// Explicit true
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.3.storage_pool_id", "pool-1"),
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.3.snapshot_enabled", "true"),
				resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.3.remote_backup_enabled", "true"),
			),
		}},
	})
}

// The provider block may be empty: every setting comes from the environment.
func TestProviderConfigFromEnvironment(t *testing.T) {
	srv := startNAS(t)
	clearProviderEnv(t)
	t.Setenv(envURL, srv.URL())
	t.Setenv(envUsername, testnas.DefaultUsername)
	t.Setenv(envPassword, testnas.DefaultPassword)
	t.Setenv(envCACertPEM, string(srv.CAPEM()))
	t.Setenv(envTimeoutSeconds, "45")
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: realEnvProviderFactories(),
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
			want: `Conflicting authentication configuration`,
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
			want: `Conflicting CA certificate configuration`,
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
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: providerFactoriesWithEnv(tc.env),
				Steps: []resource.TestStep{{
					Config:      tc.hcl + "\ndata \"unifidrive_drives\" \"all\" {}\n",
					ExpectError: regexp.MustCompile(tc.want),
				}},
			})
		})
	}
}

// ValidateConfig catches mixed HCL+env auth and CA conflicts early without
// exposing sensitive/PEM/path markers, while deferring unknown HCL operands
// without substituting env vars for unknowns.
func TestProviderValidateConfigMixedEnvAndUnknowns(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := &unifiDriveProvider{version: "test"}
	var schemaResp fwprovider.SchemaResponse
	p.Schema(ctx, fwprovider.SchemaRequest{}, &schemaResp)
	objType := schemaResp.Schema.Type().TerraformType(ctx)

	mkConfig := func(vals map[string]tftypes.Value) tfsdk.Config {
		full := map[string]tftypes.Value{
			"url":                  tftypes.NewValue(tftypes.String, "https://nas.example.local"),
			"username":             tftypes.NewValue(tftypes.String, nil),
			"password":             tftypes.NewValue(tftypes.String, nil),
			"api_key":              tftypes.NewValue(tftypes.String, nil),
			"ca_cert_file":         tftypes.NewValue(tftypes.String, nil),
			"ca_cert_pem":          tftypes.NewValue(tftypes.String, nil),
			"insecure_skip_verify": tftypes.NewValue(tftypes.Bool, nil),
			"timeout_seconds":      tftypes.NewValue(tftypes.Number, nil),
		}
		for k, v := range vals {
			full[k] = v
		}
		return tfsdk.Config{Schema: schemaResp.Schema, Raw: tftypes.NewValue(objType, full)}
	}

	const (
		secretKeyMarker  = "SECRET_API_KEY_MARKER_99" //nolint:gosec // G101: synthetic redaction test marker
		secretPassMarker = "SECRET_PASS_MARKER_88"
		secretPEMMarker  = "-----BEGIN CERTIFICATE-----\nPEM_MARKER_BODY_77\n-----END CERTIFICATE-----"
		secretPathMarker = "/private/secret/env/unifi-ca-77.pem"
	)

	t.Run("mixed_hcl_api_key_and_env_username", func(t *testing.T) {
		tp := &unifiDriveProvider{version: "test", deps: providerDeps{getenv: mapEnv(map[string]string{
			envUsername: "localadmin",
		})}}
		var resp fwprovider.ValidateConfigResponse
		tp.ValidateConfig(ctx, fwprovider.ValidateConfigRequest{
			Config: mkConfig(map[string]tftypes.Value{
				"api_key": tftypes.NewValue(tftypes.String, secretKeyMarker),
			}),
		}, &resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected auth conflict error")
		}
		for _, d := range resp.Diagnostics {
			if _, isAttr := d.(diag.DiagnosticWithPath); isAttr {
				t.Errorf("auth conflict must be provider-level (no attribute path), got: %v", d)
			}
			if strings.Contains(d.Summary()+d.Detail(), secretKeyMarker) {
				t.Errorf("diagnostic leaked api_key marker: %v", d)
			}
		}
	})

	t.Run("mixed_hcl_ca_file_and_env_ca_pem", func(t *testing.T) {
		tp := &unifiDriveProvider{version: "test", deps: providerDeps{getenv: mapEnv(map[string]string{
			envCACertPEM: secretPEMMarker,
		})}}
		var resp fwprovider.ValidateConfigResponse
		tp.ValidateConfig(ctx, fwprovider.ValidateConfigRequest{
			Config: mkConfig(map[string]tftypes.Value{
				"ca_cert_file": tftypes.NewValue(tftypes.String, secretPathMarker),
			}),
		}, &resp)
		if !resp.Diagnostics.HasError() {
			t.Fatal("expected CA conflict error")
		}
		for _, d := range resp.Diagnostics {
			if _, isAttr := d.(diag.DiagnosticWithPath); isAttr {
				t.Errorf("CA conflict must be provider-level (no attribute path), got: %v", d)
			}
			text := d.Summary() + d.Detail()
			if strings.Contains(text, "PEM_MARKER_BODY_77") || strings.Contains(text, secretPathMarker) {
				t.Errorf("diagnostic leaked PEM or path marker: %v", d)
			}
		}
	})

	t.Run("unknown_hcl_operands_deferred_without_env_substitution", func(t *testing.T) {
		tp := &unifiDriveProvider{version: "test", deps: providerDeps{getenv: mapEnv(map[string]string{
			envUsername:   "envuser",
			envAPIKey:     secretKeyMarker,
			envCACertFile: secretPathMarker,
			envCACertPEM:  secretPEMMarker,
		})}}

		// When api_key and ca_cert_pem are unknown in HCL, ValidateConfig must NOT
		// substitute UNIFIDRIVE_API_KEY / UNIFIDRIVE_CA_CERT_PEM for them.
		var resp fwprovider.ValidateConfigResponse
		tp.ValidateConfig(ctx, fwprovider.ValidateConfigRequest{
			Config: mkConfig(map[string]tftypes.Value{
				"username":     tftypes.NewValue(tftypes.String, "hcluser"),
				"password":     tftypes.NewValue(tftypes.String, secretPassMarker),
				"api_key":      tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
				"ca_cert_file": tftypes.NewValue(tftypes.String, "/tmp/a.pem"),
				"ca_cert_pem":  tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
			}),
		}, &resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("expected unknown HCL operands to be deferred without env substitution, got: %v", resp.Diagnostics)
		}
	})
}

// Unreadable UNIFIDRIVE_CA_CERT_FILE must never disclose the raw path from os.PathError.
func TestProviderConfigureNoPathOrSecretDisclosure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const secretPath = "/nonexistent/secret-env-dir-991/private-ca.pem"
	const secretPass = "my-super-secret-pw-771"
	p := &unifiDriveProvider{
		version: "test",
		deps: providerDeps{
			getenv: mapEnv(map[string]string{
				envURL:        "https://192.0.2.10",
				envUsername:   "terraform",
				envPassword:   secretPass,
				envCACertFile: secretPath,
			}),
		},
	}
	var schemaResp fwprovider.SchemaResponse
	p.Schema(ctx, fwprovider.SchemaRequest{}, &schemaResp)
	objType := schemaResp.Schema.Type().TerraformType(ctx)

	rawVal := tftypes.NewValue(objType, map[string]tftypes.Value{
		"url":                  tftypes.NewValue(tftypes.String, nil),
		"username":             tftypes.NewValue(tftypes.String, nil),
		"password":             tftypes.NewValue(tftypes.String, nil),
		"api_key":              tftypes.NewValue(tftypes.String, nil),
		"ca_cert_file":         tftypes.NewValue(tftypes.String, nil),
		"ca_cert_pem":          tftypes.NewValue(tftypes.String, nil),
		"insecure_skip_verify": tftypes.NewValue(tftypes.Bool, nil),
		"timeout_seconds":      tftypes.NewValue(tftypes.Number, nil),
	})

	var resp fwprovider.ConfigureResponse
	p.Configure(ctx, fwprovider.ConfigureRequest{
		Config: tfsdk.Config{Schema: schemaResp.Schema, Raw: rawVal},
	}, &resp)
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected unreadable CA certificate error")
	}
	for _, d := range resp.Diagnostics {
		text := d.Summary() + "\n" + d.Detail()
		if strings.Contains(text, secretPath) || strings.Contains(text, "secret-env-dir-991") || strings.Contains(text, secretPass) {
			t.Fatalf("diagnostic disclosed raw CA file path or secret:\n%s", text)
		}
	}
}

func TestProviderInsecureSkipVerifyWarning(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	ctx := context.Background()
	p := &unifiDriveProvider{version: "test", deps: providerDeps{getenv: mapEnv(nil)}}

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

func TestProviderDepsInjectionReadFileAndNewClient(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	preAuthClient, err := client.New(client.Config{
		URL:      srv.URL(),
		Username: testnas.DefaultUsername,
		Password: testnas.DefaultPassword,
		CAPEM:    srv.CAPEM(),
	})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}

	var readPath string
	var newClientCalls int
	factories := providerFactoriesWithDeps(providerDeps{
		getenv: mapEnv(map[string]string{
			envURL:        srv.URL(),
			envUsername:   testnas.DefaultUsername,
			envPassword:   testnas.DefaultPassword,
			envCACertFile: "/virtual/injected-ca.pem",
		}),
		readFile: func(p string) ([]byte, error) {
			readPath = p
			return srv.CAPEM(), nil
		},
		newClient: func(cfg client.Config) (*client.Client, error) {
			newClientCalls++
			if string(cfg.CAPEM) != string(srv.CAPEM()) {
				t.Errorf("expected injected CAPEM to flow into client.Config")
			}
			return preAuthClient, nil
		},
	})

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{{
			Config: `
provider "unifidrive" {}
data "unifidrive_drives" "all" {}
`,
			Check: resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.#", "4"),
		}},
	})
	if readPath != "/virtual/injected-ca.pem" {
		t.Fatalf("expected injected readFile path, got %q", readPath)
	}
	if newClientCalls == 0 {
		t.Fatal("expected injected newClient to be invoked")
	}
}

type stubPrivateState struct{}

func (*stubPrivateState) GetKey(context.Context, string) ([]byte, diag.Diagnostics) {
	panic("typed-nil privateStateReader must never be called")
}

func (*stubPrivateState) SetKey(context.Context, string, []byte) diag.Diagnostics {
	panic("typed-nil privateStateWriter must never be called")
}

func TestNonNilPrivateStateHelpersHandleTypedNil(t *testing.T) {
	t.Parallel()
	var typedNil *stubPrivateState
	var diags diag.Diagnostics
	setPrivateString(context.Background(), nonNilPrivateWriter(typedNil), "k", "v", &diags)
	if diags.HasError() {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}
	got, present := getOptionalPrivateDigest(context.Background(), nonNilPrivateReader(typedNil), "k", &diags)
	if diags.HasError() || present || got != "" {
		t.Fatalf("unexpected result for typed-nil reader: got=%q present=%v diags=%v", got, present, diags)
	}
}

func TestProviderConfigDiagnosticsExact5aead31(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "missing_url",
			err:  client.ErrConfigMissingURL,
			want: "unifidrive: missing URL (url attribute or UNIFIDRIVE_URL)",
		},
		{
			name: "missing_credentials",
			err:  client.ErrConfigMissingCredentials,
			want: "unifidrive: missing username or password (UNIFIDRIVE_USERNAME, UNIFIDRIVE_PASSWORD), or api_key",
		},
		{
			name: "conflicting_auth",
			err:  client.ErrConfigConflictingAuth,
			want: "unifidrive: username/password and api_key are mutually exclusive",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := formatProviderConfigError(tc.err, nil)
			if got != tc.want {
				t.Fatalf("formatProviderConfigError(%v):\n got: %q\nwant: %q", tc.err, got, tc.want)
			}
		})
	}

	// End-to-end provider Configure verification for missing URL and missing credentials.
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{{
			Config: `
provider "unifidrive" {}
data "unifidrive_drives" "all" {}
`,
			ExpectError: regexp.MustCompile(`unifidrive: missing URL \(url attribute or UNIFIDRIVE_URL\)`),
		}},
	})
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{{
			Config: `
provider "unifidrive" {
  url = "https://192.0.2.10"
}
data "unifidrive_drives" "all" {}
`,
			ExpectError: regexp.MustCompile(`unifidrive: missing username or password \(UNIFIDRIVE_USERNAME,\s+UNIFIDRIVE_PASSWORD\), or api_key`),
		}},
	})
}
