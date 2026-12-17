// Package provider exposes the UniFi Drive client to OpenTofu and Terraform.
//
// Data sources (read-only): unifidrive_system, unifidrive_storage_pools,
// unifidrive_identities, unifidrive_user, unifidrive_group,
// unifidrive_drives, unifidrive_nfs_clients, unifidrive_smb_settings,
// unifidrive_shared_drive_access.
// Resources: unifidrive_nfs_clients, unifidrive_shared_drive,
// unifidrive_shared_drive_access_policy, unifidrive_shared_drive_access_grant,
// and unifidrive_shared_drive_snapshot_policy.
package provider

import (
	"context"
	"errors"
	"os"
	"strconv"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

// Environment variables read when the matching provider attribute is unset.
const (
	envURL                = "UNIFIDRIVE_URL"
	envUsername           = "UNIFIDRIVE_USERNAME"
	envPassword           = "UNIFIDRIVE_PASSWORD" //nolint:gosec // G101: environment variable name, not a credential.
	envAPIKey             = "UNIFIDRIVE_API_KEY"  //nolint:gosec // G101: environment variable name, not a credential.
	envCACertFile         = "UNIFIDRIVE_CA_CERT_FILE"
	envCACertPEM          = "UNIFIDRIVE_CA_CERT_PEM"
	envInsecureSkipVerify = "UNIFIDRIVE_INSECURE_SKIP_VERIFY"
	envTimeoutSeconds     = "UNIFIDRIVE_TIMEOUT_SECONDS"

	minTimeoutSeconds     = int64(client.MinTimeout / time.Second)
	maxTimeoutSeconds     = int64(client.MaxTimeout / time.Second)
	defaultTimeoutSeconds = int64(client.DefaultTimeout / time.Second)
)

var (
	_ provider.Provider                   = (*unifiDriveProvider)(nil)
	_ provider.ProviderWithValidateConfig = (*unifiDriveProvider)(nil)
)

type providerDeps struct {
	getenv    func(string) string
	readFile  func(string) ([]byte, error)
	newClient func(client.Config) (*client.Client, error)
}

func defaultProviderDeps() providerDeps {
	return providerDeps{
		getenv:    os.Getenv,
		readFile:  os.ReadFile,
		newClient: client.New,
	}
}

type unifiDriveProvider struct {
	version string
	deps    providerDeps
}

// New returns the constructor expected by providerserver.
func New(version string) func() provider.Provider {
	return newWithDeps(version, defaultProviderDeps())
}

func newWithDeps(version string, deps providerDeps) func() provider.Provider {
	return func() provider.Provider {
		return &unifiDriveProvider{version: version, deps: deps}
	}
}

func (p *unifiDriveProvider) resolvedDeps() providerDeps {
	d := p.deps
	if d.getenv == nil {
		d.getenv = os.Getenv
	}
	if d.readFile == nil {
		d.readFile = os.ReadFile
	}
	if d.newClient == nil {
		d.newClient = client.New
	}
	return d
}

type providerModel struct {
	URL                types.String `tfsdk:"url"`
	Username           types.String `tfsdk:"username"`
	Password           types.String `tfsdk:"password"`
	APIKey             types.String `tfsdk:"api_key"`
	CACertFile         types.String `tfsdk:"ca_cert_file"`
	CACertPEM          types.String `tfsdk:"ca_cert_pem"`
	InsecureSkipVerify types.Bool   `tfsdk:"insecure_skip_verify"`
	TimeoutSeconds     types.Int64  `tfsdk:"timeout_seconds"`
}

func (p *unifiDriveProvider) Metadata(_ context.Context, _ provider.MetadataRequest, r *provider.MetadataResponse) {
	r.TypeName = "unifidrive"
	r.Version = p.version
}

func (p *unifiDriveProvider) Schema(_ context.Context, _ provider.SchemaRequest, r *provider.SchemaResponse) {
	const (
		descProvider = "Manages the shared drives and NFS permissions of a UniFi Drive NAS through the private, " +
			"undocumented API of the UniFi Drive web application, using the session of a local UniFi OS account " +
			"(or an API key on supported v2 endpoints). The API may change with any firmware update."
		descURL      = "Base URL of the NAS, for example `https://192.0.2.10`. Must use HTTPS and specify an origin only. Can also be set with the `UNIFIDRIVE_URL` environment variable."
		descUsername = "Local UniFi OS account used to log in. Use a dedicated account that is an administrator of the Drive application only, without MFA. Mutually exclusive with `api_key`. Can also be set with the `UNIFIDRIVE_USERNAME` environment variable."
		descPassword = "Password of the account. Prefer the `UNIFIDRIVE_PASSWORD` environment variable over writing it in a `.tf` file. Mutually exclusive with `api_key`."
		descAPIKey   = "UniFi OS API key (`X-API-KEY`) for read-only v2 endpoints that accept it. Mutually exclusive with `username` and `password`. Drive v1 endpoints require a local session and fail explicitly with an unsupported-auth diagnostic when using `api_key`. Can also be set with the `UNIFIDRIVE_API_KEY` environment variable." //nolint:gosec // G101: schema documentation string, not a credential
		descCAFile   = "Path to a PEM file with the certificate authority that signs the NAS certificate. Mutually exclusive with `ca_cert_pem`. Defaults to the system trust store. Can also be set with the `UNIFIDRIVE_CA_CERT_FILE` environment variable."
		descCAPEM    = "Inline PEM-encoded certificate authority bundle that signs the NAS certificate. Mutually exclusive with `ca_cert_file`. Defaults to the system trust store. Can also be set with the `UNIFIDRIVE_CA_CERT_PEM` environment variable."
		descInsecure = "Skip verification of the NAS TLS certificate. Not recommended: prefer `ca_cert_file` or `ca_cert_pem`. Emits a warning when enabled. Can also be set with the `UNIFIDRIVE_INSECURE_SKIP_VERIFY` environment variable (`true` or `1`). Defaults to `false`."
		descTimeout  = "Per-request HTTP timeout in seconds (between 5 and 300). Defaults to `30`. Can also be set with the `UNIFIDRIVE_TIMEOUT_SECONDS` environment variable."
	)
	// Auth and CA mutual-exclusion conflicts are validated in ValidateConfig and
	// Configure as provider-level diagnostics (not attribute-path diagnostics) so
	// OpenTofu/Terraform never prints HCL source lines containing api_key,
	// password, or ca_cert_pem values.
	r.Schema = schema.Schema{
		Description:         descProvider,
		MarkdownDescription: descProvider,
		Attributes: map[string]schema.Attribute{
			"url": schema.StringAttribute{
				Optional:            true,
				Description:         descURL,
				MarkdownDescription: descURL,
			},
			"username": schema.StringAttribute{
				Optional:            true,
				Description:         descUsername,
				MarkdownDescription: descUsername,
			},
			"password": schema.StringAttribute{
				Optional:            true,
				Sensitive:           true,
				Description:         descPassword,
				MarkdownDescription: descPassword,
			},
			"api_key": schema.StringAttribute{
				Optional:            true,
				Sensitive:           true,
				Description:         descAPIKey,
				MarkdownDescription: descAPIKey,
			},
			"ca_cert_file": schema.StringAttribute{
				Optional:            true,
				Description:         descCAFile,
				MarkdownDescription: descCAFile,
			},
			"ca_cert_pem": schema.StringAttribute{
				Optional:            true,
				Description:         descCAPEM,
				MarkdownDescription: descCAPEM,
			},
			"insecure_skip_verify": schema.BoolAttribute{
				Optional:            true,
				Description:         descInsecure,
				MarkdownDescription: descInsecure,
			},
			"timeout_seconds": schema.Int64Attribute{
				Optional:            true,
				Description:         descTimeout,
				MarkdownDescription: descTimeout,
				Validators: []validator.Int64{
					int64validator.Between(minTimeoutSeconds, maxTimeoutSeconds),
				},
			},
		},
	}
}

// resolveStringAttr returns the resolved value for an optional string attribute
// with environment fallback. Unknown HCL values are never substituted with env.
func resolveStringAttr(v types.String, env string, getenv func(string) string) string {
	if v.IsUnknown() {
		return ""
	}
	if !v.IsNull() && v.ValueString() != "" {
		return v.ValueString()
	}
	return getenv(env)
}

func validateProviderConflicts(m providerModel, getenv func(string) string, diags *diag.Diagnostics) {
	username := resolveStringAttr(m.Username, envUsername, getenv)
	password := resolveStringAttr(m.Password, envPassword, getenv)
	apiKey := resolveStringAttr(m.APIKey, envAPIKey, getenv)
	if (username != "" || password != "") && apiKey != "" {
		diags.AddError(
			"Conflicting authentication configuration",
			"api_key (or "+envAPIKey+") is mutually exclusive with username/password (or "+envUsername+"/"+envPassword+").",
		)
	}

	caFile := resolveStringAttr(m.CACertFile, envCACertFile, getenv)
	caPEM := resolveStringAttr(m.CACertPEM, envCACertPEM, getenv)
	if caFile != "" && caPEM != "" {
		diags.AddError(
			"Conflicting CA certificate configuration",
			"ca_cert_pem (or "+envCACertPEM+") is mutually exclusive with ca_cert_file (or "+envCACertFile+").",
		)
	}
}

func (p *unifiDriveProvider) ValidateConfig(ctx context.Context, req provider.ValidateConfigRequest, resp *provider.ValidateConfigResponse) {
	var m providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	validateProviderConflicts(m, p.resolvedDeps().getenv, &resp.Diagnostics)
}

func (p *unifiDriveProvider) Configure(ctx context.Context, req provider.ConfigureRequest, r *provider.ConfigureResponse) {
	var m providerModel
	r.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if r.Diagnostics.HasError() {
		return
	}
	// A value still unknown (computed later) must not silently fall back to
	// the environment variable.
	for name, v := range map[string]types.String{
		"url":          m.URL,
		"username":     m.Username,
		"password":     m.Password,
		"api_key":      m.APIKey,
		"ca_cert_file": m.CACertFile,
		"ca_cert_pem":  m.CACertPEM,
	} {
		if v.IsUnknown() {
			r.Diagnostics.AddError("Unknown provider configuration value", "The value of "+name+" must be known at plan time.")
		}
	}
	if m.InsecureSkipVerify.IsUnknown() {
		r.Diagnostics.AddAttributeError(path.Root("insecure_skip_verify"), "Unknown value", "The value of insecure_skip_verify must be known at plan time.")
	}
	if m.TimeoutSeconds.IsUnknown() {
		r.Diagnostics.AddAttributeError(path.Root("timeout_seconds"), "Unknown value", "The value of timeout_seconds must be known at plan time.")
	}
	if r.Diagnostics.HasError() {
		return
	}

	deps := p.resolvedDeps()

	insecure := m.InsecureSkipVerify.ValueBool()
	if m.InsecureSkipVerify.IsNull() {
		if v := deps.getenv(envInsecureSkipVerify); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				r.Diagnostics.AddError("Invalid environment variable",
					envInsecureSkipVerify+" must be a valid boolean (true, false, 1, or 0).")
				return
			}
			insecure = b
		}
	}
	if insecure {
		r.Diagnostics.AddAttributeWarning(
			path.Root("insecure_skip_verify"),
			"TLS certificate verification disabled",
			"insecure_skip_verify is enabled; the NAS TLS certificate will not be verified. Prefer ca_cert_file or ca_cert_pem instead.",
		)
	}

	timeoutSecs := defaultTimeoutSeconds
	if !m.TimeoutSeconds.IsNull() {
		timeoutSecs = m.TimeoutSeconds.ValueInt64()
	} else if v := deps.getenv(envTimeoutSeconds); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < minTimeoutSeconds || n > maxTimeoutSeconds {
			r.Diagnostics.AddError("Invalid environment variable",
				envTimeoutSeconds+" must be an integer between "+strconv.FormatInt(minTimeoutSeconds, 10)+" and "+strconv.FormatInt(maxTimeoutSeconds, 10)+".")
			return
		}
		timeoutSecs = n
	}

	validateProviderConflicts(m, deps.getenv, &r.Diagnostics)
	if r.Diagnostics.HasError() {
		return
	}

	baseURL := resolveStringAttr(m.URL, envURL, deps.getenv)
	username := resolveStringAttr(m.Username, envUsername, deps.getenv)
	password := resolveStringAttr(m.Password, envPassword, deps.getenv)
	apiKey := resolveStringAttr(m.APIKey, envAPIKey, deps.getenv)
	caFile := resolveStringAttr(m.CACertFile, envCACertFile, deps.getenv)
	caPEM := resolveStringAttr(m.CACertPEM, envCACertPEM, deps.getenv)

	secrets := collectSecrets(password, apiKey, caPEM)

	cfg := client.Config{
		URL:                baseURL,
		Username:           username,
		Password:           password,
		APIKey:             apiKey,
		InsecureSkipVerify: insecure,
		Timeout:            time.Duration(timeoutSecs) * time.Second,
	}
	switch {
	case caFile != "":
		pemBytes, err := deps.readFile(caFile)
		if err != nil {
			r.Diagnostics.AddError("Unreadable CA certificate", safeCAFileReadError(err))
			return
		}
		cfg.CAPEM = pemBytes
	case caPEM != "":
		cfg.CAPEM = []byte(caPEM)
	}

	c, err := deps.newClient(cfg)
	if err != nil {
		r.Diagnostics.AddError("Incomplete UniFi Drive configuration", formatProviderConfigError(err, secrets))
		return
	}
	pc := &providerClient{client: c, secrets: secrets}
	r.DataSourceData = pc
	r.ResourceData = pc
}

// formatProviderConfigError translates typed client configuration errors back
// into Terraform/OpenTofu attribute and UNIFIDRIVE_* environment variable
// guidance without leaking environment vocabulary into internal/client.
func formatProviderConfigError(err error, secrets []string) string {
	switch {
	case errors.Is(err, client.ErrConfigMissingURL):
		return "unifidrive: missing URL (url attribute or UNIFIDRIVE_URL)"
	case errors.Is(err, client.ErrConfigMissingCredentials):
		return "unifidrive: missing username or password (UNIFIDRIVE_USERNAME, UNIFIDRIVE_PASSWORD), or api_key"
	case errors.Is(err, client.ErrConfigConflictingAuth):
		return "unifidrive: username/password and api_key are mutually exclusive"
	default:
		return redactDiagText(err.Error(), secrets...)
	}
}

// safeCAFileReadError classifies file read failures without echoing the raw
// filesystem path (which may originate from UNIFIDRIVE_CA_CERT_FILE).
func safeCAFileReadError(err error) string {
	switch {
	case os.IsNotExist(err):
		return "The configured CA certificate file does not exist. Verify `ca_cert_file` or `UNIFIDRIVE_CA_CERT_FILE`."
	case os.IsPermission(err):
		return "Permission denied while reading the configured CA certificate file. Verify file permissions for `ca_cert_file` or `UNIFIDRIVE_CA_CERT_FILE`."
	default:
		return "The configured CA certificate file could not be read. Verify `ca_cert_file` or `UNIFIDRIVE_CA_CERT_FILE` points to a readable PEM file."
	}
}

func (p *unifiDriveProvider) DataSources(context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		newDrivesDataSource,
		newGroupDataSource,
		newIdentitiesDataSource,
		newNFSClientsDataSource,
		newSharedDriveAccessDataSource,
		newSMBSettingsDataSource,
		newStoragePoolsDataSource,
		newSystemDataSource,
		newUserDataSource,
	}
}

func (p *unifiDriveProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		newNFSClientsResource,
		newSharedDriveAccessGrantResource,
		newSharedDriveAccessPolicyResource,
		newSharedDriveResource,
		newSharedDriveSnapshotPolicyResource,
	}
}
