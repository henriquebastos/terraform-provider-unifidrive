package provider

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dsschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	fwprovider "github.com/hashicorp/terraform-plugin-framework/provider"
	pschema "github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

// TestCharacterizationDiagnosticFormatting locks the exact summary and detail
// strings emitted by formatClientDiagnostic at baseline commit 5aead31 for all
// critical ErrorKind branches, safety blocks, MFA 499, identity PII
// suppression, and blacklist rejection.
func TestCharacterizationDiagnosticFormatting(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name        string
		dctx        diagContext
		err         error
		wantSummary string
		wantDetail  string
	}{
		{
			name: "missing_drive_confirmed_with_id_and_name",
			dctx: diagContext{
				Action:       "read shared drive",
				ResourceType: "unifidrive_shared_drive",
				ResourceID:   "d-media",
				ResourceName: "Media",
			},
			err: &client.Error{
				Kind:    client.KindNotFound,
				Message: `drive id "d-media" not found`,
				Cause:   client.ErrDriveNotFound,
			},
			wantSummary: "Shared drive not found on NAS",
			wantDetail: "Shared drive \"Media\" (id \"d-media\") was not found in a valid NAS inventory read. " +
				"To prevent silently proposing a new empty resource over a missing or renamed share, this provider keeps the resource in state and fails closed.\n\n" +
				"Recovery options:\n" +
				"1. Detach from state without modifying the NAS by replacing the `resource \"unifidrive_shared_drive\" \"<name>\"` block with:\n\n" +
				"  removed {\n" +
				"    from = unifidrive_shared_drive.<name>\n" +
				"    lifecycle {\n" +
				"      destroy = false\n" +
				"    }\n" +
				"  }\n\n" +
				"and running `tofu apply -refresh=false`, or by running `tofu state rm unifidrive_shared_drive.<name>` (or `terraform state rm`).\n" +
				"2. If the drive was restored on the NAS under a new ID, detach the stale state entry and import the restored resource: `tofu import unifidrive_shared_drive.<name> <new-id>`." +
				"\n\nNAS detail: drive id \"d-media\" not found",
		},
		{
			name: "missing_drive_confirmed_id_only",
			dctx: diagContext{
				Action:       "read snapshot policy",
				ResourceType: "unifidrive_shared_drive_snapshot_policy",
				ResourceID:   "d-media",
			},
			err: &client.Error{
				Kind:  client.KindNotFound,
				Cause: client.ErrDriveNotFound,
			},
			wantSummary: "Shared drive not found on NAS",
			wantDetail: "Shared drive id \"d-media\" was not found in a valid NAS inventory read. " +
				"To prevent silently proposing a new empty resource over a missing or renamed share, this provider keeps the resource in state and fails closed.\n\n" +
				"Recovery options:\n" +
				"1. Detach from state without modifying the NAS by replacing the `resource \"unifidrive_shared_drive_snapshot_policy\" \"<name>\"` block with:\n\n" +
				"  removed {\n" +
				"    from = unifidrive_shared_drive_snapshot_policy.<name>\n" +
				"    lifecycle {\n" +
				"      destroy = false\n" +
				"    }\n" +
				"  }\n\n" +
				"and running `tofu apply -refresh=false`, or by running `tofu state rm unifidrive_shared_drive_snapshot_policy.<name>` (or `terraform state rm`).\n" +
				"2. If the drive was restored on the NAS under a new ID, detach the stale state entry and import the restored resource: `tofu import unifidrive_shared_drive_snapshot_policy.<name> <new-id>`.",
		},
		{
			name: "route_404_not_missing_drive",
			dctx: diagContext{
				Action:       "read shared drive",
				ResourceType: "unifidrive_shared_drive",
				ResourceID:   "d-media",
				ResourceName: "Media",
			},
			err: &client.Error{
				Kind:    client.KindNotFound,
				Status:  404,
				Path:    "/drives",
				Code:    "ErrNotFound",
				Message: "route not found",
			},
			wantSummary: "UniFi Drive endpoint or resource not found",
			wantDetail: "The UniFi Drive API endpoint returned a not-found response without a valid inventory read. " +
				"No state changes were proposed; verify the NAS firmware/Drive version and endpoint availability. Endpoint: /drives. HTTP status: 404. Detail: route not found",
		},
		{
			name: "identity_mismatch_with_conflicting_id",
			dctx: diagContext{
				Action:       "read shared drive",
				ResourceType: "unifidrive_shared_drive",
				ResourceID:   "d-old",
				ResourceName: "Media",
			},
			err: &client.Error{
				Kind:          client.KindIdentityMismatch,
				ConflictingID: "d-new-42",
				Message:       "replaced",
			},
			wantSummary: "Shared drive identity mismatch",
			wantDetail: "Tracked shared drive \"Media\" (id \"d-old\") no longer exists on the NAS, " +
				"but another drive with the same name exists under a different ID (\"d-new-42\"). " +
				"This provider refuses to silently adopt a replacement drive because it may have different data, quota, or permissions.\n\n" +
				"Recovery options:\n" +
				"1. Inspect the NAS to confirm whether the replacement drive is the expected share.\n" +
				"2. Detach the stale state entry by replacing the `resource \"unifidrive_shared_drive\" \"<name>\"` block with:\n\n" +
				"  removed {\n" +
				"    from = unifidrive_shared_drive.<name>\n" +
				"    lifecycle {\n" +
				"      destroy = false\n" +
				"    }\n" +
				"  }\n\n" +
				"and running `tofu apply -refresh=false`, or run `tofu state rm unifidrive_shared_drive.<name>`.\n" +
				"3. If you intend to manage the replacement drive, import it explicitly: `tofu import unifidrive_shared_drive.<name> d-new-42`.",
		},
		{
			name: "ambiguous_write_create_with_created_id",
			dctx: diagContext{
				Action:       "create shared drive",
				ResourceType: "unifidrive_shared_drive",
				ResourceName: "Media",
			},
			err: &client.Error{
				Kind:      client.KindAmbiguousWrite,
				CreatedID: "d-created-99",
			},
			wantSummary: "Ambiguous write result: drive created on NAS",
			wantDetail: "Shared drive \"Media\" was created on the NAS with ID \"d-created-99\" even though the write response failed ambiguously. " +
				"The provider did NOT retry creation to prevent duplicate drives.\n\n" +
				"Import the created drive into state instead of retrying creation:\n  tofu import unifidrive_shared_drive.<name> d-created-99\n(or `terraform import unifidrive_shared_drive.<name> d-created-99`).",
		},
		{
			name: "ambiguous_write_rename",
			dctx: diagContext{
				Action:       "rename shared drive",
				ResourceType: "unifidrive_shared_drive",
				ResourceID:   "d-media",
			},
			err: &client.Error{
				Kind:    client.KindAmbiguousWrite,
				Code:    "rename_readback_failed",
				Message: "post-rename readback timed out.",
			},
			wantSummary: "Ambiguous rename result on UniFi Drive NAS",
			wantDetail: "The rename request was sent to the UniFi Drive NAS, but confirming the updated drive name failed. " +
				"post-rename readback timed out. " +
				"Inspect tracked drive ID \"d-media\" and its current name on the NAS (via `data.unifidrive_drives` or the UniFi Drive web UI), then re-run `tofu plan` to refresh state before retrying.",
		},
		{
			name: "precondition_failed_default_toctou",
			dctx: diagContext{
				Action:       "update shared drive",
				ResourceType: "unifidrive_shared_drive",
			},
			err: &client.Error{
				Kind:    client.KindPreconditionFailed,
				Message: "drive digest changed on NAS",
			},
			wantSummary: "NAS state changed since plan (precondition failed)",
			wantDetail: "The target state on the UniFi Drive NAS changed between plan and apply, so the write was aborted before mutating the NAS.\n\n" +
				"drive digest changed on NAS\n\n" +
				"Re-run `tofu plan` (or `terraform plan`) to refresh and review the live NAS state before applying again.",
		},
		{
			name: "precondition_failed_pool_not_operational",
			dctx: diagContext{
				Action:       "create shared drive",
				ResourceType: "unifidrive_shared_drive",
			},
			err: &client.Error{
				Kind:    client.KindPreconditionFailed,
				Code:    "pool_not_operational",
				Message: "storage pool \"pool-1\" is degraded",
			},
			wantSummary: "Storage pool is not operational",
			wantDetail: "storage pool \"pool-1\" is degraded\n\n" +
				"Inspect pool health via `data.unifidrive_storage_pools` or the UniFi Drive web UI and resolve any degraded or initializing pool state before creating a shared drive.",
		},
		{
			name: "precondition_failed_quota_below_usage",
			dctx: diagContext{
				Action:       "update shared drive",
				ResourceType: "unifidrive_shared_drive",
			},
			err: &client.Error{
				Kind:    client.KindPreconditionFailed,
				Code:    "quota_below_usage",
				Message: "requested quota is below current usage",
				Detail:  "set allow_below_usage = true to override",
			},
			wantSummary: "Quota below current usage rejected",
			wantDetail:  "requested quota is below current usage set allow_below_usage = true to override",
		},
		{
			name: "precondition_failed_snapshot_prune_blocked",
			dctx: diagContext{
				Action:       "update shared drive snapshot policy",
				ResourceType: "unifidrive_shared_drive_snapshot_policy",
			},
			err: &client.Error{
				Kind:    client.KindPreconditionFailed,
				Code:    "snapshot_prune_blocked",
				Message: "reducing max_snapshots would prune existing snapshots",
			},
			wantSummary: "Snapshot pruning blocked",
			wantDetail:  "reducing max_snapshots would prune existing snapshots",
		},
		{
			name: "auth_mode_unsupported",
			dctx: diagContext{
				Action:       "read drives",
				ResourceType: "unifidrive_drives",
			},
			err: &client.Error{
				Kind: client.KindAuthModeUnsupported,
				Path: "/proxy/drive/api/v1/drives",
			},
			wantSummary: "Authentication mode unsupported for endpoint",
			wantDetail: "This UniFi Drive endpoint requires a local UniFi OS session (`username` and `password`, or `UNIFIDRIVE_USERNAME` and `UNIFIDRIVE_PASSWORD`). " +
				"API key authentication (`api_key` / `UNIFIDRIVE_API_KEY`) is not accepted by Drive v1 endpoints.\n\n" +
				"Configure the provider with a dedicated local Drive-only account (`username` + `password`) instead of `api_key`. (endpoint: /proxy/drive/api/v1/drives)",
		},
		{
			name: "auth_failed_mfa_499",
			dctx: diagContext{
				Action:  "read system device info",
				Secrets: []string{"mfa-secret-pw"},
			},
			err: &client.Error{
				Kind:    client.KindAuthFailed,
				Status:  499,
				Code:    "login_mfa_required",
				Message: "mfa-secret-pw",
			},
			wantSummary: "UniFi Drive login requires MFA (HTTP 499)",
			wantDetail: "Authentication to the UniFi OS console was rejected because the account requires multi-factor authentication (HTTP 499). " +
				"This provider does not support interactive MFA sessions, and failed login attempts are latched for the rest of this run to prevent account lockout.\n\n" +
				"Use an API key (`api_key` / `UNIFIDRIVE_API_KEY`) for read-only v2 inventory data sources " +
				"(`unifidrive_system`, `unifidrive_storage_pools`, `unifidrive_identities`, `unifidrive_user`, `unifidrive_group`), " +
				"or configure a dedicated local UniFi OS account with MFA disabled for Drive v1 data sources and resources.",
		},
		{
			name: "identity_pii_suppression_and_unsafe_contract_drift_code_clamping",
			dctx: diagContext{
				Action:       "read shared drive access",
				ResourceType: "unifidrive_shared_drive_access",
				Secrets:      []string{"top-secret-token"},
			},
			err: &client.Error{
				Kind:    client.KindContractDrift,
				Status:  200,
				Path:    "/proxy/drive/api/v2/drives/d-1/members",
				Code:    "user_alice_doe_invalid",
				Message: "Alice Doe <alice@example.invalid> top-secret-token",
			},
			wantSummary: "Unexpected UniFi Drive API response (contract drift)",
			wantDetail: "The UniFi Drive NAS returned an unexpected, malformed, or incomplete API response. " +
				"The provider failed closed to protect NAS state from partial reads or firmware API changes. " +
				"Endpoint: /proxy/drive/api/v2/drives/d-1/members. Code: identity_contract_drift.",
		},
		{
			name: "identity_pii_suppression_preserves_safe_contract_drift_code",
			dctx: diagContext{
				Action:       "read identities",
				ResourceType: "unifidrive_identities",
			},
			err: &client.Error{
				Kind:    client.KindContractDrift,
				Status:  200,
				Path:    "/proxy/users/api/v2/users",
				Code:    "invalid_users",
				Message: "Bob Secret bob@example.invalid",
			},
			wantSummary: "Unexpected UniFi Drive API response (contract drift)",
			wantDetail: "The UniFi Drive NAS returned an unexpected, malformed, or incomplete API response. " +
				"The provider failed closed to protect NAS state from partial reads or firmware API changes. " +
				"Endpoint: /proxy/users/api/v2/users. Code: invalid_users.",
		},
		{
			name: "blacklist_rejection",
			dctx: diagContext{
				Action:       "create shared drive",
				ResourceType: "unifidrive_shared_drive",
			},
			err: &client.Error{
				Kind: client.KindConflict,
				Code: "blacklisted_name",
			},
			wantSummary: "Reserved shared drive name",
			wantDetail:  "The proposed shared drive name is reserved by the NAS blacklist (GET /proxy/drive/api/v1/blacklist) and cannot be used.",
		},
		{
			name: "unsupported_not_shared",
			dctx: diagContext{
				Action:       "read shared drive",
				ResourceType: "unifidrive_shared_drive",
			},
			err: &client.Error{
				Kind:    client.KindUnsupported,
				Code:    "not_shared",
				Message: "drive d-personal is a personal drive, not a shared drive",
			},
			wantSummary: "Not a shared drive",
			wantDetail:  "drive d-personal is a personal drive, not a shared drive",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotSummary, gotDetail := formatClientDiagnostic(tc.dctx, tc.err)
			if gotSummary != tc.wantSummary {
				t.Fatalf("summary:\n got: %q\nwant: %q", gotSummary, tc.wantSummary)
			}
			if gotDetail != tc.wantDetail {
				t.Fatalf("detail:\n got: %q\nwant: %q", gotDetail, tc.wantDetail)
			}
		})
	}
}

// TestCharacterizationSnapshotAdoptionSemantics locks the provider's adoption
// equivalence predicate, which deliberately compares the full schedule even
// when Schedule.Enable is false (unlike client.snapshotPolicyConverged).
func TestCharacterizationSnapshotAdoptionSemantics(t *testing.T) {
	t.Parallel()
	base := client.SnapshotPolicy{
		Enabled:      true,
		MaxSnapshots: 16,
		Schedule: client.SnapshotSchedule{
			Enable:       false,
			Weekdays:     "*",
			Monthdays:    "",
			FirstRunTime: "00:00",
			LastRunTime:  "23:59",
			Interval:     0,
		},
	}
	diffInactiveWindow := base
	diffInactiveWindow.Schedule.Weekdays = "1,3,5"
	diffInactiveWindow.Schedule.Interval = 60

	if !snapshotPoliciesEquivalent(base, base) {
		t.Fatal("expected identical snapshot policies to be equivalent")
	}
	if snapshotPoliciesEquivalent(diffInactiveWindow, base) {
		t.Fatal("expected snapshotPoliciesEquivalent to reject differing inactive schedule fields even when Schedule.Enable=false")
	}
	disabledLive := base
	disabledLive.Enabled = false
	if snapshotPoliciesEquivalent(disabledLive, base) {
		t.Fatal("expected disabled live policy not to match enabled desired policy")
	}
}

// TestCharacterizationSystemCapabilityReasons locks the exact user-visible
// capability reason strings exposed by data.unifidrive_system at baseline
// 5aead31 across all 10 domains for both api_key and session auth modes,
// verifying that moving Terraform resource/data-source prose out of
// internal/client into internal/provider preserves every string byte-for-byte.
func TestCharacterizationSystemCapabilityReasons(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)

	wantCommon := map[string]string{
		"system_info":   "Verified via GET /proxy/drive/api/v2/systems/device-info (and GET /api/system).",
		"storage_pools": "Verified via GET /proxy/drive/api/v2/storage.",
		"identities":    "Verified via GET /proxy/users/api/v2/users and /proxy/users/api/v2/user_groups.",
		"blacklist":     "Verified via GET /proxy/drive/api/v1/blacklist under both API key and session auth.",
	}
	wantAPIKey := map[string]string{
		"drives":         "Drive v1/v2 drives routes require a local MFA-less session account (API key returns HTTP 500).",
		"shared_drives":  "Shared drive create/read/update/rename routes require a local MFA-less session account.",
		"nfs":            "NFS advanced settings routes require a local MFA-less session account (API key returns HTTP 403 invalid auth user ID).",
		"smb":            "Global SMB, Time Machine, file-sharing, and Advanced ACL observation routes require a local MFA-less session account (API key returns HTTP 403 invalid auth user ID).",
		"snapshots":      "Snapshot policy routes require a local MFA-less session account (API key returns HTTP 403 invalid auth user ID).",
		"access_control": "Drive ACL/member management routes require a local MFA-less session account (API key returns HTTP 403 invalid auth user ID).",
	}
	wantSession := map[string]string{
		"drives":         "Verified via GET /proxy/drive/api/v1/drives and GET /proxy/drive/api/v1/shared under local session auth.",
		"shared_drives":  "Create, read, quota, recycle bin, creation-only encryption/initial access, and guarded rename supported via Drive v1 routes; delete is intentionally detach-only.",
		"nfs":            "Read and guarded PATCH supported via /proxy/drive/api/v1/services/nfs/advanced-settings.",
		"smb":            "Global SMB, Time Machine, NFS, file-sharing, and Advanced ACL settings are observable via Drive 4.6.4 session endpoints (data.unifidrive_smb_settings); per-share recycle bin is managed on unifidrive_shared_drive.",
		"snapshots":      "Shared drive snapshot policies are manageable via PUT /proxy/drive/api/v1/snapshot-settings/shared/:name (unifidrive_shared_drive_snapshot_policy); destructive DELETE is intentionally never called.",
		"access_control": "Shared drive RBAC member/group policies and surgical grants are manageable via Drive v2 session routes (unifidrive_shared_drive_access_policy, unifidrive_shared_drive_access_grant) and effective access is observable via data.unifidrive_shared_drive_access.",
	}

	merge := func(a, b map[string]string) map[string]string {
		out := make(map[string]string, len(a)+len(b))
		for k, v := range a {
			out[k] = v
		}
		for k, v := range b {
			out[k] = v
		}
		return out
	}

	modes := []struct {
		name string
		cfg  client.Config
		want map[string]string
	}{
		{
			name: "api_key",
			cfg:  client.Config{URL: srv.URL(), APIKey: testnas.DefaultAPIKey, CAPEM: srv.CAPEM()},
			want: merge(wantCommon, wantAPIKey),
		},
		{
			name: "session",
			cfg:  client.Config{URL: srv.URL(), Username: testnas.DefaultUsername, Password: testnas.DefaultPassword, CAPEM: srv.CAPEM()},
			want: merge(wantCommon, wantSession),
		},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			c, err := client.New(tc.cfg)
			if err != nil {
				t.Fatalf("client.New: %v", err)
			}
			caps, err := c.ProbeCapabilities(context.Background())
			if err != nil {
				t.Fatalf("ProbeCapabilities: %v", err)
			}
			if len(caps.Domains) != len(tc.want) {
				t.Fatalf("len(Domains) = %d, want %d", len(caps.Domains), len(tc.want))
			}
			for domain, wantReason := range tc.want {
				dom, ok := caps.Domains[domain]
				if !ok {
					t.Fatalf("missing domain %q", domain)
				}
				m := capabilityModelFromDomain(caps.AuthMode, domain, dom)
				if got := m.Reason.ValueString(); got != wantReason {
					t.Fatalf("domain %q reason:\n got: %q\nwant: %q", domain, got, wantReason)
				}
			}
		})
	}
}

// TestCharacterizationSchemaSnapshot locks the complete attribute and block
// schema surface (names, types, and required/optional/computed/sensitive flags)
// of the provider, every resource, and every data source at baseline 5aead31 so
// zero accidental schema drift can ever sneak into future refactorings.
func TestCharacterizationSchemaSnapshot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := New("test")()

	var lines []string

	var pResp fwprovider.SchemaResponse
	p.Schema(ctx, fwprovider.SchemaRequest{}, &pResp)
	if pResp.Diagnostics.HasError() {
		t.Fatalf("provider schema diagnostics: %v", pResp.Diagnostics)
	}
	lines = append(lines, "provider unifidrive:")
	lines = append(lines, snapshotProviderAttrs(pResp.Schema.Attributes)...)

	type namedLines struct {
		name  string
		lines []string
	}

	var resources []namedLines
	for _, fn := range p.Resources(ctx) {
		r := fn()
		var mResp resource.MetadataResponse
		r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "unifidrive"}, &mResp)
		var sResp resource.SchemaResponse
		r.Schema(ctx, resource.SchemaRequest{}, &sResp)
		if sResp.Diagnostics.HasError() {
			t.Fatalf("resource %s schema diagnostics: %v", mResp.TypeName, sResp.Diagnostics)
		}
		var rLines []string
		rLines = append(rLines, fmt.Sprintf("resource %s (v%d):", mResp.TypeName, sResp.Schema.Version))
		rLines = append(rLines, snapshotResourceAttrs(sResp.Schema.Attributes, "  ")...)
		rLines = append(rLines, snapshotResourceBlocks(sResp.Schema.Blocks, "  ")...)
		resources = append(resources, namedLines{name: mResp.TypeName, lines: rLines})
	}
	sort.Slice(resources, func(i, j int) bool { return resources[i].name < resources[j].name })
	for _, item := range resources {
		lines = append(lines, item.lines...)
	}

	var dataSources []namedLines
	for _, fn := range p.DataSources(ctx) {
		ds := fn()
		var mResp datasource.MetadataResponse
		ds.Metadata(ctx, datasource.MetadataRequest{ProviderTypeName: "unifidrive"}, &mResp)
		var sResp datasource.SchemaResponse
		ds.Schema(ctx, datasource.SchemaRequest{}, &sResp)
		if sResp.Diagnostics.HasError() {
			t.Fatalf("data source %s schema diagnostics: %v", mResp.TypeName, sResp.Diagnostics)
		}
		var dLines []string
		dLines = append(dLines, fmt.Sprintf("data %s:", mResp.TypeName))
		dLines = append(dLines, snapshotDataSourceAttrs(sResp.Schema.Attributes, "  ")...)
		dLines = append(dLines, snapshotDataSourceBlocks(sResp.Schema.Blocks, "  ")...)
		dataSources = append(dataSources, namedLines{name: mResp.TypeName, lines: dLines})
	}
	sort.Slice(dataSources, func(i, j int) bool { return dataSources[i].name < dataSources[j].name })
	for _, item := range dataSources {
		lines = append(lines, item.lines...)
	}

	got := strings.Join(lines, "\n")
	const want = `provider unifidrive:
  api_key: basetypes.StringType [opt,sens]
  ca_cert_file: basetypes.StringType [opt]
  ca_cert_pem: basetypes.StringType [opt]
  insecure_skip_verify: basetypes.BoolType [opt]
  password: basetypes.StringType [opt,sens]
  timeout_seconds: basetypes.Int64Type [opt]
  url: basetypes.StringType [opt]
  username: basetypes.StringType [opt]
resource unifidrive_nfs_clients (v0):
  allow_client_removal: types.SetType[basetypes.StringType] [opt]
  clients: types.SetType[types.ObjectType["async":basetypes.BoolType, "client":basetypes.StringType, "shares":types.MapType[basetypes.StringType]]] [req]
    async: basetypes.BoolType [opt,comp]
    client: basetypes.StringType [req]
    shares: types.MapType[basetypes.StringType] [req]
  id: basetypes.StringType [comp]
resource unifidrive_shared_drive (v0):
  allow_rename: basetypes.BoolType [opt,comp]
  encryption: types.ObjectType["enabled":basetypes.BoolType, "pool_password_wo":basetypes.StringType] [opt]
    enabled: basetypes.BoolType [req]
    pool_password_wo: basetypes.StringType [opt,sens,wo]
  encryption_status: basetypes.StringType [comp]
  id: basetypes.StringType [comp]
  initial_access: types.ObjectType["groups":types.SetType[types.ObjectType["group_id":basetypes.StringType, "role":basetypes.StringType]], "members":types.SetType[types.ObjectType["role":basetypes.StringType, "user_id":basetypes.StringType]]] [opt]
    groups: types.SetType[types.ObjectType["group_id":basetypes.StringType, "role":basetypes.StringType]] [opt]
      group_id: basetypes.StringType [req]
      role: basetypes.StringType [req]
    members: types.SetType[types.ObjectType["role":basetypes.StringType, "user_id":basetypes.StringType]] [opt]
      role: basetypes.StringType [req]
      user_id: basetypes.StringType [req]
  name: basetypes.StringType [req]
  nfs_isolated: basetypes.BoolType [comp]
  observed_quota_bytes: basetypes.Int64Type [comp]
  observed_quota_gb: basetypes.Int64Type [comp]
  observed_quota_known: basetypes.BoolType [comp]
  observed_quota_unlimited: basetypes.BoolType [comp]
  quota: basetypes.Int64Type [comp]
  quota_policy: types.ObjectType["allow_below_usage":basetypes.BoolType, "limit_gb":basetypes.Int64Type, "unlimited":basetypes.BoolType] [opt]
    allow_below_usage: basetypes.BoolType [opt,comp]
    limit_gb: basetypes.Int64Type [opt]
    unlimited: basetypes.BoolType [opt]
  recycle_bin: types.ObjectType["enabled":basetypes.BoolType] [opt]
    enabled: basetypes.BoolType [req]
  remote_backup_enabled: basetypes.BoolType [comp]
  samba_recycle_enabled: basetypes.BoolType [comp]
  security: basetypes.StringType [comp]
  snapshot_enabled: basetypes.BoolType [comp]
  status: basetypes.StringType [comp]
  storage_pool_id: basetypes.StringType [opt,comp]
  type: basetypes.StringType [comp]
  usage_bytes: basetypes.Int64Type [comp]
resource unifidrive_shared_drive_access_grant (v0):
  id: basetypes.StringType [comp]
  principal_id: basetypes.StringType [req]
  principal_type: basetypes.StringType [req]
  role: basetypes.StringType [req]
  shared_drive_id: basetypes.StringType [req]
resource unifidrive_shared_drive_access_policy (v0):
  exclusivity_verifiable: basetypes.BoolType [comp]
  groups: types.SetType[types.ObjectType["group_id":basetypes.StringType, "role":basetypes.StringType]] [req]
    group_id: basetypes.StringType [req]
    role: basetypes.StringType [req]
  id: basetypes.StringType [comp]
  implicit_admin_ids: types.ListType[basetypes.StringType] [comp]
  members: types.SetType[types.ObjectType["role":basetypes.StringType, "user_id":basetypes.StringType]] [req]
    role: basetypes.StringType [req]
    user_id: basetypes.StringType [req]
  nfs_export_clients: types.ListType[basetypes.StringType] [comp]
  public_link_count: basetypes.Int64Type [comp]
  require_exclusivity_proof: basetypes.BoolType [opt,comp]
  shared_drive_id: basetypes.StringType [req]
  smb_enabled: basetypes.BoolType [comp]
  time_machine_enabled: basetypes.BoolType [comp]
  unverifiable_channels: types.ListType[basetypes.StringType] [comp]
resource unifidrive_shared_drive_snapshot_policy (v0):
  allow_prune_existing_snapshots: basetypes.BoolType [opt,comp]
  existing_snapshot_count: basetypes.Int64Type [comp]
  first_run_time: basetypes.StringType [opt,comp]
  id: basetypes.StringType [comp]
  independent_backup: basetypes.BoolType [comp]
  interval_minutes: basetypes.Int64Type [opt,comp]
  last_run_time: basetypes.StringType [opt,comp]
  latest_snapshot_at: basetypes.StringType [comp]
  locked_snapshot_count: basetypes.Int64Type [comp]
  max_snapshots: basetypes.Int64Type [req]
  monthdays: basetypes.StringType [opt,comp]
  schedule_enabled: basetypes.BoolType [req]
  shared_drive_id: basetypes.StringType [req]
  weekdays: basetypes.StringType [opt,comp]
data unifidrive_drives:
  drives: types.ListType[types.ObjectType["encryption_status":basetypes.StringType, "groups":types.ListType[types.ObjectType["group_id":basetypes.StringType, "role":basetypes.StringType]], "id":basetypes.StringType, "member_count":basetypes.Int64Type, "members":types.ListType[types.ObjectType["role":basetypes.StringType, "user_id":basetypes.StringType]], "name":basetypes.StringType, "nfs_isolated":basetypes.BoolType, "quota":basetypes.Int64Type, "quota_bytes":basetypes.Int64Type, "quota_known":basetypes.BoolType, "quota_unlimited":basetypes.BoolType, "remote_backup_enabled":basetypes.BoolType, "role":basetypes.StringType, "samba_recycle_enabled":basetypes.BoolType, "snapshot_enabled":basetypes.BoolType, "status":basetypes.StringType, "storage_pool_id":basetypes.StringType, "type":basetypes.StringType, "usage_bytes":basetypes.Int64Type]] [comp]
    encryption_status: basetypes.StringType [comp]
    groups: types.ListType[types.ObjectType["group_id":basetypes.StringType, "role":basetypes.StringType]] [comp]
      group_id: basetypes.StringType [comp]
      role: basetypes.StringType [comp]
    id: basetypes.StringType [comp]
    member_count: basetypes.Int64Type [comp]
    members: types.ListType[types.ObjectType["role":basetypes.StringType, "user_id":basetypes.StringType]] [comp]
      role: basetypes.StringType [comp]
      user_id: basetypes.StringType [comp]
    name: basetypes.StringType [comp]
    nfs_isolated: basetypes.BoolType [comp]
    quota: basetypes.Int64Type [comp]
    quota_bytes: basetypes.Int64Type [comp]
    quota_known: basetypes.BoolType [comp]
    quota_unlimited: basetypes.BoolType [comp]
    remote_backup_enabled: basetypes.BoolType [comp]
    role: basetypes.StringType [comp]
    samba_recycle_enabled: basetypes.BoolType [comp]
    snapshot_enabled: basetypes.BoolType [comp]
    status: basetypes.StringType [comp]
    storage_pool_id: basetypes.StringType [comp]
    type: basetypes.StringType [comp]
    usage_bytes: basetypes.Int64Type [comp]
data unifidrive_group:
  id: basetypes.StringType [opt,comp]
  member_user_ids: types.ListType[basetypes.StringType] [comp]
  name: basetypes.StringType [opt,comp]
data unifidrive_identities:
  groups: types.ListType[types.ObjectType["id":basetypes.StringType, "member_user_ids":types.ListType[basetypes.StringType], "name":basetypes.StringType]] [comp]
    id: basetypes.StringType [comp]
    member_user_ids: types.ListType[basetypes.StringType] [comp]
    name: basetypes.StringType [comp]
  users: types.ListType[types.ObjectType["display_name":basetypes.StringType, "drive_permissions":types.ListType[basetypes.StringType], "email":basetypes.StringType, "group_ids":types.ListType[basetypes.StringType], "id":basetypes.StringType, "is_drive_admin":basetypes.BoolType, "local_account_exist":basetypes.BoolType, "only_local_account":basetypes.BoolType, "roles":types.ListType[types.ObjectType["id":basetypes.StringType, "name":basetypes.StringType, "system_role":basetypes.BoolType]], "sso_uuid":basetypes.StringType, "status":basetypes.StringType, "user_status":basetypes.StringType, "username":basetypes.StringType]] [comp]
    display_name: basetypes.StringType [comp]
    drive_permissions: types.ListType[basetypes.StringType] [comp]
    email: basetypes.StringType [comp]
    group_ids: types.ListType[basetypes.StringType] [comp]
    id: basetypes.StringType [comp]
    is_drive_admin: basetypes.BoolType [comp]
    local_account_exist: basetypes.BoolType [comp]
    only_local_account: basetypes.BoolType [comp]
    roles: types.ListType[types.ObjectType["id":basetypes.StringType, "name":basetypes.StringType, "system_role":basetypes.BoolType]] [comp]
      id: basetypes.StringType [comp]
      name: basetypes.StringType [comp]
      system_role: basetypes.BoolType [comp]
    sso_uuid: basetypes.StringType [comp]
    status: basetypes.StringType [comp]
    user_status: basetypes.StringType [comp]
    username: basetypes.StringType [comp]
data unifidrive_nfs_clients:
  clients: types.ListType[types.ObjectType["async":basetypes.BoolType, "client":basetypes.StringType, "shares":types.ListType[types.ObjectType["export_path":basetypes.StringType, "id":basetypes.StringType, "name":basetypes.StringType, "permission":basetypes.StringType]]]] [comp]
    async: basetypes.BoolType [comp]
    client: basetypes.StringType [comp]
    shares: types.ListType[types.ObjectType["export_path":basetypes.StringType, "id":basetypes.StringType, "name":basetypes.StringType, "permission":basetypes.StringType]] [comp]
      export_path: basetypes.StringType [comp]
      id: basetypes.StringType [comp]
      name: basetypes.StringType [comp]
      permission: basetypes.StringType [comp]
data unifidrive_shared_drive_access:
  advanced_acl_enabled: basetypes.BoolType [comp]
  direct_groups: types.ListType[types.ObjectType["group_id":basetypes.StringType, "role":basetypes.StringType]] [comp]
    group_id: basetypes.StringType [comp]
    role: basetypes.StringType [comp]
  direct_users: types.ListType[types.ObjectType["role":basetypes.StringType, "user_id":basetypes.StringType]] [comp]
    role: basetypes.StringType [comp]
    user_id: basetypes.StringType [comp]
  effective_users: types.ListType[types.ObjectType["effective_role":basetypes.StringType, "is_drive_admin":basetypes.BoolType, "sources":types.ListType[basetypes.StringType], "user_id":basetypes.StringType, "username":basetypes.StringType]] [comp]
    effective_role: basetypes.StringType [comp]
    is_drive_admin: basetypes.BoolType [comp]
    sources: types.ListType[basetypes.StringType] [comp]
    user_id: basetypes.StringType [comp]
    username: basetypes.StringType [comp]
  exclusivity_verifiable: basetypes.BoolType [comp]
  implicit_admin_ids: types.ListType[basetypes.StringType] [comp]
  nfs_enabled: basetypes.BoolType [comp]
  nfs_exports: types.ListType[types.ObjectType["async":basetypes.BoolType, "client":basetypes.StringType, "no_root_squash":basetypes.BoolType, "permission":basetypes.StringType]] [comp]
    async: basetypes.BoolType [comp]
    client: basetypes.StringType [comp]
    no_root_squash: basetypes.BoolType [comp]
    permission: basetypes.StringType [comp]
  public_links: types.ListType[types.ObjectType["expires_at":basetypes.StringType, "has_password":basetypes.BoolType, "id":basetypes.StringType, "path":basetypes.StringType, "status":basetypes.StringType, "type":basetypes.StringType, "upload_enabled":basetypes.BoolType]] [comp]
    expires_at: basetypes.StringType [comp]
    has_password: basetypes.BoolType [comp]
    id: basetypes.StringType [comp]
    path: basetypes.StringType [comp]
    status: basetypes.StringType [comp]
    type: basetypes.StringType [comp]
    upload_enabled: basetypes.BoolType [comp]
  shared_drive_id: basetypes.StringType [req]
  smb_enabled: basetypes.BoolType [comp]
  time_machine_enabled: basetypes.BoolType [comp]
  unverifiable_channels: types.ListType[basetypes.StringType] [comp]
data unifidrive_smb_settings:
  advanced_acl_default_on: basetypes.BoolType [comp]
  advanced_acl_enabled: basetypes.BoolType [comp]
  file_sharing_enabled: basetypes.BoolType [comp]
  guest_uploads_enabled: basetypes.BoolType [comp]
  nfs_enabled: basetypes.BoolType [comp]
  personal_drive_recycle_enabled: basetypes.BoolType [comp]
  public_link_count: basetypes.Int64Type [comp]
  smb_enabled: basetypes.BoolType [comp]
  time_machine_enabled: basetypes.BoolType [comp]
data unifidrive_storage_pools:
  disks: types.ListType[types.ObjectType["bad_sector_count":basetypes.Int64Type, "capacity_bytes":basetypes.Int64Type, "firmware":basetypes.StringType, "health_score":basetypes.Int64Type, "incompatible_reasons":types.ListType[basetypes.StringType], "is_global_hot_spare":basetypes.BoolType, "is_local_hot_spare":basetypes.BoolType, "location":basetypes.StringType, "model":basetypes.StringType, "pool_id":basetypes.StringType, "power_on_hours":basetypes.Int64Type, "raid_group_id":basetypes.StringType, "risk_reasons":types.ListType[basetypes.StringType], "rpm":basetypes.Int64Type, "slot_id":basetypes.StringType, "smart_read_error_count":basetypes.Int64Type, "smart_test_supported":basetypes.BoolType, "state":basetypes.StringType, "temperature_c":basetypes.Int64Type, "type":basetypes.StringType, "uncorrectable_sector_count":basetypes.Int64Type]] [comp]
    bad_sector_count: basetypes.Int64Type [comp]
    capacity_bytes: basetypes.Int64Type [comp]
    firmware: basetypes.StringType [comp]
    health_score: basetypes.Int64Type [comp]
    incompatible_reasons: types.ListType[basetypes.StringType] [comp]
    is_global_hot_spare: basetypes.BoolType [comp]
    is_local_hot_spare: basetypes.BoolType [comp]
    location: basetypes.StringType [comp]
    model: basetypes.StringType [comp]
    pool_id: basetypes.StringType [comp]
    power_on_hours: basetypes.Int64Type [comp]
    raid_group_id: basetypes.StringType [comp]
    risk_reasons: types.ListType[basetypes.StringType] [comp]
    rpm: basetypes.Int64Type [comp]
    slot_id: basetypes.StringType [comp]
    smart_read_error_count: basetypes.Int64Type [comp]
    smart_test_supported: basetypes.BoolType [comp]
    state: basetypes.StringType [comp]
    temperature_c: basetypes.Int64Type [comp]
    type: basetypes.StringType [comp]
    uncorrectable_sector_count: basetypes.Int64Type [comp]
  pools: types.ListType[types.ObjectType["active_raid_group_id":basetypes.StringType, "active_raid_level":basetypes.StringType, "available_bytes":basetypes.Int64Type, "configured_raid_level":basetypes.StringType, "current_protection":basetypes.Int64Type, "data_scrubbing_enabled":basetypes.BoolType, "data_scrubbing_status":basetypes.StringType, "data_status":basetypes.StringType, "expected_protection":basetypes.Int64Type, "id":basetypes.StringType, "initializing_status":basetypes.StringType, "is_degraded":basetypes.BoolType, "is_operational":basetypes.BoolType, "number":basetypes.Int64Type, "preferred_raid_level":basetypes.StringType, "raid_groups":types.ListType[types.ObjectType["config_level":basetypes.StringType, "current_level":basetypes.StringType, "current_protection":basetypes.Int64Type, "expected_protection":basetypes.Int64Type, "id":basetypes.StringType, "is_ssd_cache":basetypes.BoolType, "number":basetypes.Int64Type, "progress":basetypes.Float64Type, "recommended_disk_size_bytes":basetypes.Int64Type, "remnant_reason":basetypes.StringType]], "status":basetypes.StringType, "total_bytes":basetypes.Int64Type, "type":basetypes.StringType, "used_bytes":basetypes.Int64Type]] [comp]
    active_raid_group_id: basetypes.StringType [comp]
    active_raid_level: basetypes.StringType [comp]
    available_bytes: basetypes.Int64Type [comp]
    configured_raid_level: basetypes.StringType [comp]
    current_protection: basetypes.Int64Type [comp]
    data_scrubbing_enabled: basetypes.BoolType [comp]
    data_scrubbing_status: basetypes.StringType [comp]
    data_status: basetypes.StringType [comp]
    expected_protection: basetypes.Int64Type [comp]
    id: basetypes.StringType [comp]
    initializing_status: basetypes.StringType [comp]
    is_degraded: basetypes.BoolType [comp]
    is_operational: basetypes.BoolType [comp]
    number: basetypes.Int64Type [comp]
    preferred_raid_level: basetypes.StringType [comp]
    raid_groups: types.ListType[types.ObjectType["config_level":basetypes.StringType, "current_level":basetypes.StringType, "current_protection":basetypes.Int64Type, "expected_protection":basetypes.Int64Type, "id":basetypes.StringType, "is_ssd_cache":basetypes.BoolType, "number":basetypes.Int64Type, "progress":basetypes.Float64Type, "recommended_disk_size_bytes":basetypes.Int64Type, "remnant_reason":basetypes.StringType]] [comp]
      config_level: basetypes.StringType [comp]
      current_level: basetypes.StringType [comp]
      current_protection: basetypes.Int64Type [comp]
      expected_protection: basetypes.Int64Type [comp]
      id: basetypes.StringType [comp]
      is_ssd_cache: basetypes.BoolType [comp]
      number: basetypes.Int64Type [comp]
      progress: basetypes.Float64Type [comp]
      recommended_disk_size_bytes: basetypes.Int64Type [comp]
      remnant_reason: basetypes.StringType [comp]
    status: basetypes.StringType [comp]
    total_bytes: basetypes.Int64Type [comp]
    type: basetypes.StringType [comp]
    used_bytes: basetypes.Int64Type [comp]
data unifidrive_system:
  auth_mode: basetypes.StringType [comp]
  capabilities: types.MapType[types.ObjectType["manageable":basetypes.BoolType, "observable":basetypes.BoolType, "reason":basetypes.StringType, "status":basetypes.StringType, "verification_basis":basetypes.StringType]] [comp]
    manageable: basetypes.BoolType [comp]
    observable: basetypes.BoolType [comp]
    reason: basetypes.StringType [comp]
    status: basetypes.StringType [comp]
    verification_basis: basetypes.StringType [comp]
  cpu_load_percent: basetypes.Float64Type [comp]
  cpu_temperature_c: basetypes.Int64Type [comp]
  drive_version: basetypes.StringType [comp]
  memory_available_kib: basetypes.Int64Type [comp]
  memory_free_kib: basetypes.Int64Type [comp]
  memory_total_kib: basetypes.Int64Type [comp]
  model: basetypes.StringType [comp]
  name: basetypes.StringType [comp]
  network_interfaces: types.ListType[types.ObjectType["address":basetypes.StringType, "connected":basetypes.BoolType, "interface":basetypes.StringType, "interface_name":basetypes.StringType, "link_speed":basetypes.StringType, "mac":basetypes.StringType, "max_speed":basetypes.StringType]] [comp]
    address: basetypes.StringType [comp]
    connected: basetypes.BoolType [comp]
    interface: basetypes.StringType [comp]
    interface_name: basetypes.StringType [comp]
    link_speed: basetypes.StringType [comp]
    mac: basetypes.StringType [comp]
    max_speed: basetypes.StringType [comp]
  os_device_state: basetypes.StringType [comp]
  sfp_aggregation: basetypes.BoolType [comp]
  startup_time: basetypes.StringType [comp]
  status: basetypes.StringType [comp]
  unifi_os_version: basetypes.StringType [comp]
data unifidrive_user:
  display_name: basetypes.StringType [comp]
  drive_permissions: types.ListType[basetypes.StringType] [comp]
  email: basetypes.StringType [comp]
  group_ids: types.ListType[basetypes.StringType] [comp]
  id: basetypes.StringType [opt,comp]
  is_drive_admin: basetypes.BoolType [comp]
  local_account_exist: basetypes.BoolType [comp]
  only_local_account: basetypes.BoolType [comp]
  roles: types.ListType[types.ObjectType["id":basetypes.StringType, "name":basetypes.StringType, "system_role":basetypes.BoolType]] [comp]
    id: basetypes.StringType [comp]
    name: basetypes.StringType [comp]
    system_role: basetypes.BoolType [comp]
  sso_uuid: basetypes.StringType [comp]
  status: basetypes.StringType [comp]
  user_status: basetypes.StringType [comp]
  username: basetypes.StringType [opt,comp]`
	if got != want {
		t.Fatalf("schema snapshot drifted:\n--- GOT ---\n%s\n--- WANT ---\n%s", got, want)
	}
}

func attrFlags(req, opt, comp, sens, wo bool) string {
	var flags []string
	if req {
		flags = append(flags, "req")
	}
	if opt {
		flags = append(flags, "opt")
	}
	if comp {
		flags = append(flags, "comp")
	}
	if sens {
		flags = append(flags, "sens")
	}
	if wo {
		flags = append(flags, "wo")
	}
	return strings.Join(flags, ",")
}

func snapshotProviderAttrs(attrs map[string]pschema.Attribute) []string {
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		a := attrs[k]
		out = append(out, fmt.Sprintf("  %s: %s [%s]", k, a.GetType().String(),
			attrFlags(a.IsRequired(), a.IsOptional(), a.IsComputed(), a.IsSensitive(), a.IsWriteOnly())))
	}
	return out
}

func snapshotResourceAttrs(attrs map[string]rschema.Attribute, indent string) []string {
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		a := attrs[k]
		out = append(out, fmt.Sprintf("%s%s: %s [%s]", indent, k, a.GetType().String(),
			attrFlags(a.IsRequired(), a.IsOptional(), a.IsComputed(), a.IsSensitive(), a.IsWriteOnly())))
		switch na := a.(type) {
		case rschema.SingleNestedAttribute:
			out = append(out, snapshotResourceAttrs(na.Attributes, indent+"  ")...)
		case rschema.ListNestedAttribute:
			out = append(out, snapshotResourceAttrs(na.NestedObject.Attributes, indent+"  ")...)
		case rschema.SetNestedAttribute:
			out = append(out, snapshotResourceAttrs(na.NestedObject.Attributes, indent+"  ")...)
		case rschema.MapNestedAttribute:
			out = append(out, snapshotResourceAttrs(na.NestedObject.Attributes, indent+"  ")...)
		}
	}
	return out
}

func snapshotResourceBlocks(blocks map[string]rschema.Block, indent string) []string {
	keys := make([]string, 0, len(blocks))
	for k := range blocks {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		b := blocks[k]
		out = append(out, fmt.Sprintf("%sblock %s: %s", indent, k, b.Type().String()))
		switch nb := b.(type) {
		case rschema.SingleNestedBlock:
			out = append(out, snapshotResourceAttrs(nb.Attributes, indent+"  ")...)
			out = append(out, snapshotResourceBlocks(nb.Blocks, indent+"  ")...)
		case rschema.ListNestedBlock:
			out = append(out, snapshotResourceAttrs(nb.NestedObject.Attributes, indent+"  ")...)
			out = append(out, snapshotResourceBlocks(nb.NestedObject.Blocks, indent+"  ")...)
		case rschema.SetNestedBlock:
			out = append(out, snapshotResourceAttrs(nb.NestedObject.Attributes, indent+"  ")...)
			out = append(out, snapshotResourceBlocks(nb.NestedObject.Blocks, indent+"  ")...)
		}
	}
	return out
}

func snapshotDataSourceAttrs(attrs map[string]dsschema.Attribute, indent string) []string {
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		a := attrs[k]
		out = append(out, fmt.Sprintf("%s%s: %s [%s]", indent, k, a.GetType().String(),
			attrFlags(a.IsRequired(), a.IsOptional(), a.IsComputed(), a.IsSensitive(), a.IsWriteOnly())))
		switch na := a.(type) {
		case dsschema.SingleNestedAttribute:
			out = append(out, snapshotDataSourceAttrs(na.Attributes, indent+"  ")...)
		case dsschema.ListNestedAttribute:
			out = append(out, snapshotDataSourceAttrs(na.NestedObject.Attributes, indent+"  ")...)
		case dsschema.SetNestedAttribute:
			out = append(out, snapshotDataSourceAttrs(na.NestedObject.Attributes, indent+"  ")...)
		case dsschema.MapNestedAttribute:
			out = append(out, snapshotDataSourceAttrs(na.NestedObject.Attributes, indent+"  ")...)
		}
	}
	return out
}

func snapshotDataSourceBlocks(blocks map[string]dsschema.Block, indent string) []string {
	keys := make([]string, 0, len(blocks))
	for k := range blocks {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		b := blocks[k]
		out = append(out, fmt.Sprintf("%sblock %s: %s", indent, k, b.Type().String()))
		switch nb := b.(type) {
		case dsschema.SingleNestedBlock:
			out = append(out, snapshotDataSourceAttrs(nb.Attributes, indent+"  ")...)
			out = append(out, snapshotDataSourceBlocks(nb.Blocks, indent+"  ")...)
		case dsschema.ListNestedBlock:
			out = append(out, snapshotDataSourceAttrs(nb.NestedObject.Attributes, indent+"  ")...)
			out = append(out, snapshotDataSourceBlocks(nb.NestedObject.Blocks, indent+"  ")...)
		case dsschema.SetNestedBlock:
			out = append(out, snapshotDataSourceAttrs(nb.NestedObject.Attributes, indent+"  ")...)
			out = append(out, snapshotDataSourceBlocks(nb.NestedObject.Blocks, indent+"  ")...)
		}
	}
	return out
}
