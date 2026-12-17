package provider

import (
	"errors"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

func TestDiagnosticsMapEveryErrorKind(t *testing.T) {
	cases := []struct {
		name        string
		dctx        diagContext
		err         error
		wantSummary string
		wantDetail  []string
		forbid      []string
	}{
		{
			name:        "not_found_shared_drive_confirmed",
			dctx:        diagContext{Action: "read shared drive", ResourceType: "unifidrive_shared_drive", ResourceID: "d-media", ResourceName: "Media"},
			err:         &client.Error{Kind: client.KindNotFound, Message: `drive id "d-media" not found`, Cause: client.ErrDriveNotFound},
			wantSummary: "Shared drive not found on NAS",
			wantDetail: []string{
				"d-media",
				"replacing the `resource \"unifidrive_shared_drive\" \"<name>\"` block",
				"removed {\n",
				"from = unifidrive_shared_drive.<name>\n",
				"destroy = false\n",
				"tofu apply -refresh=false",
				"state rm",
				"import",
			},
			forbid: []string{"removed { from ="},
		},
		{
			name:        "not_found_route_404_no_detach_guidance",
			dctx:        diagContext{Action: "read shared drive", ResourceType: "unifidrive_shared_drive", ResourceID: "d-media", ResourceName: "Media"},
			err:         &client.Error{Kind: client.KindNotFound, Status: 404, Path: "/drives", Code: "ErrNotFound", Message: "route not found"},
			wantSummary: "UniFi Drive endpoint or resource not found",
			wantDetail:  []string{"without a valid inventory read", "HTTP status: 404", "/drives"},
			forbid:      []string{"removed {", "state rm", "tofu import", "terraform import"},
		},
		{
			name:        "identity_mismatch",
			dctx:        diagContext{Action: "read shared drive", ResourceType: "unifidrive_shared_drive", ResourceID: "d-old", ResourceName: "Media"},
			err:         &client.Error{Kind: client.KindIdentityMismatch, ConflictingID: "d-new-42", Message: "replaced"},
			wantSummary: "Shared drive identity mismatch",
			wantDetail: []string{
				"d-old",
				"d-new-42",
				"refuses to silently adopt",
				"removed {\n",
				"destroy = false\n",
				"tofu apply -refresh=false",
				"tofu import unifidrive_shared_drive.<name> d-new-42",
			},
			forbid: []string{"removed { from ="},
		},
		{
			name:        "auth_failed_no_secret_leak",
			dctx:        diagContext{Action: "read drives", Secrets: []string{"super-secret-password"}},
			err:         &client.Error{Kind: client.KindAuthFailed, Status: 401, Message: "password=super-secret-password"},
			wantSummary: "UniFi Drive authentication failed",
			wantDetail:  []string{"HTTP 401", "latched"},
			forbid:      []string{"super-secret-password"},
		},
		{
			name:        "auth_failed_mfa_499_no_secret_leak",
			dctx:        diagContext{Action: "read system device info", Secrets: []string{"mfa-secret-pw"}},
			err:         &client.Error{Kind: client.KindAuthFailed, Status: 499, Code: "login_mfa_required", Message: "mfa-secret-pw"},
			wantSummary: "UniFi Drive login requires MFA (HTTP 499)",
			wantDetail:  []string{"HTTP 499", "multi-factor authentication", "latched", "api_key", "UNIFIDRIVE_API_KEY", "unifidrive_system"},
			forbid:      []string{"mfa-secret-pw"},
		},
		{
			name:        "not_found_user_lookup",
			dctx:        diagContext{Action: "look up UniFi OS user", ResourceType: "unifidrive_user"},
			err:         &client.Error{Kind: client.KindNotFound, Code: "not_found", Message: "no user found matching the requested username"},
			wantSummary: "UniFi OS user not found",
			wantDetail:  []string{"No UniFi OS user matched", "data.unifidrive_identities"},
			forbid:      []string{"without a valid inventory read"},
		},
		{
			name:        "not_found_group_lookup",
			dctx:        diagContext{Action: "look up UniFi OS user group", ResourceType: "unifidrive_group"},
			err:         &client.Error{Kind: client.KindNotFound, Code: "not_found", Message: "no group found matching the requested name"},
			wantSummary: "UniFi OS user group not found",
			wantDetail:  []string{"No UniFi OS user group matched", "data.unifidrive_identities"},
			forbid:      []string{"without a valid inventory read"},
		},
		{
			name:        "not_found_user_server_404_suppresses_pii",
			dctx:        diagContext{Action: "look up UniFi OS user", ResourceType: "unifidrive_user", Secrets: []string{"api-secret-77"}},
			err:         &client.Error{Kind: client.KindNotFound, Status: 404, Path: "/proxy/users/api/v2/users", Code: "not_found", Message: "Jane Private jane@example.invalid api-secret-77"},
			wantSummary: "UniFi Drive endpoint or resource not found",
			wantDetail:  []string{"without a valid inventory read", "HTTP status: 404"},
			forbid:      []string{"UniFi OS user not found", "Jane Private", "jane@example.invalid", "api-secret-77"},
		},
		{
			name:        "conflict_user_lookup",
			dctx:        diagContext{Action: "look up UniFi OS user", ResourceType: "unifidrive_user"},
			err:         &client.Error{Kind: client.KindConflict, Code: "ambiguous_username", Message: "2 users match the requested username; look up by unique_id instead"},
			wantSummary: "Ambiguous UniFi OS user lookup",
			wantDetail:  []string{"2 users match"},
		},
		{
			name:        "conflict_group_lookup",
			dctx:        diagContext{Action: "look up UniFi OS user group", ResourceType: "unifidrive_group"},
			err:         &client.Error{Kind: client.KindConflict, Code: "ambiguous_group_name", Message: "2 groups match the requested name; look up by unique_id instead"},
			wantSummary: "Ambiguous UniFi OS user group lookup",
			wantDetail:  []string{"2 groups match"},
		},
		{
			name:        "conflict_user_server_409_not_ambiguous_and_suppresses_pii",
			dctx:        diagContext{Action: "look up UniFi OS user", ResourceType: "unifidrive_user", Secrets: []string{"api-secret-77"}},
			err:         &client.Error{Kind: client.KindConflict, Status: 409, Code: "server_conflict", Message: "Jane Private (jprivate) jane@example.invalid api-secret-77"},
			wantSummary: "UniFi Drive conflict",
			wantDetail:  []string{"conflicts with an existing object"},
			forbid:      []string{"Ambiguous UniFi OS user lookup", "Jane Private", "jprivate", "jane@example.invalid", "api-secret-77"},
		},
		{
			name:        "conflict_blacklisted_name_omits_proposed_name",
			dctx:        diagContext{Action: "create shared drive", ResourceType: "unifidrive_shared_drive", ResourceName: "secret_name_marker", Secrets: []string{"secret_name_marker"}},
			err:         &client.Error{Kind: client.KindConflict, Code: "blacklisted_name", Message: "proposed shared drive name is reserved"},
			wantSummary: "Reserved shared drive name",
			wantDetail:  []string{"NAS blacklist", "GET /proxy/drive/api/v1/blacklist"},
			forbid:      []string{"secret_name_marker"},
		},
		{
			name:        "precondition_failed_pool_not_operational",
			dctx:        diagContext{Action: "create shared drive", ResourceType: "unifidrive_shared_drive"},
			err:         &client.Error{Kind: client.KindPreconditionFailed, Code: "pool_not_operational", Message: `storage pool "pool-deg" is not operational (status "degraded")`},
			wantSummary: "Storage pool is not operational",
			wantDetail:  []string{"pool-deg", "data.unifidrive_storage_pools"},
			forbid:      []string{"changed between plan and apply"},
		},
		{
			name:        "auth_mode_unsupported",
			dctx:        diagContext{Action: "read drives"},
			err:         &client.Error{Kind: client.KindAuthModeUnsupported, Path: "/drives"},
			wantSummary: "Authentication mode unsupported for endpoint",
			wantDetail:  []string{"local UniFi OS session", "username", "password", "api_key"},
		},
		{
			name:        "unavailable_scrubs_configured_secret",
			dctx:        diagContext{Action: "read drives", Secrets: []string{"my-short-pw-99"}},
			err:         &client.Error{Kind: client.KindUnavailable, Status: 503, Path: "/drives", Message: "nas echoed my-short-pw-99 in error"},
			wantSummary: "UniFi Drive NAS unavailable",
			wantDetail:  []string{"503", "timeout_seconds", "ca_cert_pem", "[REDACTED]"},
			forbid:      []string{"my-short-pw-99"},
		},
		{
			name:        "contract_drift",
			dctx:        diagContext{Action: "read drives"},
			err:         &client.Error{Kind: client.KindContractDrift, Path: "/drives", Code: "invalid_inventory", Message: "duplicate id"},
			wantSummary: "Unexpected UniFi Drive API response (contract drift)",
			wantDetail:  []string{"failed closed", "/drives", "invalid_inventory"},
		},
		{
			name:        "contract_drift_identity_endpoint_suppresses_server_code",
			dctx:        diagContext{Action: "inspect shared drive access", ResourceType: "unifidrive_shared_drive_access"},
			err:         &client.Error{Kind: client.KindContractDrift, Status: 200, Path: "/proxy/users/api/v2/users", Code: "LEAKED_USER_CODE_JANE", Message: "leaked prose"},
			wantSummary: "Unexpected UniFi Drive API response (contract drift)",
			wantDetail:  []string{"failed closed", "/proxy/users/api/v2/users", "identity_contract_drift"},
			forbid:      []string{"LEAKED_USER_CODE_JANE", "leaked prose"},
		},
		{
			name:        "precondition_failed",
			dctx:        diagContext{Action: "rename shared drive", ResourceType: "unifidrive_shared_drive"},
			err:         &client.Error{Kind: client.KindPreconditionFailed, Message: "drive changed since plan"},
			wantSummary: "NAS state changed since plan (precondition failed)",
			wantDetail:  []string{"changed between plan and apply", "tofu plan"},
		},
		{
			name:        "ambiguous_write_with_created_id",
			dctx:        diagContext{Action: "create shared drive", ResourceType: "unifidrive_shared_drive", ResourceName: "projects"},
			err:         &client.Error{Kind: client.KindAmbiguousWrite, CreatedID: "d-new-7"},
			wantSummary: "Ambiguous write result: drive created on NAS",
			wantDetail:  []string{"d-new-7", "did NOT retry", "tofu import unifidrive_shared_drive.<name> d-new-7"},
		},
		{
			name:        "ambiguous_write_rename_no_create_import_advice",
			dctx:        diagContext{Action: "rename shared drive", ResourceType: "unifidrive_shared_drive", ResourceID: "d-media", ResourceName: "Media"},
			err:         &client.Error{Kind: client.KindAmbiguousWrite, Code: "rename_readback_failed", Message: "confirming new name failed"},
			wantSummary: "Ambiguous rename result on UniFi Drive NAS",
			wantDetail:  []string{"d-media", "current name on the NAS", "tofu plan"},
			forbid:      []string{"import any existing drive", "tofu import", "creating a duplicate"},
		},
		{
			name:        "ambiguous_write_unverified",
			dctx:        diagContext{Action: "create shared drive", ResourceType: "unifidrive_shared_drive", ResourceName: "projects"},
			err:         &client.Error{Kind: client.KindAmbiguousWrite, Message: "reconciliation failed"},
			wantSummary: "Ambiguous write result on UniFi Drive NAS",
			wantDetail:  []string{"reconciliation failed", "data.unifidrive_drives"},
		},
		{
			name:        "conflict_create",
			dctx:        diagContext{Action: "create shared drive", ResourceType: "unifidrive_shared_drive", ResourceName: "Media"},
			err:         &client.Error{Kind: client.KindConflict, ConflictingID: "d-media", Message: `a drive named "Media" already exists`},
			wantSummary: "Creation rejected",
			wantDetail:  []string{"d-media", "tofu import unifidrive_shared_drive.<name> d-media"},
		},
		{
			name:        "unsupported",
			dctx:        diagContext{Action: "update NFS permissions"},
			err:         &client.Error{Kind: client.KindUnsupported, Message: "noRootSquash=true blocked"},
			wantSummary: "Operation unsupported by UniFi Drive provider",
			wantDetail:  []string{"noRootSquash=true blocked"},
		},
		{
			name:        "nfs_plan_error",
			dctx:        diagContext{Action: "plan NFS permissions"},
			err:         &client.NFSPlanError{Problems: []string{"client 192.0.2.10 exists on the NAS"}},
			wantSummary: "NFS plan rejected",
			wantDetail:  []string{"192.0.2.10"},
		},
		{
			name:        "generic_error_redacts_secrets",
			dctx:        diagContext{Action: "read drives", Secrets: []string{"custom-api-key-val"}},
			err:         errors.New("transport failed with Authorization: Bearer topsecretvalue12345 and cookie=TOKEN=abc123 and custom-api-key-val"),
			wantSummary: "Unable to read drives",
			wantDetail:  []string{"[REDACTED]"},
			forbid:      []string{"topsecretvalue12345", "abc123", "custom-api-key-val"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var diags diag.Diagnostics
			appendClientError(&diags, tc.dctx, tc.err)
			if len(diags) != 1 {
				t.Fatalf("expected 1 diagnostic, got %d: %v", len(diags), diags)
			}
			got := diags[0]
			if got.Summary() != tc.wantSummary {
				t.Errorf("summary = %q, want %q", got.Summary(), tc.wantSummary)
			}
			for _, sub := range tc.wantDetail {
				if !strings.Contains(got.Detail(), sub) {
					t.Errorf("detail missing %q:\n%s", sub, got.Detail())
				}
			}
			for _, bad := range tc.forbid {
				if strings.Contains(got.Summary(), bad) || strings.Contains(got.Detail(), bad) {
					t.Errorf("diagnostic leaked forbidden string %q:\nsummary=%s\ndetail=%s", bad, got.Summary(), got.Detail())
				}
			}
		})
	}
}
