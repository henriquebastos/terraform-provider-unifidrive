package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

type diagContext struct {
	Action       string
	ResourceType string
	ResourceID   string
	ResourceName string
	Secrets      []string
}

type privateStateReader interface {
	GetKey(ctx context.Context, key string) ([]byte, diag.Diagnostics)
}

type privateStateWriter interface {
	SetKey(ctx context.Context, key string, value []byte) diag.Diagnostics
}

// providerClient bundles the UniFi Drive client with configured secret strings
// so diagnostics can scrub echoed credentials even if they do not match generic
// redaction patterns.
type providerClient struct {
	client  *client.Client
	secrets []string
}

func collectSecrets(values ...string) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, raw := range values {
		add(raw)
		if strings.Contains(raw, "\n") {
			for _, line := range strings.Split(raw, "\n") {
				line = strings.TrimSpace(line)
				// Scrub non-trivial PEM body lines as well as the full PEM block.
				if len(line) >= 12 && !strings.HasPrefix(line, "-----") {
					add(line)
				}
			}
		}
	}
	return out
}

func redactDiagText(s string, secrets ...string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	for _, sec := range secrets {
		if sec != "" && strings.Contains(s, sec) {
			s = strings.ReplaceAll(s, sec, "[REDACTED]")
		}
	}
	return client.RedactStringWithOptions(s, client.RedactOptions{})
}

func appendClientError(diags *diag.Diagnostics, dctx diagContext, err error) {
	if err == nil {
		return
	}
	summary, detail := formatClientDiagnostic(dctx, err)
	diags.AddError(summary, detail)
}

func appendClientAttributeError(diags *diag.Diagnostics, attrPath path.Path, dctx diagContext, err error) {
	if err == nil {
		return
	}
	summary, detail := formatClientDiagnostic(dctx, err)
	diags.AddAttributeError(attrPath, summary, detail)
}

func formatClientDiagnostic(dctx diagContext, err error) (string, string) {
	var nfsErr *client.NFSPlanError
	if errors.As(err, &nfsErr) {
		return "NFS plan rejected", redactDiagText(nfsErr.Error(), dctx.Secrets...)
	}

	var ce *client.Error
	if !errors.As(err, &ce) {
		summary := "UniFi Drive operation failed"
		if dctx.Action != "" {
			summary = fmt.Sprintf("Unable to %s", dctx.Action)
		}
		return summary, redactDiagText(err.Error(), dctx.Secrets...)
	}

	msg := redactDiagText(ce.Message, dctx.Secrets...)
	detail := redactDiagText(ce.Detail, dctx.Secrets...)
	code := ce.Code
	if ce.Status > 0 && (isIdentityResource(dctx.ResourceType) || isIdentityEndpointPath(ce.Path)) {
		// Suppress arbitrary server-originated error prose and server-controlled
		// codes on UniFi Users and identity-bearing Drive endpoints so personal
		// names, usernames, emails, or echoed credentials from failed responses
		// never leak into diagnostics.
		msg = ""
		detail = ""
		if ce.Kind == client.KindContractDrift && !isSafeIdentityContractDriftCode(code) {
			code = "identity_contract_drift"
		}
	}
	resType := dctx.ResourceType
	if resType == "" {
		resType = "unifidrive_shared_drive"
	}

	switch ce.Kind {
	case client.KindNotFound:
		// Gate missing-drive detach/import guidance strictly on confirmed
		// inventory absence (ErrDriveNotFound), never on route-level HTTP 404.
		if isSharedDriveScopedResource(dctx.ResourceType) && errors.Is(err, client.ErrDriveNotFound) {
			var b strings.Builder
			if dctx.ResourceID != "" && dctx.ResourceName != "" {
				fmt.Fprintf(&b, "Shared drive %q (id %q) was not found in a valid NAS inventory read. ", dctx.ResourceName, dctx.ResourceID)
			} else if dctx.ResourceID != "" {
				fmt.Fprintf(&b, "Shared drive id %q was not found in a valid NAS inventory read. ", dctx.ResourceID)
			} else {
				b.WriteString("The tracked shared drive was not found in a valid NAS inventory read. ")
			}
			b.WriteString("To prevent silently proposing a new empty resource over a missing or renamed share, this provider keeps the resource in state and fails closed.\n\n")
			b.WriteString("Recovery options:\n")
			fmt.Fprintf(&b, "1. Detach from state without modifying the NAS by replacing the `resource %q \"<name>\"` block with:\n\n", resType)
			b.WriteString("  removed {\n")
			fmt.Fprintf(&b, "    from = %s.<name>\n", resType)
			b.WriteString("    lifecycle {\n")
			b.WriteString("      destroy = false\n")
			b.WriteString("    }\n")
			b.WriteString("  }\n\n")
			fmt.Fprintf(&b, "and running `tofu apply -refresh=false`, or by running `tofu state rm %s.<name>` (or `terraform state rm`).\n", resType)
			fmt.Fprintf(&b, "2. If the drive was restored on the NAS under a new ID, detach the stale state entry and import the restored resource: `tofu import %s.<name> <new-id>`.", resType)
			if msg != "" {
				fmt.Fprintf(&b, "\n\nNAS detail: %s", msg)
			}
			return "Shared drive not found on NAS", b.String()
		}
		if ce.Status == 0 && ce.Code == "not_found" {
			switch dctx.ResourceType {
			case "unifidrive_user":
				return "UniFi OS user not found", "No UniFi OS user matched the requested lookup. Inspect available users with `data.unifidrive_identities`."
			case "unifidrive_group":
				return "UniFi OS user group not found", "No UniFi OS user group matched the requested lookup. Inspect available groups with `data.unifidrive_identities`."
			default:
				if msg != "" {
					return "UniFi Drive object not found", msg
				}
			}
		}
		var b strings.Builder
		b.WriteString("The UniFi Drive API endpoint returned a not-found response without a valid inventory read. ")
		b.WriteString("No state changes were proposed; verify the NAS firmware/Drive version and endpoint availability.")
		if ce.Path != "" {
			fmt.Fprintf(&b, " Endpoint: %s.", redactDiagText(ce.Path, dctx.Secrets...))
		}
		if ce.Status > 0 {
			fmt.Fprintf(&b, " HTTP status: %d.", ce.Status)
		}
		if msg != "" {
			fmt.Fprintf(&b, " Detail: %s", msg)
		}
		return "UniFi Drive endpoint or resource not found", b.String()

	case client.KindIdentityMismatch:
		var b strings.Builder
		if dctx.ResourceID != "" && dctx.ResourceName != "" {
			fmt.Fprintf(&b, "Tracked shared drive %q (id %q) no longer exists on the NAS, ", dctx.ResourceName, dctx.ResourceID)
		} else {
			b.WriteString("The tracked shared drive ID no longer exists on the NAS, ")
		}
		if ce.ConflictingID != "" {
			fmt.Fprintf(&b, "but another drive with the same name exists under a different ID (%q). ", ce.ConflictingID)
		} else {
			b.WriteString("but another drive with the same name exists under a different ID. ")
		}
		b.WriteString("This provider refuses to silently adopt a replacement drive because it may have different data, quota, or permissions.\n\n")
		b.WriteString("Recovery options:\n")
		b.WriteString("1. Inspect the NAS to confirm whether the replacement drive is the expected share.\n")
		fmt.Fprintf(&b, "2. Detach the stale state entry by replacing the `resource %q \"<name>\"` block with:\n\n", resType)
		b.WriteString("  removed {\n")
		fmt.Fprintf(&b, "    from = %s.<name>\n", resType)
		b.WriteString("    lifecycle {\n")
		b.WriteString("      destroy = false\n")
		b.WriteString("    }\n")
		b.WriteString("  }\n\n")
		fmt.Fprintf(&b, "and running `tofu apply -refresh=false`, or run `tofu state rm %s.<name>`.\n", resType)
		if ce.ConflictingID != "" {
			fmt.Fprintf(&b, "3. If you intend to manage the replacement drive, import it explicitly: `tofu import %s.<name> %s`.", resType, ce.ConflictingID)
		} else {
			fmt.Fprintf(&b, "3. If you intend to manage the replacement drive, import its ID explicitly with `tofu import %s.<name> <id>`.", resType)
		}
		return "Shared drive identity mismatch", b.String()

	case client.KindAuthFailed:
		if ce.Status == 499 || ce.Code == "login_mfa_required" {
			return "UniFi Drive login requires MFA (HTTP 499)",
				"Authentication to the UniFi OS console was rejected because the account requires multi-factor authentication (HTTP 499). " +
					"This provider does not support interactive MFA sessions, and failed login attempts are latched for the rest of this run to prevent account lockout.\n\n" +
					"Use an API key (`api_key` / `UNIFIDRIVE_API_KEY`) for read-only v2 inventory data sources " +
					"(`unifidrive_system`, `unifidrive_storage_pools`, `unifidrive_identities`, `unifidrive_user`, `unifidrive_group`), " +
					"or configure a dedicated local UniFi OS account with MFA disabled for Drive v1 data sources and resources."
		}
		var b strings.Builder
		b.WriteString("Authentication to the UniFi Drive NAS was rejected. ")
		b.WriteString("Verify the credentials for a dedicated local UniFi OS account with Drive admin access and MFA disabled. ")
		b.WriteString("To prevent locking the account on the NAS, failed login attempts are latched for the rest of this run.")
		if ce.Status > 0 {
			fmt.Fprintf(&b, " (HTTP %d)", ce.Status)
		}
		return "UniFi Drive authentication failed", b.String()

	case client.KindAuthModeUnsupported:
		var b strings.Builder
		b.WriteString("This UniFi Drive endpoint requires a local UniFi OS session (`username` and `password`, or `UNIFIDRIVE_USERNAME` and `UNIFIDRIVE_PASSWORD`). ")
		b.WriteString("API key authentication (`api_key` / `UNIFIDRIVE_API_KEY`) is not accepted by Drive v1 endpoints.\n\n")
		b.WriteString("Configure the provider with a dedicated local Drive-only account (`username` + `password`) instead of `api_key`.")
		if ce.Path != "" {
			fmt.Fprintf(&b, " (endpoint: %s)", redactDiagText(ce.Path, dctx.Secrets...))
		}
		return "Authentication mode unsupported for endpoint", b.String()

	case client.KindUnavailable:
		var b strings.Builder
		if dctx.Action != "" {
			fmt.Fprintf(&b, "Failed to %s because the UniFi Drive NAS could not be reached or returned a transient error.", dctx.Action)
		} else {
			b.WriteString("The UniFi Drive NAS could not be reached or returned a transient error.")
		}
		if ce.Path != "" {
			fmt.Fprintf(&b, " Path: %s.", redactDiagText(ce.Path, dctx.Secrets...))
		}
		if ce.Status > 0 {
			fmt.Fprintf(&b, " HTTP status: %d.", ce.Status)
		}
		if msg != "" {
			fmt.Fprintf(&b, " %s", msg)
		}
		b.WriteString(" Check NAS reachability, TLS/CA configuration (`ca_cert_file` / `ca_cert_pem`), or increase `timeout_seconds`.")
		return "UniFi Drive NAS unavailable", b.String()

	case client.KindContractDrift:
		var b strings.Builder
		b.WriteString("The UniFi Drive NAS returned an unexpected, malformed, or incomplete API response. ")
		b.WriteString("The provider failed closed to protect NAS state from partial reads or firmware API changes.")
		if ce.Path != "" {
			fmt.Fprintf(&b, " Endpoint: %s.", redactDiagText(ce.Path, dctx.Secrets...))
		}
		if code != "" {
			fmt.Fprintf(&b, " Code: %s.", redactDiagText(code, dctx.Secrets...))
		}
		if msg != "" {
			fmt.Fprintf(&b, " Detail: %s", msg)
		}
		return "Unexpected UniFi Drive API response (contract drift)", b.String()

	case client.KindPreconditionFailed:
		switch ce.Code {
		case "pool_not_operational":
			var b strings.Builder
			if msg != "" {
				b.WriteString(msg)
				b.WriteString("\n\n")
			} else {
				b.WriteString("The selected storage pool is not operational.\n\n")
			}
			b.WriteString("Inspect pool health via `data.unifidrive_storage_pools` or the UniFi Drive web UI and resolve any degraded or initializing pool state before creating a shared drive.")
			return "Storage pool is not operational", b.String()
		case "quota_below_usage":
			return "Quota below current usage rejected", joinNonEmpty(msg, detail)
		case "usage_unknown":
			return "Quota reduction blocked (usage unknown)", joinNonEmpty(msg, detail)
		case "snapshot_prune_blocked":
			return "Snapshot pruning blocked", joinNonEmpty(msg, detail)
		}
		var b strings.Builder
		b.WriteString("The target state on the UniFi Drive NAS changed between plan and apply, so the write was aborted before mutating the NAS.\n\n")
		if msg != "" {
			b.WriteString(msg)
			b.WriteString("\n\n")
		}
		b.WriteString("Re-run `tofu plan` (or `terraform plan`) to refresh and review the live NAS state before applying again.")
		return "NAS state changed since plan (precondition failed)", b.String()

	case client.KindAmbiguousWrite:
		var b strings.Builder
		if ce.CreatedID != "" {
			if dctx.ResourceName != "" {
				fmt.Fprintf(&b, "Shared drive %q was created on the NAS with ID %q even though the write response failed ambiguously. ", dctx.ResourceName, ce.CreatedID)
			} else {
				fmt.Fprintf(&b, "The shared drive was created on the NAS with ID %q even though the write response failed ambiguously. ", ce.CreatedID)
			}
			b.WriteString("The provider did NOT retry creation to prevent duplicate drives.\n\n")
			fmt.Fprintf(&b, "Import the created drive into state instead of retrying creation:\n  tofu import %s.<name> %s\n(or `terraform import %s.<name> %s`).",
				resType, ce.CreatedID, resType, ce.CreatedID)
			return "Ambiguous write result: drive created on NAS", b.String()
		}
		if dctx.Action == "rename shared drive" || ce.Code == "rename_readback_failed" {
			b.WriteString("The rename request was sent to the UniFi Drive NAS, but confirming the updated drive name failed. ")
			if msg != "" {
				b.WriteString(msg)
				b.WriteString(" ")
			}
			if dctx.ResourceID != "" {
				fmt.Fprintf(&b, "Inspect tracked drive ID %q and its current name on the NAS (via `data.unifidrive_drives` or the UniFi Drive web UI), then re-run `tofu plan` to refresh state before retrying.", dctx.ResourceID)
			} else {
				b.WriteString("Inspect the tracked drive ID and its current name on the NAS (via `data.unifidrive_drives` or the UniFi Drive web UI), then re-run `tofu plan` to refresh state before retrying.")
			}
			return "Ambiguous rename result on UniFi Drive NAS", b.String()
		}
		b.WriteString("The write request to the UniFi Drive NAS had an ambiguous outcome and could not be verified automatically. ")
		if msg != "" {
			b.WriteString(msg)
			b.WriteString(" ")
		}
		if detail != "" {
			b.WriteString(detail)
			b.WriteString(" ")
		}
		b.WriteString("Inspect the live NAS inventory (for example via `data.unifidrive_drives` or the UniFi Drive web UI) before retrying, and import any existing drive rather than creating a duplicate.")
		return "Ambiguous write result on UniFi Drive NAS", b.String()

	case client.KindConflict:
		if ce.Code == "blacklisted_name" {
			return "Reserved shared drive name",
				"The proposed shared drive name is reserved by the NAS blacklist (GET /proxy/drive/api/v1/blacklist) and cannot be used."
		}
		summary := "UniFi Drive conflict"
		switch {
		case dctx.Action == "create shared drive":
			summary = "Creation rejected"
		case dctx.ResourceType == "unifidrive_user" && ce.Status == 0 && ce.Code == "ambiguous_username":
			summary = "Ambiguous UniFi OS user lookup"
		case dctx.ResourceType == "unifidrive_group" && ce.Status == 0 && ce.Code == "ambiguous_group_name":
			summary = "Ambiguous UniFi OS user group lookup"
		}
		var b strings.Builder
		if msg != "" {
			b.WriteString(msg)
		} else {
			b.WriteString("The requested change conflicts with an existing object on the NAS.")
		}
		if ce.ConflictingID != "" && dctx.Action == "create shared drive" {
			fmt.Fprintf(&b, "\n\nImport the existing drive instead of creating a duplicate:\n  tofu import %s.<name> %s", resType, ce.ConflictingID)
		}
		return summary, b.String()

	case client.KindUnsupported:
		if ce.Code == "not_shared" {
			return "Not a shared drive", joinNonEmpty(msg, detail)
		}
		var b strings.Builder
		if msg != "" {
			b.WriteString(msg)
		} else {
			b.WriteString("This operation is intentionally blocked or unsupported by the UniFi Drive provider.")
		}
		if detail != "" {
			b.WriteString(" ")
			b.WriteString(detail)
		}
		return "Operation unsupported by UniFi Drive provider", b.String()

	default:
		summary := "UniFi Drive API error"
		if dctx.Action != "" {
			summary = fmt.Sprintf("Unable to %s", dctx.Action)
		}
		return summary, joinNonEmpty(msg, detail, redactDiagText(ce.Error(), dctx.Secrets...))
	}
}

func isSafeIdentityContractDriftCode(code string) bool {
	switch code {
	case "missing_code", "missing_data", "invalid_users", "invalid_groups",
		"invalid_drive_groups", "partial_inventory",
		"access_policy_not_converged", "access_grant_not_converged", "access_grant_revoke_not_converged":
		return true
	default:
		return false
	}
}

func isIdentityResource(resType string) bool {
	switch resType {
	case "unifidrive_identities", "unifidrive_user", "unifidrive_group":
		return true
	default:
		return false
	}
}

func isIdentityEndpointPath(p string) bool {
	p = strings.TrimSpace(p)
	if p == "" {
		return false
	}
	if q := strings.IndexByte(p, '?'); q >= 0 {
		p = p[:q]
	}
	if strings.HasPrefix(p, "/proxy/users/api/") {
		return true
	}
	switch p {
	case "/users", "/groups", "/user_groups",
		"/proxy/drive/api/v1/users", "/proxy/drive/api/v1/groups",
		"/proxy/drive/api/v2/users", "/proxy/drive/api/v2/groups":
		return true
	}
	return strings.HasPrefix(p, "/users/") ||
		strings.HasPrefix(p, "/groups/") ||
		strings.HasPrefix(p, "/proxy/drive/api/v1/users/") ||
		strings.HasPrefix(p, "/proxy/drive/api/v1/groups/") ||
		strings.HasPrefix(p, "/proxy/drive/api/v2/users/") ||
		strings.HasPrefix(p, "/proxy/drive/api/v2/groups/") ||
		strings.HasSuffix(p, "/members") ||
		strings.HasSuffix(p, "/group-permissions")
}

func isSharedDriveScopedResource(resType string) bool {
	switch resType {
	case "unifidrive_shared_drive",
		"unifidrive_shared_drive_access_policy",
		"unifidrive_shared_drive_access_grant",
		"unifidrive_shared_drive_snapshot_policy",
		"unifidrive_shared_drive_access":
		return true
	default:
		return false
	}
}

func joinNonEmpty(parts ...string) string {
	var nonEmpty []string
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			nonEmpty = append(nonEmpty, t)
		}
	}
	return strings.Join(nonEmpty, " ")
}

func observeQuota(raw int64) (quotaBytes types.Int64, quotaUnlimited types.Bool, quotaKnown types.Bool) {
	switch {
	case raw > 0:
		return types.Int64Value(raw), types.BoolValue(false), types.BoolValue(true)
	case raw == -1:
		return types.Int64Null(), types.BoolValue(true), types.BoolValue(true)
	default:
		return types.Int64Null(), types.BoolNull(), types.BoolValue(false)
	}
}

func stringValueOrNull(s string) types.String {
	if s == "" {
		return types.StringNull()
	}
	return types.StringValue(s)
}

func boolPtrValueOrNull(p *bool) types.Bool {
	if p == nil {
		return types.BoolNull()
	}
	return types.BoolValue(*p)
}

func isNilInterface(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	return rv.Kind() == reflect.Ptr && rv.IsNil()
}

func isValidDigest(s string) bool {
	const prefix = "sha256:"
	if !strings.HasPrefix(s, prefix) {
		return false
	}
	hexPart := s[len(prefix):]
	if len(hexPart) != 64 {
		return false
	}
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func setPrivateString(ctx context.Context, pw privateStateWriter, key, value string, diags *diag.Diagnostics) {
	if isNilInterface(pw) {
		return
	}
	if value == "" {
		diags.Append(pw.SetKey(ctx, key, nil)...)
		return
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		diags.AddError("Internal private state error", "Failed to encode private precondition digest.")
		return
	}
	diags.Append(pw.SetKey(ctx, key, encoded)...)
}

// getOptionalPrivateDigest reads an optional digest from private state. If the
// key is absent, it returns ("", false). If present but malformed or empty, it
// appends an error diagnostic and returns ("", true).
func getOptionalPrivateDigest(ctx context.Context, pr privateStateReader, key string, diags *diag.Diagnostics) (string, bool) {
	if isNilInterface(pr) {
		return "", false
	}
	raw, d := pr.GetKey(ctx, key)
	diags.Append(d...)
	if diags.HasError() || len(raw) == 0 {
		return "", false
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil || !isValidDigest(value) {
		diags.AddError(
			"Invalid update precondition digest",
			"The stored private precondition digest is missing or malformed. Re-run `tofu plan` (with refresh enabled) to establish a fresh NAS baseline before applying.",
		)
		return "", true
	}
	return value, true
}

// requirePrivateDigest enforces fail-closed presence of a valid sha256 digest
// in private state before planning or executing any update.
func requirePrivateDigest(ctx context.Context, pr privateStateReader, key string, diags *diag.Diagnostics) string {
	digest, present := getOptionalPrivateDigest(ctx, pr, key, diags)
	if diags.HasError() {
		return ""
	}
	if !present || !isValidDigest(digest) {
		diags.AddError(
			"Missing update precondition digest",
			"No trustworthy pre-update NAS digest is present in state/plan (for example after upgrading from a legacy state with `-refresh=false`). "+
				"Run a normal refresh plan (`tofu plan` without `-refresh=false`) first to establish a verified baseline before applying updates.",
		)
		return ""
	}
	return digest
}
