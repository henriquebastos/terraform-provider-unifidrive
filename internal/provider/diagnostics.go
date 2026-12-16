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
}

type privateStateReader interface {
	GetKey(ctx context.Context, key string) ([]byte, diag.Diagnostics)
}

type privateStateWriter interface {
	SetKey(ctx context.Context, key string, value []byte) diag.Diagnostics
}

func redactDiagText(s string) string {
	return client.RedactStringWithOptions(strings.TrimSpace(s), client.RedactOptions{})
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
		return "NFS plan rejected", redactDiagText(nfsErr.Error())
	}

	var ce *client.Error
	if !errors.As(err, &ce) {
		summary := "UniFi Drive operation failed"
		if dctx.Action != "" {
			summary = fmt.Sprintf("Unable to %s", dctx.Action)
		}
		return summary, redactDiagText(err.Error())
	}

	msg := redactDiagText(ce.Message)
	detail := redactDiagText(ce.Detail)
	resType := dctx.ResourceType
	if resType == "" {
		resType = "unifidrive_shared_drive"
	}

	switch ce.Kind {
	case client.KindNotFound:
		if dctx.ResourceType == "unifidrive_shared_drive" {
			var b strings.Builder
			if dctx.ResourceID != "" && dctx.ResourceName != "" {
				fmt.Fprintf(&b, "Shared drive %q (id %q) was not found in a valid NAS inventory read. ", dctx.ResourceName, dctx.ResourceID)
			} else if dctx.ResourceID != "" {
				fmt.Fprintf(&b, "Shared drive id %q was not found in a valid NAS inventory read. ", dctx.ResourceID)
			} else {
				b.WriteString("The tracked shared drive was not found in a valid NAS inventory read. ")
			}
			b.WriteString("To prevent silently proposing a new empty drive over a missing or renamed share, this provider keeps the resource in state and fails closed.\n\n")
			b.WriteString("Recovery options:\n")
			b.WriteString("1. Detach from state without modifying the NAS: add a `removed { from = unifidrive_shared_drive.<name> lifecycle { destroy = false } }` block and run `tofu apply -refresh=false`, or run `tofu state rm unifidrive_shared_drive.<name>` (or `terraform state rm`).\n")
			b.WriteString("2. If the drive was restored on the NAS under a new ID, detach the stale state entry and import the restored drive: `tofu import unifidrive_shared_drive.<name> <new-id>`.")
			if msg != "" {
				fmt.Fprintf(&b, "\n\nNAS detail: %s", msg)
			}
			return "Shared drive not found on NAS", b.String()
		}
		return "UniFi Drive resource not found", joinNonEmpty(msg, detail)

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
		b.WriteString("2. Detach the stale state entry with `removed { from = " + resType + ".<name> lifecycle { destroy = false } }` (run `tofu apply -refresh=false`) or `tofu state rm " + resType + ".<name>`.\n")
		if ce.ConflictingID != "" {
			fmt.Fprintf(&b, "3. If you intend to manage the replacement drive, import it explicitly: `tofu import %s.<name> %s`.", resType, ce.ConflictingID)
		} else {
			fmt.Fprintf(&b, "3. If you intend to manage the replacement drive, import its ID explicitly with `tofu import %s.<name> <id>`.", resType)
		}
		return "Shared drive identity mismatch", b.String()

	case client.KindAuthFailed:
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
			fmt.Fprintf(&b, " (endpoint: %s)", redactDiagText(ce.Path))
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
			fmt.Fprintf(&b, " Path: %s.", redactDiagText(ce.Path))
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
			fmt.Fprintf(&b, " Endpoint: %s.", redactDiagText(ce.Path))
		}
		if ce.Code != "" {
			fmt.Fprintf(&b, " Code: %s.", redactDiagText(ce.Code))
		}
		if msg != "" {
			fmt.Fprintf(&b, " Detail: %s", msg)
		}
		return "Unexpected UniFi Drive API response (contract drift)", b.String()

	case client.KindPreconditionFailed:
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
		summary := "UniFi Drive conflict"
		if dctx.Action == "create shared drive" {
			summary = "Creation rejected"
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
		return summary, joinNonEmpty(msg, detail, redactDiagText(ce.Error()))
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

func isNilInterface(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	return rv.Kind() == reflect.Ptr && rv.IsNil()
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

func getPrivateString(ctx context.Context, pr privateStateReader, key string, diags *diag.Diagnostics) string {
	if isNilInterface(pr) {
		return ""
	}
	raw, d := pr.GetKey(ctx, key)
	diags.Append(d...)
	if diags.HasError() || len(raw) == 0 {
		return ""
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		diags.AddError("Invalid private precondition state", "Failed to decode private precondition digest; re-run plan.")
		return ""
	}
	return value
}
