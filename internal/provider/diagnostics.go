package provider

import (
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

type diagContext struct {
	Action       string
	ResourceType string
	ResourceID   string
	ResourceName string
	Secrets      []string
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
	if ce.Status > 0 && (isIdentityResource(dctx.ResourceType) || client.IsIdentityError(ce)) {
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
		return formatNotFoundDiagnostic(dctx, err, ce, resType, msg)

	case client.KindIdentityMismatch:
		return formatIdentityMismatchDiagnostic(dctx, ce, resType)

	case client.KindAuthFailed:
		return formatAuthFailedDiagnostic(ce)

	case client.KindAuthModeUnsupported:
		return formatAuthModeUnsupportedDiagnostic(dctx, ce)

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
		return formatPreconditionFailedDiagnostic(dctx, ce, msg, detail)

	case client.KindAmbiguousWrite:
		return formatAmbiguousWriteDiagnostic(dctx, ce, resType, msg, detail)

	case client.KindConflict:
		return formatConflictDiagnostic(dctx, ce, resType, msg)

	case client.KindUnsupported:
		return formatUnsupportedDiagnostic(ce, msg, detail)

	default:
		summary := "UniFi Drive API error"
		if dctx.Action != "" {
			summary = fmt.Sprintf("Unable to %s", dctx.Action)
		}
		return summary, joinNonEmpty(msg, detail, redactDiagText(ce.Error(), dctx.Secrets...))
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
