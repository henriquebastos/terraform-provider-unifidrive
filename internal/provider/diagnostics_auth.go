package provider

import (
	"fmt"
	"strings"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

func formatAuthFailedDiagnostic(ce *client.Error) (string, string) {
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
}

func formatAuthModeUnsupportedDiagnostic(dctx diagContext, ce *client.Error) (string, string) {
	var b strings.Builder
	b.WriteString("This UniFi Drive endpoint requires a local UniFi OS session (`username` and `password`, or `UNIFIDRIVE_USERNAME` and `UNIFIDRIVE_PASSWORD`). ")
	b.WriteString("API key authentication (`api_key` / `UNIFIDRIVE_API_KEY`) is not accepted by Drive v1 endpoints.\n\n")
	b.WriteString("Configure the provider with a dedicated local Drive-only account (`username` + `password`) instead of `api_key`.")
	if ce.Path != "" {
		fmt.Fprintf(&b, " (endpoint: %s)", redactDiagText(ce.Path, dctx.Secrets...))
	}
	return "Authentication mode unsupported for endpoint", b.String()
}
