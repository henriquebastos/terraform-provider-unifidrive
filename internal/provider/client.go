package provider

import (
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

const (
	errNotConfigured       = "Provider not configured"
	errNotConfiguredDetail = "The UniFi Drive client is missing."
	nfsExportPathPrefix    = "/var/nfs/shared/"
)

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

// clientFrom returns the client and configured secret scrub list set by the
// provider's Configure.
func clientFrom(data any, diags *diag.Diagnostics) (*client.Client, []string) {
	if data == nil {
		return nil, nil // Terraform may call Configure before the provider's.
	}
	switch v := data.(type) {
	case *providerClient:
		if v == nil {
			return nil, nil
		}
		return v.client, v.secrets
	case *client.Client:
		return v, nil
	default:
		diags.AddError("Unexpected provider data", "Expected *providerClient.")
		return nil, nil
	}
}
