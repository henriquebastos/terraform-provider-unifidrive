package provider

import (
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

func formatTOCTOUPreconditionDiagnostic(msg string) (string, string) {
	var b strings.Builder
	b.WriteString("The target state on the UniFi Drive NAS changed between plan and apply, so the write was aborted before mutating the NAS.\n\n")
	if msg != "" {
		b.WriteString(msg)
		b.WriteString("\n\n")
	}
	b.WriteString("Re-run `tofu plan` (or `terraform plan`) to refresh and review the live NAS state before applying again.")
	return "NAS state changed since plan (precondition failed)", b.String()
}

func appendPreconditionFailedError(diags *diag.Diagnostics, secrets []string, message string) {
	summary, detail := formatTOCTOUPreconditionDiagnostic(redactDiagText(message, secrets...))
	diags.AddError(summary, detail)
}

func formatPreconditionFailedDiagnostic(ce *client.Error, msg, detail string) (string, string) {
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
	return formatTOCTOUPreconditionDiagnostic(msg)
}

func formatAmbiguousWriteDiagnostic(dctx diagContext, ce *client.Error, resType, msg, detail string) (string, string) {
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
}

func formatConflictDiagnostic(dctx diagContext, ce *client.Error, resType, msg string) (string, string) {
	if ce.Code == "blacklisted_name" {
		return "Reserved shared drive name",
			fmt.Sprintf("The proposed shared drive name is reserved by the NAS blacklist (GET %s) and cannot be used.", client.EndpointPath(client.EndpointBlacklist))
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
}

func formatUnsupportedDiagnostic(ce *client.Error, msg, detail string) (string, string) {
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
}
