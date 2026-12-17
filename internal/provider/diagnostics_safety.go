package provider

import (
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
	"github.com/henriquebastos/terraform-provider-unifidrive/internal/drivecore"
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

func formatPreconditionFailedDiagnostic(dctx diagContext, ce *client.Error, msg, detail string) (string, string) {
	var v *drivecore.Violation
	hasViolation := errors.As(ce, &v) && v != nil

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
		if hasViolation && v.Reason == drivecore.ReasonQuotaBelowUsage {
			return "Quota below current usage rejected", joinNonEmpty(msg, "Increase quota_gb above current usage or set allow_below_usage = true to explicitly allow shrinking quota below current usage.")
		}
		return "Quota below current usage rejected", joinNonEmpty(msg, detail)
	case "usage_unknown":
		if hasViolation && v.Reason == drivecore.ReasonUsageUnknown {
			return "Quota reduction blocked (usage unknown)", joinNonEmpty(msg, "Ensure the NAS reports drive usage or set allow_below_usage = true to explicitly bypass the usage guard.")
		}
		return "Quota reduction blocked (usage unknown)", joinNonEmpty(msg, detail)
	case "snapshot_prune_blocked":
		if hasViolation && v.Reason == drivecore.ReasonSnapshotPruneRequired {
			pruneMsg := fmt.Sprintf("requested max_snapshots (%d) is lower than existing snapshot count (%d) on shared drive %q", v.Limit, v.Actual, redactDiagText(v.ID, dctx.Secrets...))
			return "Snapshot pruning blocked", joinNonEmpty(pruneMsg, "UniFi Drive immediately deletes the oldest unlocked snapshots when maxSnapshots is lowered below the existing count. Raise max_snapshots or set allow_prune_existing_snapshots = true to explicitly allow pruning.")
		}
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
	var v *drivecore.Violation
	if dctx.Action == "create shared drive" && errors.As(ce, &v) && v != nil && v.Reason == drivecore.ReasonNameCollision {
		if msg != "" && !strings.Contains(msg, "import it instead") {
			msg += ": import it instead of creating it"
		}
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
	var v *drivecore.Violation
	if errors.As(ce, &v) && v != nil {
		switch v.Reason {
		case drivecore.ReasonInvalidMaxSnapshots:
			msg = fmt.Sprintf("max_snapshots must be between %d and %d, got %d", drivecore.MinMaxSnapshotsShared, drivecore.MaxSnapshotsShared, v.Actual)
		case drivecore.ReasonInvalidPrincipalType:
			msg = strings.Replace(msg, "invalid principal type ", "invalid principal_type ", 1)
		}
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
