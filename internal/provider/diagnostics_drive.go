package provider

import (
	"errors"
	"fmt"
	"strings"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

func formatNotFoundDiagnostic(dctx diagContext, err error, ce *client.Error, resType, msg string) (string, string) {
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
}

func formatIdentityMismatchDiagnostic(dctx diagContext, ce *client.Error, resType string) (string, string) {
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
