package provider

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
)

type privateStateReader interface {
	GetKey(ctx context.Context, key string) ([]byte, diag.Diagnostics)
}

type privateStateWriter interface {
	SetKey(ctx context.Context, key string, value []byte) diag.Diagnostics
}

func isNilInterface(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	return rv.Kind() == reflect.Pointer && rv.IsNil()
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
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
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
