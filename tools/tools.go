//go:build generate

// Package tools pins the code generation tools of this repository.
package tools

import (
	_ "github.com/hashicorp/terraform-plugin-docs/cmd/tfplugindocs"
)

// Format the examples used in the documentation (prefer OpenTofu, fall back to Terraform).
//go:generate sh -c "if command -v tofu >/dev/null 2>&1; then tofu fmt -recursive ../examples/; elif command -v terraform >/dev/null 2>&1; then terraform fmt -recursive ../examples/; else echo 'neither tofu nor terraform found in PATH' >&2; exit 1; fi"

// Generate the documentation in docs/.
//go:generate go run github.com/hashicorp/terraform-plugin-docs/cmd/tfplugindocs generate --provider-dir .. --provider-name unifidrive
