# `internal/provider`

## Overview

`internal/provider` adapts `internal/client` and `internal/drivecore` to the Terraform Plugin Framework (Protocol v6) for both OpenTofu and Terraform. It exposes 9 read-only data sources (`unifidrive_system`, `unifidrive_storage_pools`, `unifidrive_identities`, `unifidrive_user`, `unifidrive_group`, `unifidrive_drives`, `unifidrive_nfs_clients`, `unifidrive_smb_settings`, `unifidrive_shared_drive_access`) and 5 resources (`unifidrive_shared_drive`, `unifidrive_nfs_clients`, `unifidrive_shared_drive_access_policy`, `unifidrive_shared_drive_access_grant`, `unifidrive_shared_drive_snapshot_policy`).

## Boundaries

- **Imports**: Terraform Plugin Framework/Go SDK, `internal/client`, `internal/drivecore`, and stdlib (plus `internal/testnas` in `*_test.go`).
- **Enforced by `TestProviderBoundaries`**:
  - Zero `reflect` imports in production code (`private_state.go` uses concrete nil checks).
  - Zero raw `/proxy/` NAS path constants in production code (use semantic helpers in `internal/client/endpoints.go`).
  - Zero provider-constructed `client.Error` / `client.APIError` values in production code.
- **Dependency injection (`providerDeps`)**: `provider.go` injects `getenv`, `readFile`, and `newClient` functions so protocol tests run isolated and parallel without mutating process environment variables.

## Invariants

- **Non-destructive detach-only `Delete`**: Destroying `unifidrive_shared_drive`, `unifidrive_nfs_clients`, `unifidrive_shared_drive_access_policy`, or `unifidrive_shared_drive_snapshot_policy` removes the resource from Terraform/OpenTofu state with ZERO mutating NAS HTTP requests. (Only `unifidrive_shared_drive_access_grant` revokes its single surgical grant on destroy.)
- **Fail-closed refresh on vanished resources**: When a managed shared drive disappears from the NAS, `Read` keeps the resource in state (never calling `resp.State.RemoveResource`) and returns an error diagnostic with recovery guidance.
- **TOCTOU private-state preconditions**: Plan/Read persist resource-specific SHA-256 digests (`drive_digest`, `nfs_digest`, `access_policy_digest`, `access_grant_digest`, `snapshot_policy_digest`) in Framework private state. `Update` (and `unifidrive_shared_drive_access_grant` `Delete` when the parent drive exists) require a verified private-state digest and abort on missing, null, malformed, or drifted values before any NAS write. On `Create` (no prior private state): `access_policy`, `access_grant`, and `snapshot_policy` verify a fresh live baseline digest before mutating; `shared_drive` validates live name/pool/blacklist before creation and persists its digest after creation; `nfs_clients` validates live NFS state and isolation before writing without requiring a prior private digest, then persists the updated digest.
- **Snapshot backup truth**: `unifidrive_shared_drive_snapshot_policy.independent_backup` is always `false` and emits a reminder that Btrfs snapshots live on the same pool.
- **Secret-safe diagnostics**: Provider diagnostics pass through `redactDiagText` with configured `password`, `api_key`, and `ca_cert_pem` stripped, and config conflicts emit provider-level diagnostics to avoid printing HCL secret lines.

## Side Effects

- Reads `UNIFIDRIVE_*` environment variables and optional `ca_cert_file` during `Configure` (via `providerDeps`).
- Executes live NAS reads during `ValidateConfig`/`ModifyPlan`/`Read` and guarded NAS writes during `Create`/`Update` (and surgical grant revocation during `access_grant` `Delete`).
- Reads and writes Terraform/OpenTofu state and private-state keys.

## Verification

```sh
make test-tofu
make test-upgrade
make generate && git diff --exit-code docs/ examples/
```
