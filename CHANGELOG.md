# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Independent fork of `KDTheory/terraform-provider-unifidrive` targeting OpenTofu
>= 1.11 and Terraform >= 1.11 with Schema Version 0 zero-diff compatibility.

### Added

- **Drive 4.6.4 RBAC access control, snapshot policy, quota, recycle bin, encryption, and global services support** (local session authentication):
  - Enriched `resource.unifidrive_shared_drive` (Schema Version 0 additive; omitted blocks stay unmanaged with zero drift on adoption): optional `quota_policy` (SI GB `limit_gb` XOR `unlimited`, guarded by `allow_below_usage`), `recycle_bin`, creation-only `encryption` (`WriteOnly` `pool_password_wo` never stored in plan/state; in-place toggles rejected), creation-only atomic `initial_access`, and computed observations (`usage_bytes`, `observed_quota_gb`, `samba_recycle_enabled`, `security`).
  - `resource.unifidrive_shared_drive_access_policy`: authoritative RBAC member/group policy with required sets, drift detection, `require_exclusivity_proof`, scoped `AccessPolicyDigest` TOCTOU guard, and detach-only delete.
  - `resource.unifidrive_shared_drive_access_grant`: additive surgical single-user/single-group grant with scoped `AccessGrantDigest`, preserving unrelated grants and detaching cleanly if the parent drive vanished.
  - `resource.unifidrive_shared_drive_snapshot_policy`: non-destructive snapshot policy (`PUT` only, never calling destructive `DELETE /v1/snapshot-settings/shared/:name`), `allow_prune_existing_snapshots` guard, `independent_backup = false`, and detach-only delete.
  - `data.unifidrive_smb_settings` and `data.unifidrive_shared_drive_access`, plus enriched `data.unifidrive_drives` (`usage_bytes`, `samba_recycle_enabled`, `member_count`, `role`, `members`, `groups`).
  - Full OpenTofu CLI E2E `models` journey test (`TestCLIModelsJourney`), gated disposable hardware acceptance test (`TestAccHardwareDisposableV1`), `examples/scenarios/models-share/main.tf`, and `docs/guides/access-control-and-privacy.md`.
- **Hardware-verified read-only v2 data sources** (work with both `api_key` and
  local `session` authentication, zero write privileges required):
  - `data.unifidrive_system`: hardware model, UniFi OS / Drive versions,
    CPU/memory/network telemetry, optional `os_device_state`, and runtime
    per-domain `capabilities` map.
  - `data.unifidrive_storage_pools`: storage pools (explicitly separating
    `configured_raid_level` from `active_raid_level`), RAID groups, health
    flags (`is_degraded`, `is_operational`), and physical drive bays including
    empty bays.
  - `data.unifidrive_identities`, `data.unifidrive_user`, and
    `data.unifidrive_group`: UniFi OS users, roles, `is_drive_admin`, and user
    groups with fail-closed not-found and ambiguity diagnostics.
- **Empty-NAS pool resolution and live blacklist validation** in
  `resource.unifidrive_shared_drive`:
  - Resolves `storage_pool_id` via `GET /proxy/drive/api/v2/storage` (supports
    creating the first shared drive on a NAS with 0 existing shares, rejects
    degraded/non-operational pools at plan time, and falls back to legacy
    existing-drive discovery only on confirmed 404/405 for `v2/storage`).
  - Validates names against live `GET /proxy/drive/api/v1/blacklist` during
    create and rename planning (best-effort skip only on 404/405, fail-closed
    otherwise).
- **Provider configuration & auth hardening**:
  - `api_key` / `UNIFIDRIVE_API_KEY`, `ca_cert_pem` / `UNIFIDRIVE_CA_CERT_PEM`,
    and `timeout_seconds` / `UNIFIDRIVE_TIMEOUT_SECONDS` attributes.
  - Permanent anti-lockout login error latch on HTTP 401, 403, 429, and 499
    (MFA required) with actionable MFA/API-key diagnostics.
- **Safety & lifecycle hardening** across `unifidrive_shared_drive` and
  `unifidrive_nfs_clients`:
  - Fail-closed `Read` distinguishing vanished shares (`NotFound`) from
    same-name replacements (`IdentityMismatch`) without silently proposing empty
    recreation.
  - Canonical SHA-256 TOCTOU preconditions (`DriveDigest`, `NFSDigest`) stored
    in private state and enforced before mutating the NAS.
  - Single-read `AmbiguousWrite` reconciliation after uncertain `POST /shared`
    failures with exact `import` guidance.
  - `allow_client_removal` opt-in revocation on `unifidrive_nfs_clients` and
    plan-time forgotten-client checks even with unknown share IDs.
  - Additive quota/protection observation attributes (`observed_quota_bytes`,
    `observed_quota_unlimited`, `observed_quota_known`, `snapshot_enabled`,
    `remote_backup_enabled`) keeping `quota` deprecated in Schema v0.
- **Offline simulator, probe CLI, and hardware acceptance test**:
  - Consolidated stateful HTTPS simulator (`internal/testnas`), OpenTofu CLI E2E
    tests (`TestCLI*`), read-only discovery tool (`cmd/unifidrive-probe`),
    anonymized UNAS Pro 6.0.20 / Drive 4.6.4 golden fixtures, and read-only
    hardware acceptance test (`TestAccHardwareReadOnlyV2`).
- **English documentation & guides** under `docs/guides/`:
  `getting-started.md`, `capability-matrix.md`, `lifecycle-and-recovery.md`,
  and `upgrading-from-upstream.md`.

### Security

- Deletion of a shared drive or NFS client list is never sent to the NAS.
- The irreversible NFS "Isolated" mode (`noRootSquash`) is never enabled.
- Only managed fields are sent to the API (strict allow-list).
- Credentials, API keys, cookies, CSRF tokens, and inline CA PEMs are redacted
  from diagnostics, logs, and probe outputs.
- TLS >= 1.2, HTTPS origin-only URLs, bounded response reads, and direct
  connections (`Proxy: nil`) are enforced.

[Unreleased]: https://github.com/henriquebastos/terraform-provider-unifidrive/commits/main
