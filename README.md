# Terraform / OpenTofu Provider for UniFi Drive

[![Tests](https://github.com/henriquebastos/terraform-provider-unifidrive/actions/workflows/test.yml/badge.svg)](https://github.com/henriquebastos/terraform-provider-unifidrive/actions/workflows/test.yml)
[![Security](https://github.com/henriquebastos/terraform-provider-unifidrive/actions/workflows/security.yml/badge.svg)](https://github.com/henriquebastos/terraform-provider-unifidrive/actions/workflows/security.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/henriquebastos/terraform-provider-unifidrive)](https://goreportcard.com/report/github.com/henriquebastos/terraform-provider-unifidrive)
[![GitHub release](https://img.shields.io/github/v/release/henriquebastos/terraform-provider-unifidrive)](https://github.com/henriquebastos/terraform-provider-unifidrive/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

An OpenTofu (>= 1.11) and Terraform (>= 1.11) provider to inspect UniFi NAS
hardware, storage pools, identities, global services, and effective access, and
to manage **shared drives** (quotas, SMB recycle bin, creation-only encryption,
atomic initial access), **RBAC access policies & surgical grants**, **snapshot
policies**, and **NFS client access** on a UniFi NAS (UNAS).

> [!WARNING]
> **This provider uses private, undocumented UniFi OS / UniFi Drive APIs.**
> Ubiquiti does not publish or support these endpoints. Hardware verification
> was performed on a **UNAS Pro** running **UniFi OS 6.0.20** and **Drive 4.6.4**.
> Any firmware or Drive update can change the API and break this provider
> without notice. Always review plans before applying and maintain independent
> backups of your data.

This project is an independent fork of `KDTheory/terraform-provider-unifidrive`
and is not affiliated with, endorsed by, or associated with Ubiquiti Inc.
"UniFi" is a trademark of Ubiquiti Inc.

## What It Provides

### Resources (Local MFA-less Session Required)

| Name | Purpose | Verification |
|---|---|---|
| `unifidrive_shared_drive` | Create/adopt shared drives with optional SI GB `quota_policy` (usage-guarded), `recycle_bin`, creation-only `encryption` (`WriteOnly` `pool_password_wo`), creation-only atomic `initial_access`, and opt-in guarded rename; delete is detach-only. | Hardware-verified reads + Simulated writes (`v1`/`v2` Drive 4.6.4) |
| `unifidrive_shared_drive_access_policy` | Authoritative RBAC ACL (`members` + `groups` required sets) with drift detection, optional `require_exclusivity_proof`, and detach-only delete. | Hardware-verified reads + Simulated writes (`v2` Drive 4.6.4) |
| `unifidrive_shared_drive_access_grant` | Additive surgical single-user or single-group RBAC grant preserving all other grants; surgical delete detaches cleanly if parent drive vanished. | Hardware-verified reads + Simulated writes (`v2` Drive 4.6.4) |
| `unifidrive_shared_drive_snapshot_policy` | Snapshot retention & schedule policy (`PUT` only, never destructive `DELETE`), prune guard, safe pause (`schedule_enabled = false`), `independent_backup = false`, detach-only delete. | Hardware-verified reads + Simulated writes (`v1` Drive 4.6.4) |
| `unifidrive_nfs_clients` | Manage the full NFS client list with forgotten-client protection, `allow_client_removal`, and TOCTOU guards. | Hardware-verified reads + Simulated writes (`v1` session) |

### Data Sources

| Name | Auth Mode | Purpose | Verification |
|---|---|---|---|
| `unifidrive_system` | `api_key` or `session` | Hardware model, UniFi OS & Drive versions, CPU/memory/NIC telemetry, and per-domain capability matrix. | **Hardware-Verified** (`api_key` & `session`) |
| `unifidrive_storage_pools` | `api_key` or `session` | Storage pools (`configured_raid_level` separate from `active_raid_level`), RAID groups, and all physical drive bays. | **Hardware-Verified** (`api_key` & `session`) |
| `unifidrive_identities` | `api_key` or `session` | UniFi OS users, roles, `is_drive_admin`, and user groups. | **Hardware-Verified** (`api_key` & `session`) |
| `unifidrive_user` | `api_key` or `session` | Unambiguous single-user lookup by `id` or `username`. | **Hardware-Verified** (`api_key` & `session`) |
| `unifidrive_group` | `api_key` or `session` | Unambiguous single-group lookup by `id` or `name`. | **Hardware-Verified** (`api_key` & `session`) |
| `unifidrive_drives` | `session` only | Shared and personal drives inventory (pool, usage, quota observations, recycle bin, direct members/groups, protections, NFS isolation). | **Hardware-Verified** (`session`) |
| `unifidrive_smb_settings` | `session` only | Global SMB, personal recycle bin, global-only Time Machine, global NFS, public file sharing, guest uploads, public link count, and Advanced ACL flags. | **Hardware-Verified** (`session`) |
| `unifidrive_shared_drive_access` | `session` only | Effective user access, implicit Drive admins, NFS exports, public links, service flags, and `exclusivity_verifiable` / `unverifiable_channels`. | **Hardware-Verified** (`session`) |
| `unifidrive_nfs_clients` | `session` only | Live NFS client exports and expected `/var/nfs/shared/<name>` paths. | **Hardware-Verified** (`session`) |

See the [Capability Matrix](docs/guides/capability-matrix.md) for full
endpoint-by-endpoint probe evidence and what remains intentionally blocked
(in-place encryption transitions, irreversible NFS isolation, global service
toggles, and unsupported ZFS/iSCSI options).

## Guides

- [Getting Started](docs/guides/getting-started.md) — Installation, `api_key` vs local MFA-less session auth, and TLS / `CN=unifi.local` setup.
- [Capability Matrix](docs/guides/capability-matrix.md) — Honest hardware-verified vs simulated-only vs blocked breakdown.
- [Access Control and Privacy](docs/guides/access-control-and-privacy.md) — Authoritative policies vs surgical grants, effective access, implicit Drive admins, SMB/NFS/public links, and `exclusivity_verifiable`.
- [Lifecycle and Recovery](docs/guides/lifecycle-and-recovery.md) — Empty-NAS creation, adoption, detach without data loss, rename impact, fail-closed `NotFound`/`IdentityMismatch`, `AmbiguousWrite`, scoped TOCTOU aborts, and state-loss limits.
- [Upgrading from Upstream](docs/guides/upgrading-from-upstream.md) — Zero-diff migration from `KDTheory/terraform-provider-unifidrive` via `state replace-provider`.

## Safety by Design

- **Fail-closed refresh:** If a tracked `unifidrive_shared_drive` vanishes or
  is replaced under a new ID, `Read` keeps the resource in state and emits
  explicit recovery instructions (using a multiline `removed` block with
  `destroy = false`, `state rm`, or `import`—see
  [Lifecycle and Recovery](docs/guides/lifecycle-and-recovery.md)) instead of
  proposing an empty recreate.
- **No deletion, ever:** Removing `unifidrive_shared_drive` or
  `unifidrive_nfs_clients` detaches state only; NAS shares and files stay intact.
- **TOCTOU precondition checks:** Updates store canonical SHA-256 digests
  (`DriveDigest`, `NFSDigest`) in private state and abort before writing if the
  NAS drifted between `plan` and `apply`.
- **Empty-NAS & pool-health guards:** `unifidrive_shared_drive` resolves pools
  via `GET /proxy/drive/api/v2/storage` (working with 0 existing shares),
  rejects degraded/non-operational pools at plan time, and validates names
  against the live `GET /proxy/drive/api/v1/blacklist` endpoint.
- **Opt-in rename with impact warning:** Renaming is refused unless
  `allow_rename = true` and lists affected NFS clients and SMB/Time Machine
  path changes in the plan warning.
- **Anti-lockout auth latch:** HTTP 401, 403, 429, and 499 (MFA required) login
  failures latch for the run so parallel calls never lock out the account.
- **Strict secret redaction:** Passwords, API keys, cookies, CSRF tokens, and
  inline CA PEMs are scrubbed from diagnostics and probe fixtures.

## Quick Start

### Read-Only Inventory (`api_key`)

```hcl
terraform {
  required_providers {
    unifidrive = {
      source = "henriquebastos/unifidrive"
    }
  }
}

# Set UNIFIDRIVE_URL, UNIFIDRIVE_API_KEY, and UNIFIDRIVE_CA_CERT_FILE
provider "unifidrive" {}

data "unifidrive_system" "this" {}
data "unifidrive_storage_pools" "all" {}
data "unifidrive_identities" "all" {}
```

### Managing Shared Drives & NFS (`session`)

```hcl
# Set UNIFIDRIVE_URL, UNIFIDRIVE_USERNAME, UNIFIDRIVE_PASSWORD, UNIFIDRIVE_CA_CERT_FILE
provider "unifidrive" {}

resource "unifidrive_shared_drive" "media" {
  name = "media"
}

data "unifidrive_drives" "all" {}
```

More examples are in [`examples/`](examples/), and the full generated schema
reference is in [`docs/`](docs/).

## Compatibility

| Component | Tested Version |
|---|---|
| UniFi OS | 6.0.20 |
| UniFi Drive | 4.6.4 |
| Hardware | UNAS Pro |
| OpenTofu | 1.11, 1.12 (primary target) |
| Terraform | 1.11, 1.13, 1.14 |

## Development

```shell
make build         # build the provider
make test-tofu     # unit & provider tests with OpenTofu and race detector (offline testnas)
make test-upgrade  # OpenTofu/Terraform CLI E2E tests (TOCTOU, upstream v0 upgrade, exit codes)
make lint          # golangci-lint
make generate      # format examples and regenerate docs/ with tfplugindocs
make probe         # run read-only endpoint discovery probe against a NAS
make test-acc            # read-only hardware acceptance tests only (TF_ACC=1; never executes disposable writes)
make test-acc-disposable # opt-in disposable tfacc_<rand> write acceptance test (requires UNIFIDRIVE_ACC_ALLOW_DISPOSABLE_WRITES=1)

# Run only the read-only API-key v2 hardware acceptance test directly:
TF_ACC=1 UNIFIDRIVE_URL="https://192.0.2.10" UNIFIDRIVE_API_KEY="<key>" \
  go test -v -count=1 -run '^TestAccHardwareReadOnlyV2$' ./internal/provider/...

# Run the opt-in disposable tfacc_<rand> write acceptance test (requires explicit write opt-in):
TF_ACC=1 UNIFIDRIVE_ACC_ALLOW_DISPOSABLE_WRITES=1 \
  UNIFIDRIVE_URL="https://192.0.2.10" UNIFIDRIVE_USERNAME="terraform" UNIFIDRIVE_PASSWORD="<password>" \
  go test -v -count=1 -run '^TestAccHardwareDisposableV1$' -timeout 20m ./internal/provider/...
```

See [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability, see
[SECURITY.md](.github/SECURITY.md).

## License

[MIT](LICENSE)
