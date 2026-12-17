---
page_title: "Capability Matrix"
subcategory: "Guides"
description: |-
  Evidence-backed matrix distinguishing manageable, read-only, hardware-verified, inferred, simulated, and unverified UniFi Drive capabilities.
---

# Capability Matrix

UniFi Drive's API is private and undocumented. This provider follows a
**contract-first** policy: capabilities are classified by direct observation on
real hardware (**UNAS Pro** running **UniFi OS 6.0.20** and **Drive 4.6.4**) and
Drive 4.6.4 web application contract audits, rather than guesswork. Unsafe or
unverified write operations remain intentionally blocked.

## Verification Levels

| Label (`verification_basis`) | Meaning |
|---|---|
| **Hardware-Verified (`hardware_verified`)** | Directly captured in committed anonymized fixtures (`testdata/fixtures/unas-pro-6.0.20-drive-4.6.4/api-key/` and `testdata/fixtures/unas-pro-6.0.20-drive-4.6.4/session/`) against a real **UNAS Pro** running **UniFi OS 6.0.20** and **Drive 4.6.4** (either HTTP 200 JSON or a confirmed auth rejection). |
| **Inferred (`inferred`)** | Not directly invoked during zero-write hardware probes (for example, `POST`/`PATCH /v1/shared` under `X-API-Key`), but inferred from confirmed Drive `v1` GET rejections (`v1/drives` HTTP 500, `v1/nfs` HTTP 403). |
| **Simulated (`simulated`)** | Read endpoints are hardware-verified in committed Drive 4.6.4 session fixtures; write endpoints are audited from Drive 4.6.4 contracts and exercised continuously against the stateful HTTPS simulator (`internal/testnas`) plus OpenTofu CLI E2E tests (and opt-in disposable hardware acceptance tests `TestAccHardwareDisposableV1`). |
| **Unverified (`unverified`)** | Absent on Drive 4.6.4 or write semantics are unsafe/unverified; intentionally not exposed as managed resources. |

## Domain Matrix

| Domain | Terraform Surface | `api_key` Mode (`verification_basis`) | Local `session` Mode (`verification_basis`) | Notes & Scope Limits |
|---|---|---|---|---|
| **System & Capabilities** (`system_info`) | `data.unifidrive_system` | **Read-Only** (`hardware_verified`) | **Read-Only** (`hardware_verified`) | `GET /proxy/drive/api/v2/systems/device-info`, `GET /proxy/drive/api/v1/systems/info`, and optional `GET /api/system` captured in both API-key and session fixtures. |
| **Storage Pools & Disks** (`storage_pools`) | `data.unifidrive_storage_pools` | **Read-Only** (`hardware_verified`) | **Read-Only** (`hardware_verified`) | `GET /proxy/drive/api/v2/storage` separates `configured_raid_level` (`configLevel`) from `active_raid_level` (`currentLevel`) and reports all 7 bays including empty bays. |
| **Users & Groups** (`identities`) | `data.unifidrive_identities`, `data.unifidrive_user`, `data.unifidrive_group` | **Read-Only** (`hardware_verified`) | **Read-Only** (`hardware_verified`) | `GET /proxy/users/api/v2/users` and `/proxy/users/api/v2/user_groups` captured in committed fixtures. |
| **Reserved Share Names** (`blacklist`) | Plan/apply guard in `resource.unifidrive_shared_drive` | **Read-Only** (`hardware_verified`) | **Read-Only** (`hardware_verified`) | `GET /proxy/drive/api/v1/blacklist` (132 reserved names) returns HTTP 200 under both API key and session auth. |
| **Drive Inventory** (`drives`) | `data.unifidrive_drives` | Unavailable (`requires_session_auth`, `hardware_verified`) | **Read-Only** (`hardware_verified`) | Combines `GET /proxy/drive/api/v1/drives?expand=*,groups&includeNFSIsolated=true` and `GET /proxy/drive/api/v1/shared` (`usage_bytes`, `samba_recycle_enabled`, `member_count`, `role`, `members`, `groups`). |
| **Shared Drives** (`shared_drives`) | `resource.unifidrive_shared_drive` | Unavailable (`requires_session_auth`, `inferred`) | **Manageable** (`simulated`) | Create on explicit/sole operational pool, SI GB `quota_policy` (with usage guard), `recycle_bin`, creation-only `encryption` (`WriteOnly` `pool_password_wo`), creation-only atomic `initial_access`, and opt-in guarded rename. `Delete` is detach-only; in-place encryption toggle is blocked. |
| **Access Control (RBAC)** (`access_control`) | `resource.unifidrive_shared_drive_access_policy`, `resource.unifidrive_shared_drive_access_grant`, `data.unifidrive_shared_drive_access` | Unavailable (`requires_session_auth`, `hardware_verified`) | **Manageable** (`simulated`) | Uses surgical `POST /v2/drives/:id/members` & `/group-permissions` with scoped TOCTOU digests, effective-access expansion, implicit admin detection, and `exclusivity_verifiable` / `require_exclusivity_proof`. |
| **Snapshots** (`snapshots`) | `resource.unifidrive_shared_drive_snapshot_policy` | Unavailable (`requires_session_auth`, `hardware_verified`) | **Manageable** (`simulated`) | Reads `GET /v1/systems/snapshot` + `GET /v1/snapshots/shared/:name`; writes strictly via `PUT /v1/snapshot-settings/shared/:name`. Destructive `DELETE /v1/snapshot-settings/shared/:name` is **never called**. Blocks pruning below `existing_snapshot_count` unless `allow_prune_existing_snapshots = true`. `independent_backup` is always `false`. |
| **NFS Clients** (`nfs`) | `data.unifidrive_nfs_clients`, `resource.unifidrive_nfs_clients` | Unavailable (`requires_session_auth`, `hardware_verified`) | **Manageable** (`simulated`) | Guarded `PATCH /v1/services/nfs/advanced-settings` with forgotten-client protection, `allow_client_removal`, and `NFSDigest` TOCTOU guard; `noRootSquash` (permanent NFS Isolation) is never enabled. |
| **SMB, Time Machine & Global Services** (`smb`) | `data.unifidrive_smb_settings` | Unavailable (`requires_session_auth`, `hardware_verified`) | **Read-Only** (`hardware_verified`) | Observes global SMB, personal recycle bin, global-only Time Machine, global NFS, public file sharing, guest uploads, public link count, and global Advanced ACL flags. Global service toggles are intentionally not exposed as Terraform resources. |
| **In-Place Encryption, NFS Isolation, Global Service Writes, ZFS Options** | None (blocked / unsupported) | Unavailable | **Blocked / Unsupported** | In-place encryption/decryption wipes all snapshots and removes NFS connections; NFS isolation is irreversible; ZFS options (`compressionLevel`, `deduplication`, `recordSize`, `dataSync`, `worm`) and iSCSI are unsupported on Btrfs UNAS Pro 6.0.20 / Drive 4.6.4. |

## Hardware Probe Evidence (UNAS Pro 6.0.20 / Drive 4.6.4)

Anonymized golden fixtures are committed under:

- `testdata/fixtures/unas-pro-6.0.20-drive-4.6.4/api-key/` — 16-route read-only `X-API-Key` probe (5/16 HTTP 200 JSON routes, confirmed 403/500 rejections on Drive `v1`).
- `testdata/fixtures/unas-pro-6.0.20-drive-4.6.4/session/` — 41 anonymized local-session fixtures covering `v1/drives`, `v2/drives`, `v1/shared`, `v1/systems/info`, `v1/systems/snapshot`, `v1/snapshots/shared/:name`, `v1/groups`, `v1/services/{smb,nfs,time-machine}/*`, `v1/file-sharing/{info,settings,links}`, `v2/acl/settings`, `v2/systems/device-info`, `v2/storage`, and `users/api/v2/*`.

## Runtime Capability Discovery

`data.unifidrive_system.capabilities` exposes this matrix as a structured map
keyed by domain name (`status`, `observable`, `manageable`,
`verification_basis`, `reason`). It performs only one cached
`GET /proxy/drive/api/v2/systems/device-info` call per client instance and
never sends speculative 403/500 probes against Drive v1 endpoints.

## Running Your Own Read-Only Probe

If you upgrade UniFi OS or Drive, run the read-only probe CLI:

```shell
UNIFIDRIVE_URL="https://192.0.2.10" \
UNIFIDRIVE_API_KEY="<key>" \
UNIFIDRIVE_CA_CERT_FILE="./unifi-ca.pem" \
  go run ./cmd/unifidrive-probe --out ./probe-output/
```

The probe executes `GET` requests only (plus `POST /api/auth/login` in session
mode) and redacts tokens, emails, personal display names, serial numbers, MAC
addresses, and IP addresses before writing `probe-summary.md` and JSON fixtures.
