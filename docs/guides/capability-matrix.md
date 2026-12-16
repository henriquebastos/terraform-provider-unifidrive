---
page_title: "Capability Matrix"
subcategory: "Guides"
description: |-
  Evidence-backed matrix distinguishing manageable, read-only, hardware-verified, inferred, simulated, and unverified UniFi Drive capabilities.
---

# Capability Matrix

UniFi Drive's API is private and undocumented. This provider follows a
**contract-first** policy: capabilities are classified by direct observation
rather than guesswork, and unverified write endpoints are intentionally not
exposed as Terraform resources.

## Verification Levels

| Label (`verification_basis`) | Meaning |
|---|---|
| **Hardware-Verified (`hardware_verified`)** | Directly captured in committed anonymized fixtures (`testdata/fixtures/unas-pro-6.0.20-drive-4.6.4/api-key/`) against a real **UNAS Pro** running **UniFi OS 6.0.20** and **Drive 4.6.4** under `X-API-Key` (either HTTP 200 JSON or a confirmed auth rejection). |
| **Inferred (`inferred`)** | Not directly called during the zero-write hardware probe (for example, `POST /v1/shared` and `PATCH /v1/shared/<name>` under `X-API-Key`), but inferred from confirmed Drive `v1` GET rejections (`v1/drives` HTTP 500, `v1/nfs` HTTP 403) and upstream Drive 4.6.4 contracts. |
| **Simulated (`simulated`)** | Exercised continuously against the stateful HTTPS simulator (`internal/testnas`) modeled on Drive 4.6.4 contracts. No live local MFA-less session hardware capture is committed yet. |
| **Unverified (`unverified`)** | Either absent (HTTP 404), rejected under `X-API-Key` without a captured session payload, or write semantics have not been verified on hardware. Not exposed as managed resources. |

## Domain Matrix

| Domain | Terraform Surface | `api_key` Mode (`verification_basis`) | Local `session` Mode (`verification_basis`) | Notes & Scope Limits |
|---|---|---|---|---|
| **System & Capabilities** (`system_info`) | `data.unifidrive_system` | **Read-Only** (`hardware_verified`) | **Read-Only** (`simulated`) | `GET /proxy/drive/api/v2/systems/device-info` captured in the 16-route API-key probe (`v2_device_info.json`). Optional `GET /api/system` (`os_device_state`) was checked separately outside the 16-route probe capture and degrades to `null` if unavailable. |
| **Storage Pools & Disks** (`storage_pools`) | `data.unifidrive_storage_pools` | **Read-Only** (`hardware_verified`) | **Read-Only** (`simulated`) | `GET /proxy/drive/api/v2/storage` captured in `v2_storage.json`, proving separate `configLevel` (`raid5`) vs `currentLevel` (`raid1`) and 7 drive bays including empty bays. |
| **Users & Groups** (`identities`) | `data.unifidrive_identities`, `data.unifidrive_user`, `data.unifidrive_group` | **Read-Only** (`hardware_verified`) | **Read-Only** (`simulated`) | `GET /proxy/users/api/v2/users` (`v2_unifi_users.json`) captured a populated owner record; `GET /proxy/users/api/v2/user_groups` (`v2_unifi_user_groups.json`) returned an empty `data: []` array on the test console, so the group envelope is hardware-verified while populated group member fields are simulated/inferred. |
| **Reserved Share Names** (`blacklist`) | Plan/apply guard in `resource.unifidrive_shared_drive` | **Read-Only** (`hardware_verified`) | **Read-Only** (`simulated`) | `GET /proxy/drive/api/v1/blacklist` captured returning HTTP 200 under `X-API-Key` (`v1_blacklist.json`); session-mode behavior is simulated. |
| **Drive Inventory** (`drives`) | `data.unifidrive_drives` | Unavailable (`requires_session_auth`, `hardware_verified`) | **Read-Only** (`simulated`) | `X-API-Key` rejection directly captured (`v1_drives.json`: HTTP 500 `ErrInternalServerError`). Local session reads are simulated. |
| **Shared Drives** (`shared_drives`) | `resource.unifidrive_shared_drive` | Unavailable (`requires_session_auth`, `inferred`) | **Manageable** (`simulated`) | Zero-write probe never issued `POST`/`PATCH /v1/shared` under `X-API-Key` (session requirement is inferred from Drive `v1` GET rejections). Session create/read/guarded-rename are simulated; delete is intentionally detach-only. |
| **NFS Clients** (`nfs`) | `data.unifidrive_nfs_clients`, `resource.unifidrive_nfs_clients` | Unavailable (`requires_session_auth`, `hardware_verified`) | **Manageable** (`simulated`) | `X-API-Key` rejection directly captured (`v1_nfs_advanced_settings.json`: HTTP 403 `invalid auth user ID`). Session read/PATCH are simulated; `noRootSquash` is never enabled. |
| **SMB & Time Machine** (`smb`) | None | Unavailable (`requires_session_auth`, `unverified`) | **Unverified** (`unverified`) | Route `/proxy/drive/api/v1/services/smb/advanced-settings` returned HTTP 403 `invalid auth user ID` under `X-API-Key` (confirming route existence); payload and write contracts remain unverified until a local session checkpoint is run. |
| **Snapshots** (`snapshots`) | None | Unavailable (`requires_session_auth`, `unverified`) | **Unverified** (`unverified`) | Route `/proxy/drive/api/v1/systems/snapshot` returned HTTP 403 `invalid auth user ID` under `X-API-Key`; policy read/write contracts remain unverified until a local session checkpoint is run. |
| **Access Control (ACLs)** (`access_control`) | None | Unavailable (`requires_session_auth`, `unverified`) | **Unverified** (`unverified`) | Drive `v1` `/v1/users` and `/v1/groups` returned HTTP 403 under `X-API-Key`; per-share ACL read/write contracts remain unverified until a local session checkpoint is run. |
| **Quotas (writes), Recycle Bin, Encryption, Public Links** | None (read-only quota/encryption observation on `unifidrive_drives` / `unifidrive_shared_drive`) | Unavailable | **Unverified / Blocked** | Quota writes, recycle bin toggles, public links (`/v1/shared/links` returned HTTP 403 under `X-API-Key`), and share encryption (including recovery-key handling) are not exposed for writes until verified on hardware under a local MFA-less session account. |

## Committed 16-Route Probe Evidence (`X-API-Key` on UNAS Pro 6.0.20 / Drive 4.6.4)

Recorded in `testdata/fixtures/unas-pro-6.0.20-drive-4.6.4/api-key/probe-summary.md`
(5/16 supported HTTP 200 JSON routes):

| Endpoint | HTTP Status | Observed Response |
|---|---|---|
| `GET /proxy/drive/api/v2/systems/device-info` | `200` | Unwrapped JSON (`model`, `firmwareVersion`, `version`, `cpu`, `memory`, `networkInterfaces`, ...) |
| `GET /proxy/drive/api/v2/storage` | `200` | Unwrapped JSON (`pools`, `raidGroups`, `disks`, `cacheSlots`, `expansions`) |
| `GET /proxy/drive/api/v1/blacklist` | `200` | Drive `{type, err, data}` envelope containing reserved share names |
| `GET /proxy/users/api/v2/users` | `200` | UniFi Users `{code: 1, codeS: "SUCCESS", data: [...], total}` envelope (1 populated user) |
| `GET /proxy/users/api/v2/user_groups` | `200` | UniFi Users `{code: 1, codeS: "SUCCESS", data: []}` envelope (empty group list on test NAS) |
| `GET /proxy/drive/api/v1/drives?...` | `500` | `ErrInternalServerError` — requires local session user |
| `GET /proxy/drive/api/v1/services/nfs/advanced-settings` | `403` | `invalid auth user ID` — requires local session user |
| `GET /proxy/drive/api/v1/services/smb/advanced-settings` | `403` | `invalid auth user ID` — requires local session user |
| `GET /proxy/drive/api/v1/systems/snapshot` | `403` | `invalid auth user ID` — requires local session user |
| `GET /proxy/drive/api/v1/users`, `/v1/groups`, `/v1/shared/links` | `403` | `invalid auth user ID` — requires local session user |
| `GET /proxy/drive/api/v1/services`, `/v1/services/smb`, `/v1/snapshots`, `/v1/links` | `404` | `ErrNotFound: route not found` |

*Separate observation outside the 16-route probe:* `GET /api/system` was
verified separately returning HTTP 200 JSON under `X-API-Key` and is queried
best-effort by `data.unifidrive_system` to populate optional `os_device_state`.

## Runtime Capability Discovery

`data.unifidrive_system.capabilities` exposes this matrix as a structured map
keyed by domain name (`status`, `observable`, `manageable`,
`verification_basis`, `reason`). It performs only one cached
`GET /proxy/drive/api/v2/systems/device-info` call per client instance and
never sends speculative 403/500 probes against Drive v1 endpoints.

## Running Your Own Read-Only Probe

If you upgrade UniFi OS or Drive, or want to capture a local MFA-less session
checkpoint, run the read-only probe CLI:

```shell
UNIFIDRIVE_URL="https://192.0.2.10" \
UNIFIDRIVE_API_KEY="<key>" \
UNIFIDRIVE_CA_CERT_FILE="./unifi-ca.pem" \
  go run ./cmd/unifidrive-probe --out ./probe-output/
```

The probe executes `GET` requests only (plus `POST /api/auth/login` in session
mode) and redacts tokens, emails, serial numbers, MAC addresses, and IP
addresses before writing `probe-summary.md` and JSON fixtures.
