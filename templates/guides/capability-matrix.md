---
page_title: "Capability Matrix"
subcategory: "Guides"
description: |-
  Evidence-backed matrix distinguishing manageable, read-only, hardware-verified, simulated-only, and unverified UniFi Drive capabilities.
---

# Capability Matrix

UniFi Drive's API is private and undocumented. This provider follows a
**contract-first** policy: capabilities are classified by direct observation
rather than guesswork, and unverified write endpoints are intentionally not
exposed as Terraform resources.

## Verification Levels

| Label | Meaning |
|---|---|
| **Hardware-Verified (`X-API-Key`)** | Observed returning HTTP 200 JSON (or a confirmed auth error) directly against a real **UNAS Pro** running **UniFi OS 6.0.20** and **Drive 4.6.4** via `cmd/unifidrive-probe`, with anonymized golden fixtures committed under `testdata/fixtures/unas-pro-6.0.20-drive-4.6.4/api-key/`. |
| **Simulated-Only (`v1` session)** | Exercised continuously against the stateful HTTPS simulator (`internal/testnas`) modeled on upstream UniFi Drive 4.6.4 web-UI contracts. A live read-only/disposable hardware checkpoint with a local MFA-less session account has not yet been recorded in this fork. |
| **Unavailable / Unverified** | Either confirmed absent (HTTP 404), confirmed rejected under `X-API-Key` without a captured session payload, or write semantics have not been verified on hardware. Not exposed as managed resources. |

## Domain Matrix

| Domain | Terraform Surface | `api_key` Mode | Local `session` Mode | Verification Basis |
|---|---|---|---|---|
| **System & Capabilities** (`system_info`) | `data.unifidrive_system` | **Read-Only** | **Read-Only** | **Hardware-Verified** (`GET /proxy/drive/api/v2/systems/device-info` and `GET /api/system` return HTTP 200 under `X-API-Key`). |
| **Storage Pools & Disks** (`storage_pools`) | `data.unifidrive_storage_pools` | **Read-Only** | **Read-Only** | **Hardware-Verified** (`GET /proxy/drive/api/v2/storage` returns HTTP 200 under `X-API-Key`, exposing separate `configLevel` vs `currentLevel` and all drive bays including empty bays). |
| **Users & Groups** (`identities`) | `data.unifidrive_identities`, `data.unifidrive_user`, `data.unifidrive_group` | **Read-Only** | **Read-Only** | **Hardware-Verified** (`GET /proxy/users/api/v2/users` and `GET /proxy/users/api/v2/user_groups` return HTTP 200 UniFi Users envelopes under `X-API-Key`). |
| **Reserved Share Names** (`blacklist`) | Internal plan-time guard in `resource.unifidrive_shared_drive` | **Read-Only** | **Read-Only** | **Hardware-Verified** (`GET /proxy/drive/api/v1/blacklist` returns HTTP 200 under `X-API-Key` as well as session auth). |
| **Drive Inventory** (`drives`) | `data.unifidrive_drives` | Unavailable (`requires_session_auth`) | **Read-Only** | `X-API-Key` rejection **Hardware-Verified** (HTTP 500 `ErrInternalServerError`); session read **Simulated-Only**. |
| **Shared Drives** (`shared_drives`) | `resource.unifidrive_shared_drive` | Unavailable (`requires_session_auth`) | **Manageable** (create, import, guarded rename; delete is detach-only) | `X-API-Key` rejection **Hardware-Verified**; session create/read/rename **Simulated-Only** (pool resolution uses hardware-verified `v2/storage`). |
| **NFS Clients** (`nfs`) | `data.unifidrive_nfs_clients`, `resource.unifidrive_nfs_clients` | Unavailable (`requires_session_auth`) | **Manageable** (guarded full-list replace; never enables `noRootSquash`) | `X-API-Key` rejection **Hardware-Verified** (HTTP 403 `invalid auth user ID`); session read/PATCH **Simulated-Only**. |
| **SMB & Time Machine** (`smb`) | None | Unavailable (`requires_session_auth`) | **Unverified** | Route `/proxy/drive/api/v1/services/smb/advanced-settings` returns HTTP 403 `invalid auth user ID` under `X-API-Key` (route exists); payload and write contract unverified until a local session checkpoint is run. |
| **Snapshots** (`snapshots`) | None | Unavailable (`requires_session_auth`) | **Unverified** | Route `/proxy/drive/api/v1/systems/snapshot` returns HTTP 403 `invalid auth user ID` under `X-API-Key` (route exists); policy read/write contracts unverified until a local session checkpoint is run. |
| **Access Control (ACLs)** (`access_control`) | None | Unavailable (`requires_session_auth`) | **Unverified** | Drive v1 member/group ACL read/write endpoints (`/v1/users`, `/v1/groups`, per-share ACLs) reject `X-API-Key` with HTTP 403; write contracts remain unverified until a local session checkpoint is run. |
| **Quotas (writes), Recycle Bin, Encryption, Public Links** | None (observed read-only quota/encryption fields on `unifidrive_drives` / `unifidrive_shared_drive`) | Unavailable | **Unverified / Blocked** | Quota writes, recycle bin toggles, public link management (`/v1/shared/links` returns 403 under `X-API-Key`), and share encryption (especially recovery-key handling) are not exposed for writes until verified on hardware under a local MFA-less session account. |

## Hardware Probe Evidence (`X-API-Key` on UNAS Pro 6.0.20 / Drive 4.6.4)

Direct read-only probing with `cmd/unifidrive-probe` under `X-API-Key`
established the exact authentication boundary on UNAS Pro:

| Endpoint | HTTP Status | Observed Response |
|---|---|---|
| `GET /proxy/drive/api/v2/systems/device-info` | `200` | Unwrapped JSON (`model`, `firmwareVersion`, `version`, `cpu`, `memory`, `networkInterfaces`, ...) |
| `GET /proxy/drive/api/v2/storage` | `200` | Unwrapped JSON (`pools`, `raidGroups`, `disks`, `cacheSlots`, `expansions`) |
| `GET /proxy/drive/api/v1/blacklist` | `200` | Drive `{type, err, data}` envelope containing reserved share names |
| `GET /proxy/users/api/v2/users` | `200` | UniFi Users `{code: 1, codeS: "SUCCESS", data: [...], total}` envelope |
| `GET /proxy/users/api/v2/user_groups` | `200` | UniFi Users `{code: 1, codeS: "SUCCESS", data: [...]}` envelope |
| `GET /api/system` | `200` | Unwrapped UniFi OS console metadata (`deviceState`, `hardware`, ...) |
| `GET /proxy/drive/api/v1/drives?...` | `500` | `ErrInternalServerError` — requires local session user |
| `GET /proxy/drive/api/v1/services/nfs/advanced-settings` | `403` | `invalid auth user ID` — requires local session user |
| `GET /proxy/drive/api/v1/services/smb/advanced-settings` | `403` | `invalid auth user ID` — requires local session user |
| `GET /proxy/drive/api/v1/systems/snapshot` | `403` | `invalid auth user ID` — requires local session user |
| `GET /proxy/drive/api/v1/users`, `/v1/groups`, `/v1/shared/links` | `403` | `invalid auth user ID` — requires local session user |
| `GET /proxy/drive/api/v1/services`, `/v1/services/smb`, `/v1/snapshots`, `/v1/links` | `404` | `ErrNotFound: route not found` |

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
