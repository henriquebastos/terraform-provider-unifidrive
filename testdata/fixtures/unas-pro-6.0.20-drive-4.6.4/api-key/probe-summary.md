# UniFi Drive Read-Only Probe Summary

- **Generated at:** 2026-12-16T04:24:01Z
- **Tool version:** dev (none)
- **Mode:** strictly read-only (`GET` only; `POST /api/auth/login` when using session auth)
- **Auth mode:** `api_key`
- **IP redaction:** `true`
- **Supported (2xx JSON without envelope error):** 5 / 16

| Endpoint | Category | Path | HTTP | Shape | Top-Level Keys | Error / Note | Fixture |
|---|---|---|---|---|---|---|---|
| `v2_device_info` | system | `/proxy/drive/api/v2/systems/device-info` | 200 | unwrapped | `cpu`, `fabricId`, `fabricName`, `firmwareVersion`, `memory`, `model`, `name`, `networkInterfaces`, `sfpAggregation`, `startupTime`, `status`, `usbs`, `version` | - | `fixtures/v2_device_info.json` |
| `v2_storage` | storage | `/proxy/drive/api/v2/storage` | 200 | unwrapped | `cacheSlots`, `disks`, `expansions`, `pools` | - | `fixtures/v2_storage.json` |
| `v1_drives` | drives | `/proxy/drive/api/v1/drives?expand=*,groups&includeNFSIsolated=true` | 500 | enveloped | `err` | ErrInternalServerError: Internal Server Error | `fixtures/v1_drives.json` |
| `v1_nfs_advanced_settings` | nfs | `/proxy/drive/api/v1/services/nfs/advanced-settings` | 403 | enveloped (single) | `data`, `err`, `type` | invalid auth user ID | `fixtures/v1_nfs_advanced_settings.json` |
| `v1_services` | services | `/proxy/drive/api/v1/services` | 404 | enveloped | `err` | ErrNotFound: route not found | `fixtures/v1_services.json` |
| `v1_services_smb` | smb | `/proxy/drive/api/v1/services/smb` | 404 | enveloped | `err` | ErrNotFound: route not found | `fixtures/v1_services_smb.json` |
| `v1_services_smb_advanced_settings` | smb | `/proxy/drive/api/v1/services/smb/advanced-settings` | 403 | enveloped (single) | `data`, `err`, `type` | invalid auth user ID | `fixtures/v1_services_smb_advanced_settings.json` |
| `v1_systems_snapshot` | snapshots | `/proxy/drive/api/v1/systems/snapshot` | 403 | enveloped (single) | `data`, `err`, `type` | invalid auth user ID | `fixtures/v1_systems_snapshot.json` |
| `v1_snapshots` | snapshots | `/proxy/drive/api/v1/snapshots` | 404 | enveloped | `err` | ErrNotFound: route not found | `fixtures/v1_snapshots.json` |
| `v1_users` | identities | `/proxy/drive/api/v1/users` | 403 | enveloped (single) | `data`, `err`, `type` | invalid auth user ID | `fixtures/v1_users.json` |
| `v1_groups` | identities | `/proxy/drive/api/v1/groups` | 403 | enveloped (single) | `data`, `err`, `type` | invalid auth user ID | `fixtures/v1_groups.json` |
| `v2_unifi_users` | identities | `/proxy/users/api/v2/users` | 200 | enveloped | `code`, `codeS`, `data`, `msg`, `num`, `page`, `show_source`, `total`, `update_time` | success | `fixtures/v2_unifi_users.json` |
| `v2_unifi_user_groups` | identities | `/proxy/users/api/v2/user_groups` | 200 | enveloped | `code`, `codeS`, `data`, `msg` | success | `fixtures/v2_unifi_user_groups.json` |
| `v1_blacklist` | validation | `/proxy/drive/api/v1/blacklist` | 200 | enveloped (single) | `data`, `err`, `type` | - | `fixtures/v1_blacklist.json` |
| `v1_shared_links` | sharing | `/proxy/drive/api/v1/shared/links` | 403 | enveloped (single) | `data`, `err`, `type` | invalid auth user ID | `fixtures/v1_shared_links.json` |
| `v1_links` | sharing | `/proxy/drive/api/v1/links` | 404 | enveloped | `err` | ErrNotFound: route not found | `fixtures/v1_links.json` |
