# Examples

These examples are used by
[tfplugindocs](https://github.com/hashicorp/terraform-plugin-docs) to build the
reference documentation in `docs/`, and can also be copied directly into an
OpenTofu or Terraform root module.

All addresses (such as `192.0.2.10`) and UUIDs (such as
`00000000-0000-0000-0000-000000000000`) are placeholders.

## Directory Layout

- `provider/provider.tf` — Provider configuration for environment variables,
  explicit local session credentials, and read-only API key mode.
- `data-sources/unifidrive_system/data-source.tf` — Hardware/firmware metadata,
  telemetry, and runtime capability matrix (works with `api_key` or `session`).
- `data-sources/unifidrive_storage_pools/data-source.tf` — Storage pools
  (separating `configured_raid_level` from `active_raid_level`) and physical
  drive bays (works with `api_key` or `session`).
- `data-sources/unifidrive_identities/data-source.tf` — Full UniFi OS user and
  group inventory (works with `api_key` or `session`).
- `data-sources/unifidrive_user/data-source.tf` — Unambiguous single-user
  lookup by `id` or `username` (works with `api_key` or `session`).
- `data-sources/unifidrive_group/data-source.tf` — Unambiguous single-group
  lookup by `id` or `name` (works with `api_key` or `session`).
- `data-sources/unifidrive_drives/data-source.tf` — Shared and personal drives
  inventory including usage, recycle bin, and direct members/groups (requires
  local MFA-less session).
- `data-sources/unifidrive_nfs_clients/data-source.tf` — Live NFS client
  exports (requires local MFA-less session).
- `data-sources/unifidrive_smb_settings/data-source.tf` — Global SMB, Time
  Machine, NFS, public file sharing, and Advanced ACL flags (requires local
  MFA-less session).
- `data-sources/unifidrive_shared_drive_access/data-source.tf` — Effective
  access analysis, implicit Drive admins, NFS/public-link exposure, and
  `exclusivity_verifiable` audit for one shared drive (requires local MFA-less
  session).
- `resources/unifidrive_shared_drive/` — Creating shared drives (including on a
  NAS with zero existing shares, SI GB quota, recycle bin, WriteOnly encryption,
  and atomic `initial_access`), importing existing shares, and opt-in rename.
- `resources/unifidrive_shared_drive_access_policy/` — Authoritative RBAC access
  policy for a shared drive with optional `require_exclusivity_proof`.
- `resources/unifidrive_shared_drive_access_grant/` — Additive surgical
  single-user or single-group RBAC grant.
- `resources/unifidrive_shared_drive_snapshot_policy/` — Non-destructive
  snapshot retention and schedule policy with prune guard.
- `resources/unifidrive_nfs_clients/` — Authoritative NFS client list
  management with forgotten-client protection.
- `scenarios/models-share/main.tf` — Complete end-to-end `models` shared drive
  composition combining explicit pool placement, 1000 GB quota, authoritative
  RBAC policy with exclusivity proof, daily 7-snapshot retention, and effective
  access audit.

## Common Usage Patterns

### 1. Read-Only Inventory with an API Key (Zero Write Privileges)

Set `UNIFIDRIVE_URL`, `UNIFIDRIVE_API_KEY`, and `UNIFIDRIVE_CA_CERT_FILE`, then
combine `data.unifidrive_system`, `data.unifidrive_storage_pools`, and
`data.unifidrive_identities` to audit firmware versions, RAID health, bay
occupancy, and UniFi Drive admin accounts without creating a local session
account.

### 2. Adopting Existing Shares Before Making Changes

Using a dedicated local MFA-less Drive admin account (`UNIFIDRIVE_USERNAME` +
`UNIFIDRIVE_PASSWORD`), read `data.unifidrive_drives` to obtain each share's
UUID, add `import` blocks (or run `tofu import`), and confirm `tofu plan`
produces zero changes before modifying names or NFS exports.

### 3. Empty-NAS Bootstrapping and Multi-Pool Placement

On a brand-new NAS with zero shared drives, `unifidrive_shared_drive` resolves
the operational pool automatically from `GET /proxy/drive/api/v2/storage` (or
accepts an explicit `storage_pool_id` from `data.unifidrive_storage_pools` when
multiple pools exist). Degraded or non-operational pools are rejected at plan
time.
