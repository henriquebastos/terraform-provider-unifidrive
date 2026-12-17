---
page_title: "Lifecycle and Recovery"
subcategory: "Guides"
description: |-
  Understand empty-NAS creation, adoption by ID, safe detach without data loss, intentional renames, fail-closed missing-drive errors, AmbiguousWrite recovery, TOCTOU preconditions, and state-loss limits.
---

# Lifecycle and Recovery

Storage infrastructure cannot tolerate silent recreation or accidental deletion.
This guide explains how `unifidrive_shared_drive`,
`unifidrive_shared_drive_access_policy`, `unifidrive_shared_drive_access_grant`,
`unifidrive_shared_drive_snapshot_policy`, and `unifidrive_nfs_clients` behave
across normal lifecycle transitions and failure modes, and how to recover from
every fail-closed stop.

## 1. Creating the First Shared Drive on an Empty NAS

When creating `unifidrive_shared_drive`, both `ModifyPlan` and `Create` resolve
the target storage pool from `GET /proxy/drive/api/v2/storage`:

- **Empty NAS (0 existing shared drives):** If the NAS has one operational
  storage pool, `storage_pool_id` is chosen automatically. If there are
  multiple operational pools, set `storage_pool_id` explicitly (using
  `data.unifidrive_storage_pools`).
- **Degraded or non-operational pools:** Creation is rejected at plan time if
  the explicit or sole candidate pool is degraded, initializing, or otherwise
  non-operational.
- **Live reserved-name check:** Before creating (or renaming), the provider
  checks the static Drive UI rules plus the live
  `GET /proxy/drive/api/v1/blacklist` endpoint so OS-reserved names are caught
  at plan time.
- **Legacy firmware fallback:** Only if `GET /proxy/drive/api/v2/storage`
  specifically returns HTTP `404` or `405` does the provider fall back to
  discovering pools from existing shared drives. Any other error (5xx, auth
  failure, contract drift) fails closed.

Newly created shared drives default to unlimited quota, unencrypted, SMB recycle
bin disabled, zero direct members, and zero NFS exports—unless you explicitly
configure optional `quota_policy`, `recycle_bin`, creation-only `encryption`
(with WriteOnly `pool_password_wo`), or creation-only atomic `initial_access`.
Omitted optional blocks remain unmanaged on adoption with zero drift.

## 2. Adopting Existing Shares by ID

To bring existing NAS shares under management without modifying them:

1. Read `data.unifidrive_drives` to locate each share's UUID.
2. Add a `resource "unifidrive_shared_drive"` block with the exact current
   `name` and a declarative `import` block (or run `tofu import`):

   ```hcl
   import {
     to = unifidrive_shared_drive.media
     id = "00000000-0000-0000-0000-000000000000"
   }

   resource "unifidrive_shared_drive" "media" {
     name = "media"
   }
   ```

3. Run `tofu plan` and confirm it proposes an **import-only** plan (1 to
   import, 0 to create, 0 to change, 0 to destroy).
4. Run `tofu apply` to persist the imported resource (and its baseline private
   TOCTOU digest) into state, then optionally remove the `import` block.
5. Run `tofu plan -detailed-exitcode` and confirm exit `0` (**0 changes**)
   before making edits.

Personal drives (`type = "personal"`) are rejected on import and read.

## 3. Detaching Without Data Loss

Destroying `unifidrive_shared_drive`, `unifidrive_shared_drive_access_policy`,
`unifidrive_shared_drive_snapshot_policy`, or `unifidrive_nfs_clients` **never
deletes data, snapshots, or mass permissions on the NAS**:

- `Delete` on `unifidrive_shared_drive` is an intentional no-op. Removing the
  resource block or running `tofu destroy` removes it from state only; the
  share and its files remain on the NAS. Delete shares manually in the UniFi
  Drive web UI if you intend to erase data.
- `Delete` on `unifidrive_shared_drive_access_policy` is detach-only with an
  explicit warning to prevent accidental mass revocation. Revoke individual
  access by editing `members`/`groups` or destroying a
  `unifidrive_shared_drive_access_grant`.
- `Delete` on `unifidrive_shared_drive_snapshot_policy` is detach-only and
  **never** calls Drive's destructive `DELETE /v1/snapshot-settings/shared/:name`
  (which wipes all existing snapshots including locked ones). Pause scheduling
  safely by setting `schedule_enabled = false`.
- `Delete` on `unifidrive_shared_drive_access_grant` surgically revokes **only**
  that single user or group while preserving all other grants; if the parent
  shared drive already vanished from the NAS, `Delete` emits a warning and
  detaches cleanly without deadlocking.
- `Delete` on `unifidrive_nfs_clients` is detach-only so removing the resource
  cannot wipe existing NFS exports.

To detach a resource declaratively (OpenTofu / Terraform >= 1.7), replace the
`resource` block with a `removed` block:

```hcl
removed {
  from = unifidrive_shared_drive.media
  lifecycle {
    destroy = false
  }
}
```

If the share still exists on the NAS, run `tofu apply`. If the share already
vanished from the NAS (triggering fail-closed `Read`), run:

```shell
tofu apply -refresh=false
```

(Alternatively, run `tofu state rm unifidrive_shared_drive.media`.)

## 4. Intentional Rename (`allow_rename = true`)

Renaming a shared drive changes its NFS export path (`/var/nfs/shared/<name>`)
and its SMB / Time Machine share name, breaking active mounts and backup
targets.

- By default (`allow_rename = false`), changing `name` is rejected at plan time.
- Setting `allow_rename = true` allows the rename and emits a plan-time warning
  showing the old/new NFS export paths, every currently affected NFS client and
  permission, and SMB / Time Machine impact.
- After applying the rename, reset `allow_rename = false` in a follow-up apply
  (toggling `allow_rename` alone makes no mutating NAS call).

## 5. Fail-Closed Missing Drive (`NotFound`) vs Replacement (`IdentityMismatch`)

If a tracked `unifidrive_shared_drive` disappears from the NAS, `Read` **does
not** drop it from state. Dropping it from state would cause the next `plan` to
propose creating a brand-new empty share under the same name.

Instead, `Read` keeps the resource in state and distinguishes two cases:

- **Shared drive not found on NAS (`NotFound`):** The tracked ID is absent from
  a valid inventory read and no other drive has the same name.
  - **Recovery:** If the deletion was intentional, detach it using the
    multiline `removed` block shown in [section 3](#3-detaching-without-data-loss)
    (including `from = unifidrive_shared_drive.<name>`) with
    `tofu apply -refresh=false`, or run `tofu state rm`. If it was restored
    under a new ID, detach the stale entry and `tofu import` the restored ID.
- **Shared drive identity mismatch (`IdentityMismatch`):** The tracked ID is
  absent, but another drive with the same name exists under a different ID
  (reported in the diagnostic). The provider refuses to silently adopt the
  replacement because it may hold different data, quotas, or permissions.
  - **Recovery:** Inspect the replacement drive on the NAS, detach the stale
    state entry, and explicitly `tofu import unifidrive_shared_drive.<name> <new-id>`
    if you intend to manage it.

## 6. `AmbiguousWrite` Recovery

If `POST /shared` fails with an ambiguous transport, timeout, EOF, or 5xx error
(never 4xx), the NAS may have already created the share. The provider **never**
retries creation blindly:

1. It performs one reconciliation read (`GET /drives`).
2. If a new shared drive matching the requested name and pool appeared, it
   returns `Ambiguous write result: drive created on NAS` containing the exact
   new ID and import command:
   ```shell
   tofu import unifidrive_shared_drive.<name> <created-id>
   ```
3. If the reconciliation read itself failed, it returns an unverified
   `Ambiguous write result` diagnostic instructing you to inspect
   `data.unifidrive_drives` or the web UI before retrying.

Similarly, if a `PATCH /shared/<name>` rename succeeds or is sent but read-back
confirmation fails, the provider reports an ambiguous rename and directs you to
inspect the live share name and re-run `tofu plan`.

## 7. Scoped TOCTOU Precondition Aborts

Every managed resource computes a canonical SHA-256 digest strictly scoped to
its own domain (`DriveDigest`, `AccessPolicyDigest`, `AccessGrantDigest`,
`SnapshotPolicyDigest`, `NFSDigest`) and stores it in Terraform private state
during `Read`, `Create`, `ModifyPlan`, and `Update`:

- Because digests are strictly scoped per domain (`DriveDigest` excludes ACLs,
  snapshots, and volatile usage; `AccessGrantDigest` covers only one principal;
  `SnapshotPolicyDigest` excludes volatile snapshot counts/timestamps),
  concurrent updates to `unifidrive_shared_drive`, multiple
  `unifidrive_shared_drive_access_grant`s, and
  `unifidrive_shared_drive_snapshot_policy` on the same drive never sabotage
  each other.
- If someone edits the same domain in the web UI between `tofu plan -out=tfplan`
  and `tofu apply tfplan`, the provider detects the digest mismatch before
  sending any mutating HTTP request and aborts with
  `NAS state changed since plan (precondition failed)`.
- **Additional safety guards:**
  - Lowering `quota_policy.limit_gb` below live `usage_bytes` (or when NAS usage
    is unknown) is blocked unless `allow_below_usage = true`.
  - Lowering `max_snapshots` below `existing_snapshot_count` is blocked unless
    `allow_prune_existing_snapshots = true`.
  - Toggling `encryption.enabled` after creation is always rejected because
    Drive's in-place encryption/decryption permanently wipes all snapshots and
    removes NFS connections.
- **Recovery:** Re-run `tofu plan` (with refresh enabled) to inspect the new
  live state before applying.
- **Legacy states and `-refresh=false`:** Updates fail closed with
  `Missing update precondition digest` if private state does not contain a
  valid digest (for example right after migrating an upstream state file and
  running `plan -refresh=false`). Because a speculative `tofu plan` only
  refreshes in memory and does not write updated private state back to
  `terraform.tfstate`, run `tofu apply -refresh-only` (or
  `terraform apply -refresh-only`) to persist baseline private digests into
  state before any `-refresh=false` workflow.

## 8. Explicit Limits When the State File Itself Is Lost

No Terraform/OpenTofu provider can detect prior history if the state file is
completely lost:

- **State lost, share still exists on the NAS:** `Create` blocks at plan time
  with a case-insensitive name collision (`Creation rejected`) and prints the
  exact `tofu import` command for the existing drive ID. Your data is safe.
- **Both state AND the share on the NAS are gone:** The provider has no record
  that the share previously existed and will plan to create a new empty drive
  (emitting a warning noting this state-loss limit). Always protect your state
  backend and maintain independent backups of NAS data.
