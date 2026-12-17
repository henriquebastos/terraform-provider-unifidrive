---
page_title: "Access Control and Privacy"
subcategory: "Guides"
description: |-
  Choose between authoritative access policies and surgical access grants, understand effective access and implicit Drive admins, and verify exclusivity across SMB, NFS, and public links.
---

# Access Control and Privacy

UniFi Drive 4.6.4 combines per-drive RBAC permissions (`admin`, `owner`,
`editor`, `viewer`) with group membership expansion, implicit UniFi Drive
administrators, NFS client exports, global SMB / Time Machine services, and
public file-sharing links. This guide explains how to keep shared drives private
from instant zero and how to audit every channel that can expose data.

## 1. Atomic Private Creation (`initial_access`)

When creating a new `unifidrive_shared_drive`, optional `initial_access`
(`members` and `groups`) is sent atomically in the initial `POST /v1/shared`
request so the drive is private from instant zero without a window of unwanted
exposure:

```hcl
resource "unifidrive_shared_drive" "models" {
  name            = "models"
  storage_pool_id = data.unifidrive_storage_pools.all.pools[0].id

  initial_access = {
    members = [
      { user_id = data.unifidrive_user.automation.id, role = "editor" },
    ]
    groups = [
      { group_id = data.unifidrive_group.consumers.id, role = "viewer" },
    ]
  }
}
```

`initial_access` is **creation-only**. Attempting to edit it after creation is
rejected with guidance to manage ongoing permissions through either
`unifidrive_shared_drive_access_policy` or `unifidrive_shared_drive_access_grant`.

## 2. Authoritative Policy vs. Surgical Grants

Choose **one** ongoing RBAC management model per shared drive—never combine both
on the same `shared_drive_id`, as they manage the same underlying member and
group lists and will oscillate on subsequent plans.

| Model | Resource | Best For | `Delete` Behavior |
|---|---|---|---|
| **Authoritative** | `unifidrive_shared_drive_access_policy` | Single team/module owns the entire ACL and wants external UI grants detected as drift and reconciled away. | **Detach-only** (warns and preserves NAS ACLs to prevent accidental mass revocation). |
| **Additive / Surgical** | `unifidrive_shared_drive_access_grant` | Multiple modules or operators grant individual users/groups without touching existing grants. | **Surgical revoke** of only that single principal; detaches cleanly with a warning if the parent drive vanished. |

### Authoritative Policy Safety Rules

- Both `members` and `groups` are **required** sets (`[]` explicitly when
  empty). Omitting an attribute can never silently wipe a drive's permissions.
- Set order does not matter: reordering `members` or `groups` produces an empty
  plan (`exit 0`).
- External UI grants appear as drift on `tofu plan` (`exit 2`) and are
  reconciled on `tofu apply`.

### Surgical Grant Safety Rules

- `UpsertDriveAccessGrant` and `RevokeDriveAccessGrant` use UniFi Drive's
  surgical `POST /v2/drives/:id/members` and `/group-permissions` endpoints and
  carry a per-principal `AccessGrantDigest`.
- Concurrent `unifidrive_shared_drive`, multiple
  `unifidrive_shared_drive_access_grant`s, and
  `unifidrive_shared_drive_snapshot_policy` updates on the same share run in
  one `apply` without sabotaging each other's TOCTOU preconditions.
- If the parent drive exists and only that single grant was revoked externally,
  `Read` removes the grant from state so the next plan proposes re-creating it.
  If the entire parent drive vanished, `Read` fails closed.

## 3. Effective Access and Implicit Drive Admins

A share's RBAC `members` and `groups` lists do **not** tell the whole story:

- **Implicit Drive admins (`implicit_admin_ids`):** UniFi OS accounts with
  `drive.management` admin privileges (or privileged system roles such as
  `Owner` / `Super Admin` when `drive.management` permissions are absent) hold
  administrative access across shared drives regardless of per-drive RBAC lists.
- **Expanded group membership:** Granting a group grants every member of that
  group (`sources` records `group:<group_id>` alongside `direct` and
  `drive_admin`).
- **Role precedence:** `admin > owner > editor > viewer`.

Use `data.unifidrive_shared_drive_access` to inspect the full effective user
table (`effective_users` with `effective_role`, `is_drive_admin`, and
`sources`).

## 4. Non-RBAC Exposure Channels (SMB, NFS, Public Links, Advanced ACL)

Even an empty RBAC list (`members = []`, `groups = []`) does **not** guarantee
exclusivity if other channels expose the drive:

- **NFS exports (`nfs_exports` / `nfs_export_clients`):** NFS grants host-level
  IP/CIDR access outside UniFi Drive user RBAC.
- **Public file-sharing links (`public_links` / `public_link_count`):** Active
  links under `GET /v1/file-sharing/links` can expose files anonymously or by
  link password.
- **Global SMB & Time Machine (`smb_enabled`, `time_machine_enabled`):**
  Observed globally via `data.unifidrive_smb_settings`. Note that Time Machine is
  **global-only** in Drive 4.6.4 and enabling it does not prove client
  connectivity or completed backups.
- **Advanced ACL mode (`advanced_acl_enabled`):** When a drive switches from
  `rbac` to non-RBAC `acl` state or global Advanced ACL is enabled, RBAC lists
  alone no longer describe full filesystem permissions.

## 5. Verifying Exclusivity (`exclusivity_verifiable` & `require_exclusivity_proof`)

`data.unifidrive_shared_drive_access` and
`resource.unifidrive_shared_drive_access_policy` both compute:

- `exclusivity_verifiable`: `true` **only** when every channel was readable and
  verifiable (drive is in `rbac` state, global Advanced ACL is off, every
  granted group's membership is explicitly known, Drive groups, NFS service
  settings, file-sharing settings, and public links were all readable, and every
  public link could be attributed to a drive).
- `unverifiable_channels`: sorted list of exact reasons when
  `exclusivity_verifiable` is `false` (for example
  `file_sharing:links_unreadable`, `drive_groups:unreadable`,
  `group:<id>:membership_unresolvable`, `acl:global_advanced_acl_enabled`).

Set `require_exclusivity_proof = true` on
`unifidrive_shared_drive_access_policy` to fail `plan` and `apply` whenever
`exclusivity_verifiable` is `false`, any NFS export references the drive, or any
public share link is attributed to the drive.
