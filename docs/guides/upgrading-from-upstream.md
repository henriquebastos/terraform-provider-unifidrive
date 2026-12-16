---
page_title: "Upgrading from Upstream"
subcategory: "Guides"
description: |-
  Migrate existing OpenTofu or Terraform state from KDTheory/terraform-provider-unifidrive to henriquebastos/unifidrive with zero diff.
---

# Upgrading from Upstream (`KDTheory/terraform-provider-unifidrive`)

This fork keeps **Schema Version 0** 100% additive and wire-compatible with
`KDTheory/terraform-provider-unifidrive`. Existing state files migrate without
recreating or mutating any NAS resources.

## 1. Update `required_providers`

Change the provider source in your `terraform` block from `KDTheory/unifidrive`
to `henriquebastos/unifidrive`:

```hcl
terraform {
  required_version = ">= 1.11.0"

  required_providers {
    unifidrive = {
      source = "henriquebastos/unifidrive"
    }
  }
}
```

## 2. Rewrite the Provider Address in State

Back up your state file first, then run `state replace-provider`.

**With OpenTofu:**

```shell
tofu state replace-provider \
  registry.terraform.io/kdtheory/unifidrive \
  registry.opentofu.org/henriquebastos/unifidrive
```

**With Terraform:**

```shell
terraform state replace-provider \
  registry.terraform.io/kdtheory/unifidrive \
  registry.terraform.io/henriquebastos/unifidrive
```

*(If your upstream state recorded `registry.opentofu.org/kdtheory/unifidrive`,
substitute that as the source address.)*

## 3. Run a Normal Refresh Plan (Zero Diff)

Run a standard plan with refresh enabled:

```shell
tofu plan -detailed-exitcode
```

What happens on this first refresh:

- **Zero resource changes (`exit 0`):** All new attributes added by this fork
  (`observed_quota_bytes`, `observed_quota_unlimited`, `observed_quota_known`,
  `snapshot_enabled`, `remote_backup_enabled`, `allow_client_removal`) are
  additive Schema v0 fields that populate cleanly on refresh.
- **TOCTOU baseline established:** The first normal refresh writes the private
  SHA-256 precondition digests (`drive_digest` / `nfs_digest`) into state.
  Do **not** skip this step with `-refresh=false` before applying updates—an
  update planned with `-refresh=false` against a legacy state lacking a private
  digest intentionally fails closed with `Missing update precondition digest`.

## 4. `quota` Attribute Deprecation

To preserve Schema v0 compatibility with existing HCL expressions, the raw
`quota` (`Int64`) attribute on `unifidrive_shared_drive` remains present and
readable, but is marked deprecated because the raw UniFi Drive integer conflates
`0` (unknown/unreported) and `-1` (unlimited).

Prefer the explicit observation attributes in new and updated configurations:

| Attribute | Meaning |
|---|---|
| `observed_quota_bytes` | Quota limit in bytes when limited; `null` when unlimited or unknown. |
| `observed_quota_unlimited` | `true` when the NAS reports `-1` (unlimited); `false` when limited; `null` when unknown. |
| `observed_quota_known` | `true` when the NAS reported a known quota state; `false` otherwise. |

On `data.unifidrive_drives`, the matching attributes are `quota_bytes`,
`quota_unlimited`, and `quota_known`.

## 5. New Optional Provider & Resource Capabilities

After the zero-diff upgrade succeeds, you can optionally adopt:

- `api_key` / `UNIFIDRIVE_API_KEY` in separate read-only root modules for
  `data.unifidrive_system`, `data.unifidrive_storage_pools`,
  `data.unifidrive_identities`, `data.unifidrive_user`, and
  `data.unifidrive_group`.
- `ca_cert_pem` / `UNIFIDRIVE_CA_CERT_PEM` and `timeout_seconds` /
  `UNIFIDRIVE_TIMEOUT_SECONDS` on `provider "unifidrive"`.
- `allow_client_removal` on `resource.unifidrive_nfs_clients` when intentionally
  decommissioning an existing NFS client while keeping forgotten-client
  protection active for all other clients.
