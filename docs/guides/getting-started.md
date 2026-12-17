---
page_title: "Getting Started"
subcategory: "Guides"
description: |-
  Install the UniFi Drive provider for OpenTofu or Terraform, choose between API key and local session authentication, and configure TLS verification cleanly.
---

# Getting Started

This guide covers installing the provider, selecting the right authentication
mode for your workflow, and configuring TLS against a UniFi NAS (UNAS).

## Requirements

- **OpenTofu >= 1.11** (primary target) or **Terraform >= 1.11** (Protocol v6).
- A UniFi NAS running UniFi Drive (tested on UNAS Pro with UniFi OS 6.0.20 and
  Drive 4.6.4).
- Go (see `go.mod`) if building from source.

## Installation

Until the provider is published to the OpenTofu and Terraform registries, build
it from source and wire a CLI development override:

```shell
git clone https://github.com/henriquebastos/terraform-provider-unifidrive.git
cd terraform-provider-unifidrive
go install .
```

Add a `dev_overrides` block to `~/.tofurc` (OpenTofu) or `~/.terraformrc`
(Terraform), pointing both registry hosts at your Go `bin` directory (`go env GOPATH`/bin):

```hcl
provider_installation {
  dev_overrides {
    "registry.opentofu.org/henriquebastos/unifidrive" = "/path/to/your/go/bin"
    "registry.terraform.io/henriquebastos/unifidrive" = "/path/to/your/go/bin"
  }
  direct {}
}
```

Then declare the provider in your configuration:

```hcl
terraform {
  required_providers {
    unifidrive = {
      source = "henriquebastos/unifidrive"
    }
  }
}

provider "unifidrive" {}
```

## Authentication Modes and Least Privilege

The provider supports two mutually exclusive authentication modes. Do not set
both `api_key` and `username`/`password` (including via environment variables).

### 1. API Key (`api_key` / `UNIFIDRIVE_API_KEY`) — Read-Only Inventory

Use a UniFi OS API key (`X-API-KEY`) when you only need read-only inventory:

- `data.unifidrive_system`
- `data.unifidrive_storage_pools`
- `data.unifidrive_identities`
- `data.unifidrive_user`
- `data.unifidrive_group`

API keys carry no Drive v1 session user identity. Attempting to use session-only
data sources (`unifidrive_drives`, `unifidrive_nfs_clients`,
`unifidrive_smb_settings`, `unifidrive_shared_drive_access`) or managed
resources (`unifidrive_shared_drive`, `unifidrive_shared_drive_access_policy`,
`unifidrive_shared_drive_access_grant`,
`unifidrive_shared_drive_snapshot_policy`, `unifidrive_nfs_clients`) with
`api_key` fails closed with an explicit `Authentication mode unsupported for
endpoint` diagnostic rather than hitting the NAS with failing requests.

```shell
export UNIFIDRIVE_URL="https://192.0.2.10"
export UNIFIDRIVE_API_KEY="<your-api-key>"
export UNIFIDRIVE_CA_CERT_FILE="$HOME/.config/unifidrive/unifi-ca.pem"
```

### 2. Local Session (`username` + `password`) — Full Supported Scope

Managing shared drives, RBAC access policies/grants, snapshot policies, NFS
clients, or reading Drive session inventory (`unifidrive_drives`,
`unifidrive_smb_settings`, `unifidrive_shared_drive_access`,
`unifidrive_nfs_clients`) requires a **dedicated local UniFi OS account** with:

- Local-only credentials (not a cloud UI.com SSO account).
- Administrative access scoped to the **Drive** application only.
- **MFA disabled**.

```shell
export UNIFIDRIVE_URL="https://192.0.2.10"
export UNIFIDRIVE_USERNAME="terraform"
export UNIFIDRIVE_PASSWORD="<your-password>"
export UNIFIDRIVE_CA_CERT_FILE="$HOME/.config/unifidrive/unifi-ca.pem"
```

**Why MFA accounts are rejected:** When an account has MFA enabled, UniFi OS
responds to `POST /api/auth/login` with **HTTP 499**. This provider does not
perform interactive MFA prompts; it latches HTTP 401, 403, 429, and 499 login
rejections for the remainder of the run so concurrent Terraform/OpenTofu graph
walks do not trigger a UniFi OS rate-limit lockout (HTTP 429).

## TLS Certificates and `CN=unifi.local`

The provider enforces:

- `https://` origin-only URLs (no plain `http://`, no path, query, fragment,
  or embedded userinfo).
- TLS 1.2 or newer.
- Direct connections (`Proxy: nil`) so NAS credentials are never routed through
  environment HTTP proxies.

Out of the box, UniFi OS consoles ship with a self-signed certificate whose
subject is typically `CN=unifi.local` and whose Subject Alternative Names
(SANs) may not include the NAS LAN IP address or your internal DNS hostname.

Recommended options, in order of preference:

1. **Install a certificate signed by your internal CA** on the UNAS matching
   the hostname or IP in `url`, and pass that CA via `ca_cert_file` (or
   `UNIFIDRIVE_CA_CERT_FILE`) or `ca_cert_pem` (or `UNIFIDRIVE_CA_CERT_PEM`).
2. **Pin the console's own CA/certificate** if it includes a matching SAN for
   your `url`. Obtain the certificate through an already-authenticated admin
   channel (such as the UniFi OS console settings or verified host filesystem).
   If you fetch the presented certificate over the network with `openssl`,
   **always verify its SHA-256 fingerprint out-of-band** against the console
   before trusting it:
   ```shell
   openssl s_client -showcerts -connect 192.0.2.10:443 </dev/null 2>/dev/null \
     | openssl x509 -outform PEM > unifi-ca.pem

   # Verify this SHA-256 fingerprint out-of-band against the NAS before pinning:
   openssl x509 -in unifi-ca.pem -noout -fingerprint -sha256
   ```
   Once authenticated, configure `ca_cert_file = "${path.module}/unifi-ca.pem"`.
3. **Last resort only (`insecure_skip_verify = true`):** If the NAS presents
   the default `CN=unifi.local` certificate without a matching IP/DNS SAN and
   you cannot replace it yet, Go's TLS verifier will reject the hostname
   mismatch even when `ca_cert_file` is supplied. Setting
   `insecure_skip_verify = true` (or `UNIFIDRIVE_INSECURE_SKIP_VERIFY=true`)
   bypasses certificate verification and emits a warning on every run. Replace
   the console certificate or front it with a valid SAN as soon as practical.

## First Read-Only Check

Verify connectivity without writing anything to the NAS:

```hcl
data "unifidrive_system" "this" {}
data "unifidrive_storage_pools" "all" {}
data "unifidrive_identities" "all" {}

output "nas_model" {
  value = data.unifidrive_system.this.model
}

output "pools" {
  value = [
    for p in data.unifidrive_storage_pools.all.pools : {
      id             = p.id
      configured     = p.configured_raid_level
      active         = p.active_raid_level
      is_operational = p.is_operational
    }
  ]
}
```

Run `tofu plan` (or `terraform plan`). No mutations occur during data source
reads.
