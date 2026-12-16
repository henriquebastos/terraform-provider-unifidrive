# Terraform Provider for UniFi Drive

[![Tests](https://github.com/henriquebastos/terraform-provider-unifidrive/actions/workflows/test.yml/badge.svg)](https://github.com/henriquebastos/terraform-provider-unifidrive/actions/workflows/test.yml)
[![Security](https://github.com/henriquebastos/terraform-provider-unifidrive/actions/workflows/security.yml/badge.svg)](https://github.com/henriquebastos/terraform-provider-unifidrive/actions/workflows/security.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/henriquebastos/terraform-provider-unifidrive)](https://goreportcard.com/report/github.com/henriquebastos/terraform-provider-unifidrive)
[![GitHub release](https://img.shields.io/github/v/release/henriquebastos/terraform-provider-unifidrive)](https://github.com/henriquebastos/terraform-provider-unifidrive/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A Terraform provider to manage **shared drives** and **NFS client
access** of the UniFi Drive application on a UniFi NAS (UNAS).

> [!WARNING]
> **This provider uses the private, undocumented API of UniFi Drive.**
> Ubiquiti does not publish or support this API. It was read from the Drive
> web application and has only been tested on **UniFi OS 6.0.20** (Drive web
> application 4.6.4) on a UNAS Pro. Any firmware or Drive update can change
> the API and break this provider without notice. Always read the plan before
> you apply it, and keep backups of your data.

This project is not affiliated with, endorsed by, or associated with
Ubiquiti Inc. "UniFi" is a trademark of Ubiquiti Inc.

## What it does

| Kind | Name | Purpose |
|---|---|---|
| Resource | `unifidrive_shared_drive` | Create an empty shared drive, import an existing one, rename it (opt-in). |
| Resource | `unifidrive_nfs_clients` | Manage the **whole** NFS client list (clients, permissions, async). |
| Data source | `unifidrive_drives` | List the drives (id, name, type, status, pool, encryption). |
| Data source | `unifidrive_nfs_clients` | Read the current NFS client list. |

## Safety by design

The provider protects your data first:

- **Fail-closed refresh.** If a tracked `unifidrive_shared_drive` disappears
  from the NAS or another drive takes the same name under a different ID,
  `Read` keeps the resource in state and fails with explicit recovery guidance
  (`removed { lifecycle { destroy = false } }`, `state rm`, or `import`) instead
  of silently proposing an empty recreate.
- **No deletion, ever.** Removing a `unifidrive_shared_drive` block only
  removes it from state. Deleting a shared drive deletes its data: do it
  yourself in the UniFi Drive web application.
- **TOCTOU precondition checks.** Planned updates capture a canonical SHA-256
  digest of the live drive or NFS state and abort before mutating the NAS if
  the target changed between `plan` and `apply`.
- **Rename is opt-in.** A rename also changes the NFS export path and
  SMB/Time Machine paths, breaking existing mounts. It is refused at plan time
  unless `allow_rename = true`, and warns with affected NFS clients.
- **The NFS list is replaced as a whole** by the NAS on each write. The
  provider reads the NAS during the plan (even when share IDs are unknown) and
  refuses any plan that would remove an existing client unless it is explicitly
  listed in `allow_client_removal`.
- **The NFS "Isolated" mode is never sent.** On a shared drive, this mode is
  permanent. The provider copies the current state of each drive and never
  changes it.
- **Strict name rules.** Shared drive names are checked at plan time with the
  same rules as the Drive web application (no hyphen, no space, 63 bytes at
  most, no reserved system name).
- Only the fields the provider manages are sent (allow list). Passwords, API
  keys, cookies, and tokens are redacted from errors and diagnostics.

## Requirements

- [OpenTofu](https://opentofu.org/) >= 1.11 (primary target) or
  [Terraform](https://developer.hashicorp.com/terraform/downloads) >= 1.11
- A UniFi NAS with the UniFi Drive application (tested: UNAS Pro, UniFi OS
  6.0.20)
- A **local** UniFi OS account with the Drive admin role only, **without MFA**
  (Drive v1 endpoints do not accept UniFi OS API keys; `api_key` fails closed
  with an explicit diagnostic on session-only routes)
- [Go](https://go.dev/doc/install) (see `go.mod`) to build from source

## Installation

The provider is not yet published on a registry. Build it from source:

```shell
git clone https://github.com/henriquebastos/terraform-provider-unifidrive.git
cd terraform-provider-unifidrive
go install .
```

Then point OpenTofu (`~/.tofurc`) or Terraform (`~/.terraformrc`) to the binary
with a
[development override](https://opentofu.org/docs/cli/config/config-file/#development-overrides-for-provider-developers):

```hcl
provider_installation {
  dev_overrides {
    "registry.opentofu.org/henriquebastos/unifidrive"  = "/path/to/your/go/bin"
    "registry.terraform.io/henriquebastos/unifidrive"  = "/path/to/your/go/bin"
  }
  direct {}
}
```

## Quick start

```hcl
terraform {
  required_providers {
    unifidrive = {
      source = "henriquebastos/unifidrive"
    }
  }
}

# Credentials come from the environment:
#   UNIFIDRIVE_URL, UNIFIDRIVE_USERNAME, UNIFIDRIVE_PASSWORD
provider "unifidrive" {}

resource "unifidrive_shared_drive" "media" {
  name = "media"
}

data "unifidrive_drives" "all" {}
```

More examples are in [`examples/`](examples/), and the full reference is in
[`docs/`](docs/).

## Importing existing drives and NFS clients

Start by importing what already exists. The first plan must be empty.

```hcl
import {
  to = unifidrive_shared_drive.media
  id = "00000000-0000-0000-0000-000000000000" # from data.unifidrive_drives
}

import {
  to = unifidrive_nfs_clients.all
  id = "nfs"
}
```

## Compatibility

| Component | Tested version |
|---|---|
| UniFi OS | 6.0.20 |
| UniFi Drive web application | 4.6.4 |
| Hardware | UNAS Pro |
| OpenTofu | 1.11, 1.12 (CI & local) |
| Terraform | 1.11, 1.13, 1.14 (CI) |

Other versions may work, but are not tested. Please open an issue with your
versions if something breaks.

## Limitations

- Shared drives only. The personal drive of a user is refused.
- No quota, encryption, member or group management: a new shared drive is
  empty, with no quota, no encryption and no member.
- The storage pool of a shared drive cannot change after creation.
- The NFS `no_root_squash` setting is not configurable (it would make the
  drive "Isolated" for ever).
- SMB, snapshots and replication are not supported.
- One session at a time: calls to the NAS are serialized.

## Development

```shell
make build         # build the provider
make test-tofu     # unit & provider tests with OpenTofu and race detector (offline testnas)
make test-upgrade  # OpenTofu/Terraform CLI E2E tests (TOCTOU, upstream v0 upgrade, exit codes)
make lint          # golangci-lint
make generate      # format examples and regenerate docs/ with tfplugindocs
make probe         # run read-only endpoint discovery probe against a NAS
make test-acc      # acceptance tests against a real NAS (TF_ACC=1, read-only)
```

See [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability, see
[SECURITY.md](.github/SECURITY.md).

## License

[MIT](LICENSE)
