# `internal`

## Overview

`internal/` holds the four internal Go packages that implement the UniFi Drive provider, client, pure domain core, and offline HTTPS NAS simulator, plus `arch_test.go` which enforces the repository's package DAG and purity boundaries at `go test` time using `go/parser`, `go/ast`, and `go/types`.

```text
Production DAG:
  main                 -> internal/provider
  internal/provider    -> internal/client, internal/drivecore
  internal/client      -> internal/drivecore
  cmd/unifidrive-probe -> internal/client
  internal/drivecore   -> closed pure stdlib allowlist only
  internal/testnas     -> stdlib only (test-only dependency)

Test-only edges:
  {internal/client, internal/provider, cmd/unifidrive-probe} *_test.go -> internal/testnas
```

## Boundaries

- `internal/drivecore`: Pure functional core; zero I/O, networking, locks, clock, reflection, or Terraform SDK imports.
- `internal/client`: Imperative HTTP/TLS/auth shell talking to the UniFi OS / Drive API; zero Terraform/OpenTofu vocabulary (`tofu`, `terraform`, `UNIFIDRIVE_*`, `unifidrive_*`).
- `internal/provider`: Terraform/OpenTofu Plugin Framework edge; zero `reflect`, zero raw `/proxy/` path constants, and zero provider-constructed `client.Error` values.
- `internal/testnas`: Self-contained stdlib-only HTTPS simulator; never imported by production code.
- File decomposition follows flat responsibility prefixes (`drives_*.go`, `access_*.go`, `resource_shared_drive_*.go`, `server_*.go`) rather than nested helper trees.

## Invariants

- Every production and test edge in the module is locked by `TestPackageDAG` in `internal/arch_test.go`.
- Dot-imports are forbidden across all checked Go files.
- Package-level `net/http` globals (`http.DefaultClient`, `http.Get`, `http.Post`, `http.PostForm`) are banned across all production Go files (`TestHTTPBoundaries`).
- Pure files (`internal/client/redact.go` and `internal/drivecore/*.go`) may import only the closed pure-stdlib allowlist (`TestPureFiles`, `TestDriveCoreImports`).

## Side Effects

- `internal/arch_test.go` spawns `go list` once per test binary run (cached via `sync.Once`) to resolve standard library and module package names; it performs no network calls and modifies no repository files.

## Verification

```sh
go test -race -v ./internal
```

All 7 architectural gates must pass: `TestPackageDAG`, `TestDriveCoreImports`, `TestPureFiles`, `TestHTTPBoundaries`, `TestProviderBoundaries`, `TestNoTerraformVocabulary`, and `TestSimulatorIndependence`.
