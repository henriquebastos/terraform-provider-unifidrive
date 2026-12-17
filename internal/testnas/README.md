# `internal/testnas`

## Overview

`internal/testnas` is a self-contained, stateful HTTPS simulator of a UniFi OS / UniFi Drive 4.6.4 NAS backed by `net/http/httptest`. It supports session login with rotating CSRF tokens, `X-API-KEY` read-only v2 authentication, shared drive CRUD/rename/encryption/batch operations, RBAC access policies, snapshot policies, NFS exports, storage/identity/service inventories, and configurable fault injection for offline unit, protocol, and CLI end-to-end tests.

## Boundaries

- **Stdlib only**: Production files in `internal/testnas` depend strictly on the Go standard library (`TestSimulatorIndependence`).
- **Test-only package**: Imported ONLY by `*_test.go` files in `internal/client`, `internal/provider`, and `cmd/unifidrive-probe`, never by production code (`TestPackageDAG`).
- **Independent wire DTOs**: Intentionally keeps its own wire JSON structs rather than sharing types with `internal/client` so serialization or struct-tag bugs in the client cannot be masked; wire shapes are verified against redacted real UNAS Pro golden fixtures.

## Invariants

- **`usedDriveIDs` monotonicity**: Allocated drive IDs are recorded permanently in `usedDriveIDs` and are never reused even after a drive is deactivated and deleted.
- **Deactivate-before-delete enforcement**: `POST /proxy/drive/api/v1/systems/storage/shared/batch-operation` with `action: "delete"` rejects active drives with HTTP 500 `ErrInternal` and leaves state unchanged until `action: "deactivate"` succeeds.
- **NFS isolation irreversibility lock**: `PATCH /proxy/drive/api/v1/services/nfs/advanced-settings` rejects `noRootSquash: true` on any non-isolated drive with HTTP 400 `ErrIsolation`, records a protocol violation, and leaves NFS state unchanged.
- **Strict allow-list enforcement**: Write endpoints reject unexpected JSON fields and record protocol violations (failing `testing.TB` by default unless `WithStrictValidation(false)` is set).
- **TLS 1.2+ with `httptest` localhost certificate**: Serves HTTPS using Go `httptest.Server`'s built-in localhost certificate (`srv.Certificate()`, exposed via `CAPEM()`) so tests verify TLS without `InsecureSkipVerify`.

## Side Effects

- Binds an ephemeral local loopback HTTPS listener (`httptest.Server`) closed automatically via `t.Cleanup(s.Close)`.
- Maintains mutable in-memory NAS state and request/mutation logs guarded by `s.mu`.

## Verification

```sh
go test -race -count=1 ./internal/testnas
```
