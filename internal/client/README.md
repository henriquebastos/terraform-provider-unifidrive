# `internal/client`

## Overview

`internal/client` is the imperative HTTP/TLS/authentication shell for the UniFi OS and UniFi Drive APIs. It manages HTTPS transport and custom CA roots, session login and CSRF token rotation, API-key authentication for supported v2 endpoints, wire JSON serialization, guarded read-verify-write mutations (`client_guard.go`), semantic endpoint classification (`endpoints.go`), and pure secret/PII redaction (`redact.go`).

## Boundaries

- **Imports**: Go standard library and `internal/drivecore` only (plus `internal/testnas` in `*_test.go`).
- **Pure redaction file**: `redact.go` is gated by `TestPureFiles` and imports only pure stdlib (`bytes`, `encoding/json`, `net/netip`, `regexp`, `strings`, `unicode`).
- **No package-level HTTP globals**: Never uses `http.DefaultClient`, `http.Get`, `http.Post`, or `http.PostForm` (`TestHTTPBoundaries`).
- **No Terraform/OpenTofu vocabulary**: Emits typed `*client.Error` and `drivecore.Violation` errors without referencing `tofu`, `terraform`, `UNIFIDRIVE_*`, or `unifidrive_*` (`TestNoTerraformVocabulary`).

## Invariants

- **Strict lock hierarchy** (never invert):
  `domainMu` (`createDriveMu` | `driveMu(id)` | `nfsMu`) -> `loginMu` -> `csrfMu` -> `c.mu`.
- **Guarded auth-refresh semantics (`client_guard.go`)**:
  - `runGuardedMutation` executes under an already-held domain lock and refreshes sessions via `loginIfStale(ctx, seenGen)` ONLY on confirmed pre-execution auth rejections (`401` or `403 ErrCSRF` under session auth).
  - Storage-pool encryption authentication uses `retryCSRFOnly` so HTTP `401` / non-CSRF `403` (wrong pool password) never triggers session refresh or blind retry.
  - Every auth retry unwinds and re-runs the full live read + precondition digest/invariant check; post-write errors are never blindly replayed.
- **Zero-write fail-closed preflight**: Invalid names, reserved/blacklisted names, degraded storage pools, undeclared NFS clients (unless explicitly listed in `AllowRemoveClients`), NFS isolation breaches, and blocked snapshot disables/prunes fail before any mutating HTTP request is sent. On legacy firmware where `/v2/storage` or `/v1/blacklist` returns a confirmed missing-route `404`/`405`, create/rename gracefully falls back to legacy behavior without inventing storage or blacklist failures.
- **Disposable delete lock**: `DeleteDisposableSharedDrive` requires BOTH a non-empty `expectedNamePrefix` AND an exact `expectedName` matching the prefix and the live drive name; it is never wired into Terraform resource `Delete`.
- **Pattern-based credential redaction**: `redact.go` strips sensitive JSON key values and matched secret patterns (`password=`, `token=`, `api_key=`, cookies, auth headers, JWTs, emails, MACs, opaque tokens) from sanitized error bodies and redacted JSON fixtures; exact scrubbing of arbitrary configured `password`, `api_key`, and `ca_cert_pem` literals in Terraform diagnostics is handled at the `internal/provider` edge (`redactDiagText`).

## Side Effects

- Performs HTTPS requests to the configured UniFi OS / Drive origin using an explicit `*http.Client` with TLS >= 1.2 and bounded timeouts (`5s`–`300s`).
- Mutates in-memory session cookies, CSRF headers, and session generation counters synchronized under the lock hierarchy above.
- Issues NAS write requests (`POST`, `PATCH`, `PUT`) only from explicit guarded mutation methods.

## Verification

```sh
go test -race -count=1 ./internal/client
go test -run='^$' -fuzz='^FuzzRedactJSON$' -fuzztime=5s ./internal/client
go test -run='^$' -fuzz='^FuzzRedactErrorBody$' -fuzztime=5s ./internal/client
```
