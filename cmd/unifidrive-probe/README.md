# `cmd/unifidrive-probe`

## Overview

`cmd/unifidrive-probe` is a standalone, strictly read-only CLI that probes UniFi OS and UniFi Drive HTTP endpoints (`DefaultEndpoints`), classifies response status and envelope shapes, redacts sensitive fields and optional IP addresses via `internal/client`, and writes deterministic JSON fixtures plus JSON/Markdown summary reports for hardware contract verification.

## Boundaries

- **Imports**: Go standard library and `internal/client` only (plus `internal/testnas` in `*_test.go`), enforced by `TestPackageDAG`.
- **Minimal consumer interface (`prober`)**: `RunProbe` depends only on the narrow 2-method read-only interface:
  - `AuthMode() client.AuthMode`
  - `ProbeGET(context.Context, string) (client.ProbeResult, error)`
  deliberately omitting all write methods on `*client.Client`.

## Invariants

- **Strictly read-only**: `RunProbe` never issues `POST`, `PATCH`, `PUT`, or `DELETE` requests to any UniFi Drive API route; only HTTP `GET` (plus `POST /api/auth/login` when authenticating a local session) is ever sent. `SummaryReport.ReadOnly` is always `true`.
- **Per-endpoint fault isolation**: HTTP `403`/`404`/`500` or per-endpoint network errors are recorded in `EndpointReport` without aborting remaining endpoint probes.
- **Redacted, atomic `0600` artifacts**: Output directories are created/chmodded `0700` (refusing symlinks), and every fixture (`fixtures/<name>.json`) and summary (`probe-summary.json`, `probe-summary.md`) is redacted and written via temp-file + `Chmod(0o600)` + `Sync` + `Close` + `os.Rename` (refusing symlinks and non-regular targets).
- **Non-zero exit on artifact loss**: Local redaction or disk write failures are aggregated and returned as an error so the CLI exits non-zero.

## Side Effects

- Reads `UNIFIDRIVE_*` environment variables and optional CA certificate file in `main.go`.
- Performs read-only HTTPS `GET` probes (and optional session login) against the target NAS.
- Creates `<OutDir>` (`0700`), `<OutDir>/fixtures/` (`0700`), redacted fixture JSON files (`0600`), `probe-summary.json` (`0600`), and `probe-summary.md` (`0600`).

## Verification

```sh
go test -race -count=1 ./cmd/unifidrive-probe
make build
```
