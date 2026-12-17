# `internal/drivecore`

## Overview

`internal/drivecore` is the pure, deterministic domain core shared by `internal/client` and `internal/provider`. It holds normalized domain models, drive name and quota rules, storage pool placement and RAID health checks, NFS planning and isolation locks, RBAC access diffing and effective-access graph analysis, snapshot validation and reconciliation predicates, typed domain violations (`Violation`, `NFSPlanError`), and the five canonical SHA-256 TOCTOU digests.

## Boundaries

- **Closed stdlib allowlist only** (enforced by `TestDriveCoreImports` and `TestPureFiles` in `internal/arch_test.go`):
  `cmp`, `crypto/sha256`, `encoding/hex`, `encoding/json`, `errors`, `fmt`, `math`, `slices`, `sort`, `strconv`, `strings`, `unicode`.
- **Forbidden**: `net/http`, `os`, `sync`, `time`, `reflect`, Terraform Plugin Framework (`tfsdk`), and any sibling repository package.
- **No Terraform/OpenTofu vocabulary**: Error messages and constants must never reference `tofu`, `terraform`, `UNIFIDRIVE_*`, or `unifidrive_*` (`TestNoTerraformVocabulary`).

## Invariants

- **Canonical digest stability**: `DriveDigest`, `AccessPolicyDigest`, `AccessGrantDigest`, `SnapshotPolicyDigest`, and `NFSDigest` produce deterministic `sha256:<64-lowercase-hex>` digests (`IsValidDigest`) pinned to baseline `5aead31` vectors so stored private-state preconditions remain compatible across releases.
- **Order independence & immutability**: `AccessPolicyDigest` and `NFSDigest` are permutation-invariant across member/group/client/share ordering, and pure entry points never mutate caller-owned slices.
- **Three distinct snapshot predicates**:
  - `SnapshotAdoptionMatches`: compares the full schedule even when `Schedule.Enable == false`.
  - `SnapshotConverged`: ignores inactive schedule window fields when `Schedule.Enable == false`.
  - `SnapshotPolicyDigest`: hashes the full schedule while excluding volatile counts and timestamps.
- **RAID level non-conflation**: `StoragePool.ConfiguredRAIDLevel()` (target `configLevel`/`preferLevel`) and `StoragePool.ActiveRAIDLevel()` (running `currentLevel`) are never conflated; `ActiveRAIDLevel` never falls back to configured levels.
- **NFS isolation lock**: `CheckNoIsolation` rejects `noRootSquash=true` on any drive not already marked `NFSIsolated == true`.

## Side Effects

No external I/O, network calls, filesystem access, clock reads, or global state mutations. Value-taking planning, analysis, validation, and digest functions are pure and safe for concurrent calls on shared read-only inputs; pointer-receiver decoding methods (such as `Drive.UnmarshalJSON`) mutate their receiver and require exclusive ownership of the target value.

## Verification

```sh
go test -race -count=1 ./internal/drivecore
go test -run='^$' -fuzz='^FuzzDigestAccessPolicy$' -fuzztime=5s ./internal/drivecore
go test -run='^$' -fuzz='^FuzzDigestNFS$' -fuzztime=5s ./internal/drivecore
go test -run='^$' -fuzz='^FuzzValidateSharedDriveName$' -fuzztime=5s ./internal/drivecore
go test -run='^$' -fuzz='^FuzzValidateSnapshotPolicy$' -fuzztime=5s ./internal/drivecore
```
