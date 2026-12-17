package drivecore

import (
	"errors"
	"strings"
)

// ViolationReason classifies a pure domain rule violation so imperative shell
// callers (client, provider) can translate violations to transport errors or
// user diagnostics without string parsing.
type ViolationReason string

const (
	ReasonInvalidName               ViolationReason = "invalid_name"
	ReasonReservedName              ViolationReason = "reserved_name"
	ReasonNameCollision             ViolationReason = "name_collision"
	ReasonNoPools                   ViolationReason = "no_pools"
	ReasonPoolUnknown               ViolationReason = "pool_unknown"
	ReasonPoolAmbiguous             ViolationReason = "pool_ambiguous"
	ReasonPoolNotOperational        ViolationReason = "pool_not_operational"
	ReasonInvalidQuota              ViolationReason = "invalid_quota"
	ReasonQuotaBelowUsage           ViolationReason = "quota_below_usage"
	ReasonUsageUnknown              ViolationReason = "usage_unknown"
	ReasonSnapshotDisableBlocked    ViolationReason = "snapshot_disable_blocked"
	ReasonInvalidMaxSnapshots       ViolationReason = "invalid_max_snapshots"
	ReasonInvalidSnapshotSchedule   ViolationReason = "invalid_snapshot_schedule"
	ReasonSnapshotPruneRequired     ViolationReason = "snapshot_prune_required"
	ReasonInvalidRAID               ViolationReason = "invalid_raid"
	ReasonInvalidSecurity           ViolationReason = "invalid_security"
	ReasonMissingEncryptionPassword ViolationReason = "missing_encryption_password"
	ReasonInvalidMember             ViolationReason = "invalid_member"
	ReasonDuplicateMember           ViolationReason = "duplicate_member"
	ReasonInvalidGroup              ViolationReason = "invalid_group"
	ReasonDuplicateGroup            ViolationReason = "duplicate_group"
	ReasonInvalidRole               ViolationReason = "invalid_role"
	ReasonInvalidPrincipalType      ViolationReason = "invalid_principal_type"
	ReasonCreateNotConverged        ViolationReason = "create_not_converged"
	ReasonAmbiguousReadback         ViolationReason = "ambiguous_readback"
	ReasonNFSIsolationBlocked       ViolationReason = "nfs_isolation_blocked"
	ReasonInvalidNFSInventory       ViolationReason = "invalid_nfs_inventory"
)

// Violation is a structured domain error returned by pure rules in drivecore.
type Violation struct {
	Reason  ViolationReason
	ID      string
	IDs     []string
	Status  string
	Limit   int64
	Actual  int64
	Message string
	Cause   error
}

// Error returns the violation's human-readable domain message.
func (v *Violation) Error() string {
	if v == nil {
		return "unifidrive: <nil>"
	}
	if v.Message != "" {
		return v.Message
	}
	if v.Cause != nil {
		return v.Cause.Error()
	}
	return string(v.Reason)
}

// Unwrap exposes the underlying error for errors.Is / errors.As.
func (v *Violation) Unwrap() error {
	if v == nil {
		return nil
	}
	return v.Cause
}

// IsViolation reports whether err wraps a *Violation with the given reason.
func IsViolation(err error, reason ViolationReason) bool {
	if err == nil || reason == "" {
		return false
	}
	var v *Violation
	return errors.As(err, &v) && v != nil && v.Reason == reason
}

// NFSPlanError lists all safety or validation problems that prevent an NFS
// plan from being applied.
type NFSPlanError struct {
	Problems []string
}

func (e *NFSPlanError) Error() string {
	return "unifidrive: NFS plan rejected:\n  - " + strings.Join(e.Problems, "\n  - ")
}
