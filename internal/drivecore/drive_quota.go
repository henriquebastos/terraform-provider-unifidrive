package drivecore

import (
	"fmt"
	"math"
)

const (
	// SIBytesPerGB is the SI gigabyte unit (10^9 bytes) used by UniFi Drive 4.6.4.
	SIBytesPerGB int64 = 1_000_000_000
	// MaxQuotaGB is the largest SI GB integer that does not overflow int64 bytes.
	MaxQuotaGB int64 = math.MaxInt64 / SIBytesPerGB
)

// ValidateQuotaGB validates that quotaGB is either -1 (unlimited) or a positive
// SI GB integer within the supported int64 byte range.
func ValidateQuotaGB(quotaGB int64) error {
	if quotaGB == -1 {
		return nil
	}
	if quotaGB <= 0 {
		return &Violation{
			Reason:  ReasonInvalidQuota,
			Actual:  quotaGB,
			Message: fmt.Sprintf("quota must be -1 (unlimited) or a positive SI GB integer, got %d", quotaGB),
		}
	}
	if quotaGB > MaxQuotaGB {
		return &Violation{
			Reason:  ReasonInvalidQuota,
			Limit:   MaxQuotaGB,
			Actual:  quotaGB,
			Message: fmt.Sprintf("quota %d GB exceeds supported byte range", quotaGB),
		}
	}
	return nil
}

// CheckQuotaAgainstUsage enforces the finite-quota safety guard against live
// drive usage. Unlimited (-1), unchanged quota, or allowBelowUsage=true bypass
// the guard.
func CheckQuotaAgainstUsage(drive Drive, quotaGB int64, allowBelowUsage bool) error {
	if quotaGB <= 0 || quotaGB == drive.Quota || allowBelowUsage {
		return nil
	}
	if err := ValidateQuotaGB(quotaGB); err != nil {
		return err
	}
	if !drive.UsageKnown {
		return &Violation{
			Reason:  ReasonUsageUnknown,
			ID:      drive.ID,
			Limit:   quotaGB,
			Message: fmt.Sprintf("cannot verify finite quota %d GB against current usage on %q because the NAS omitted usage", quotaGB, drive.Name),
		}
	}
	quotaBytes := quotaGB * SIBytesPerGB
	if quotaBytes < drive.Usage {
		return &Violation{
			Reason:  ReasonQuotaBelowUsage,
			ID:      drive.ID,
			Limit:   quotaBytes,
			Actual:  drive.Usage,
			Message: fmt.Sprintf("requested quota %d GB (%d bytes) is below current drive usage (%d bytes) on %q", quotaGB, quotaBytes, drive.Usage, drive.Name),
		}
	}
	return nil
}
