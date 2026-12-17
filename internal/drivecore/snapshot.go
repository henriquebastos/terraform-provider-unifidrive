package drivecore

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	// Hardware-verified UniFi Drive 4.6.4 snapshot limits for shared drives.
	MinMaxSnapshotsShared      = 1
	MaxSnapshotsShared         = 256
	MaxSnapshotIntervalMinutes = 720
)

// SnapshotPolicy represents the managed retention and schedule settings for a
// shared drive.
type SnapshotPolicy struct {
	Enabled      bool             `json:"enabled"`
	MaxSnapshots int              `json:"maxSnapshots"`
	Schedule     SnapshotSchedule `json:"schedule"`
}

// ValidateSnapshotPolicy validates a Drive 4.6.4 shared drive snapshot policy
// before any write is attempted.
func ValidateSnapshotPolicy(policy SnapshotPolicy) error {
	if !policy.Enabled {
		return &Violation{
			Reason:  ReasonSnapshotDisableBlocked,
			Message: "disabling snapshot settings (enabled=false) is blocked because Drive 4.6.4 DELETE /v1/snapshot-settings/shared/:name permanently removes all existing snapshots including locked ones; keep enabled=true and set schedule.enable=false to pause scheduling",
		}
	}
	if policy.MaxSnapshots < MinMaxSnapshotsShared || policy.MaxSnapshots > MaxSnapshotsShared {
		return &Violation{
			Reason:  ReasonInvalidMaxSnapshots,
			Limit:   MaxSnapshotsShared,
			Actual:  int64(policy.MaxSnapshots),
			Message: fmt.Sprintf("max snapshots must be between %d and %d, got %d", MinMaxSnapshotsShared, MaxSnapshotsShared, policy.MaxSnapshots),
		}
	}
	return validateSnapshotSchedule(policy.Schedule)
}

func validateSnapshotSchedule(s SnapshotSchedule) error {
	if s.Interval < 0 || s.Interval > MaxSnapshotIntervalMinutes {
		return &Violation{
			Reason:  ReasonInvalidSnapshotSchedule,
			Limit:   MaxSnapshotIntervalMinutes,
			Actual:  int64(s.Interval),
			Message: fmt.Sprintf("schedule.interval must be between 0 and %d, got %d", MaxSnapshotIntervalMinutes, s.Interval),
		}
	}
	if s.FirstRunTime != "" {
		if err := validateHHMM(s.FirstRunTime, "firstRunTime"); err != nil {
			return err
		}
	}
	if s.LastRunTime != "" {
		if err := validateHHMM(s.LastRunTime, "lastRunTime"); err != nil {
			return err
		}
	}
	if err := validateDayList(s.Weekdays, 0, 6, "weekdays"); err != nil {
		return err
	}
	if err := validateDayList(s.Monthdays, 1, 31, "monthdays"); err != nil {
		return err
	}
	if s.Enable {
		if s.FirstRunTime == "" {
			return &Violation{
				Reason:  ReasonInvalidSnapshotSchedule,
				Message: "schedule.firstRunTime (HH:MM) is required when schedule.enable is true",
			}
		}
		if s.Weekdays == "" && s.Monthdays == "" {
			return &Violation{
				Reason:  ReasonInvalidSnapshotSchedule,
				Message: "at least one of schedule.weekdays or schedule.monthdays is required when schedule.enable is true",
			}
		}
		if s.LastRunTime != "" && s.FirstRunTime > s.LastRunTime {
			return &Violation{
				Reason:  ReasonInvalidSnapshotSchedule,
				Message: fmt.Sprintf("schedule.firstRunTime (%s) must not be later than schedule.lastRunTime (%s)", s.FirstRunTime, s.LastRunTime),
			}
		}
	}
	return nil
}

func validateHHMM(val, field string) error {
	parts := strings.Split(val, ":")
	if len(parts) != 2 || len(parts[0]) != 2 || len(parts[1]) != 2 {
		return &Violation{
			Reason:  ReasonInvalidSnapshotSchedule,
			Message: fmt.Sprintf("schedule.%s must be formatted as HH:MM, got %q", field, val),
		}
	}
	h, errH := strconv.Atoi(parts[0])
	m, errM := strconv.Atoi(parts[1])
	if errH != nil || errM != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return &Violation{
			Reason:  ReasonInvalidSnapshotSchedule,
			Message: fmt.Sprintf("schedule.%s has out-of-range time %q (expected 00:00..23:59)", field, val),
		}
	}
	return nil
}

func validateDayList(val string, minDay, maxDay int, field string) error {
	if val == "" || val == "*" {
		return nil
	}
	parts := strings.Split(val, ",")
	seen := make(map[int]bool, len(parts))
	for _, p := range parts {
		if p == "" || strings.TrimSpace(p) != p {
			return &Violation{
				Reason:  ReasonInvalidSnapshotSchedule,
				Message: fmt.Sprintf("schedule.%s contains empty or whitespace-padded token in %q", field, val),
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < minDay || n > maxDay {
			return &Violation{
				Reason:  ReasonInvalidSnapshotSchedule,
				Message: fmt.Sprintf("schedule.%s contains invalid day %q (expected %d..%d or '*')", field, p, minDay, maxDay),
			}
		}
		if seen[n] {
			return &Violation{
				Reason:  ReasonInvalidSnapshotSchedule,
				Message: fmt.Sprintf("schedule.%s contains duplicate day %d in %q", field, n, val),
			}
		}
		seen[n] = true
	}
	return nil
}

// CheckSnapshotPruneGuard enforces that lowering maxSnapshots below
// existingCount requires explicit opt-in via allowPrune because UniFi Drive
// immediately deletes the oldest unlocked snapshots when maxSnapshots drops
// below the existing count.
func CheckSnapshotPruneGuard(driveName string, desiredMax, existingCount int, allowPrune bool) error {
	if desiredMax < existingCount && !allowPrune {
		return &Violation{
			Reason:  ReasonSnapshotPruneRequired,
			ID:      driveName,
			Limit:   int64(desiredMax),
			Actual:  int64(existingCount),
			Message: fmt.Sprintf("requested max snapshots (%d) is lower than existing snapshot count (%d) on shared drive %q", desiredMax, existingCount, driveName),
		}
	}
	return nil
}

// SnapshotAdoptionMatches reports whether an existing enabled live snapshot
// policy matches the desired policy for zero-drift adoption. It deliberately
// compares the full schedule even when Schedule.Enable is false.
func SnapshotAdoptionMatches(live, desired SnapshotPolicy) bool {
	if !live.Enabled || live.MaxSnapshots != desired.MaxSnapshots {
		return false
	}
	return live.Schedule == desired.Schedule
}

// SnapshotConverged reports whether a live snapshot policy converged after a
// PUT mutation. When desired.Schedule.Enable is false (paused), inactive
// schedule window fields are intentionally ignored because UniFi Drive may
// retain or reset inactive window fields when paused.
func SnapshotConverged(actual, desired SnapshotPolicy) bool {
	if !actual.Enabled || actual.MaxSnapshots != desired.MaxSnapshots {
		return false
	}
	if actual.Schedule.Enable != desired.Schedule.Enable {
		return false
	}
	if !desired.Schedule.Enable {
		return true
	}
	return actual.Schedule == desired.Schedule
}
