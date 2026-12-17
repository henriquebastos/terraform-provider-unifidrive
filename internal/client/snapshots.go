package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/drivecore"
)

const (
	// Hardware-verified UniFi Drive 4.6.4 snapshot limits for shared drives.
	MinMaxSnapshotsShared      = drivecore.MinMaxSnapshotsShared
	MaxSnapshotsShared         = drivecore.MaxSnapshotsShared
	MaxSnapshotIntervalMinutes = drivecore.MaxSnapshotIntervalMinutes

	systemsSnapshotPath = "/systems/snapshot"
)

// SnapshotPolicy is re-exported from internal/drivecore as an alias.
type SnapshotPolicy = drivecore.SnapshotPolicy

// SnapshotRecord mirrors one existing snapshot entry returned by
// GET /proxy/drive/api/v1/snapshots/shared/<driveName>.
type SnapshotRecord struct {
	ID          string `json:"id,omitempty"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	Locked      bool   `json:"locked"`
	CreatedAt   string `json:"createdAt,omitempty"`
	Timestamp   int64  `json:"timestamp,omitempty"`
}

// SharedDriveSnapshotState combines the snapshot policy metadata from
// GET /v1/systems/snapshot with the live snapshot list from
// GET /v1/snapshots/shared/<driveName>.
type SharedDriveSnapshotState struct {
	DriveID          string           `json:"drive_id"`
	DriveName        string           `json:"drive_name"`
	SettingID        string           `json:"setting_id,omitempty"`
	Policy           SnapshotPolicy   `json:"policy"`
	ExistingCount    int              `json:"existing_count"`
	LockedCount      int              `json:"locked_count"`
	LatestTimestamp  string           `json:"latest_timestamp,omitempty"`
	NextSnapshotTime string           `json:"next_snapshot_time,omitempty"`
	Paused           bool             `json:"paused"`
	CoverageSize     int64            `json:"coverage_size"`
	Snapshots        []SnapshotRecord `json:"snapshots,omitempty"`
}

// SnapshotApplyOptions controls TOCTOU precondition verification and explicit
// opt-in for pruning existing snapshots when lowering maxSnapshots.
type SnapshotApplyOptions struct {
	ExpectedDigest              string
	AllowPruneExistingSnapshots bool
}

type snapshotScheduleWire struct {
	Enable       *bool  `json:"enable"`
	Weekdays     string `json:"weekdays"`
	Monthdays    string `json:"monthdays"`
	FirstRunTime string `json:"firstRunTime"`
	LastRunTime  string `json:"lastRunTime"`
	Interval     int    `json:"interval"`
}

type systemsSnapshotSharedEntry struct {
	SettingID              *string               `json:"settingId"`
	TotalCount             int                   `json:"totalCount"`
	LockedCount            int                   `json:"lockedCount"`
	MaxCount               int                   `json:"maxCount"`
	DeletionCount          int                   `json:"deletionCount"`
	CoverageSize           int64                 `json:"coverageSize"`
	LastSnapshotTime       *string               `json:"lastSnapshotTime"`
	NextSnapshotTime       *string               `json:"nextSnapshotTime"`
	Paused                 bool                  `json:"paused"`
	RestoreTriggerDisabled bool                  `json:"restoreTriggerDisabled"`
	RestoringDrive         bool                  `json:"restoringDrive"`
	Schedule               *snapshotScheduleWire `json:"schedule"`
	SharedDrive            struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Status string `json:"status"`
	} `json:"sharedDrive"`
}

type systemsSnapshotResponse struct {
	Personal []any                         `json:"personal"`
	Shared   []*systemsSnapshotSharedEntry `json:"shared"`
}

// ValidateSnapshotPolicy validates a Drive 4.6.4 shared drive snapshot policy
// before any write is attempted, translating drivecore violations into client
// errors.
func ValidateSnapshotPolicy(policy SnapshotPolicy) error {
	err := drivecore.ValidateSnapshotPolicy(policy)
	if err == nil {
		return nil
	}
	var v *drivecore.Violation
	if !errors.As(err, &v) {
		return err
	}
	code := "invalid_snapshot_schedule"
	switch v.Reason {
	case drivecore.ReasonSnapshotDisableBlocked:
		code = "destructive_snapshot_disable_blocked"
	case drivecore.ReasonInvalidMaxSnapshots:
		code = "invalid_max_snapshots"
	}
	return &Error{
		Kind:    KindUnsupported,
		Code:    code,
		Path:    "/snapshot-settings/shared",
		Message: v.Message,
		Cause:   v,
	}
}

// GetSharedDriveSnapshotState reads the current snapshot policy and existing
// snapshot counts for driveID by combining GET /v1/systems/snapshot and
// GET /v1/snapshots/shared/<driveName>.
func (c *Client) GetSharedDriveSnapshotState(ctx context.Context, driveID string) (SharedDriveSnapshotState, error) {
	if strings.TrimSpace(driveID) == "" {
		return SharedDriveSnapshotState{}, &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_drive_id",
			Path:    systemsSnapshotPath,
			Message: "drive id must be non-empty",
		}
	}
	drive, err := c.LookupDriveByID(ctx, driveID, "")
	if err != nil {
		return SharedDriveSnapshotState{}, err
	}
	if drive.Type != "shared" {
		return SharedDriveSnapshotState{}, &Error{
			Kind:    KindUnsupported,
			Code:    "not_shared",
			Path:    systemsSnapshotPath,
			Message: fmt.Sprintf("%s is not a shared drive (type %q)", driveID, drive.Type),
		}
	}
	return c.readSharedDriveSnapshotState(ctx, drive)
}

func (c *Client) readSharedDriveSnapshotState(ctx context.Context, drive Drive) (SharedDriveSnapshotState, error) {
	if !isSafeRenamePathSegment(drive.Name) {
		return SharedDriveSnapshotState{}, &Error{
			Kind:    KindContractDrift,
			Code:    "unsafe_drive_name",
			Path:    systemsSnapshotPath,
			Message: fmt.Sprintf("drive %s has unsafe name %q for snapshot path addressing", drive.ID, drive.Name),
		}
	}

	var sysSnap systemsSnapshotResponse
	if err := c.callV1(ctx, http.MethodGet, systemsSnapshotPath, nil, &sysSnap); err != nil {
		return SharedDriveSnapshotState{}, err
	}
	if sysSnap.Shared == nil {
		return SharedDriveSnapshotState{}, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_snapshot_inventory",
			Message: "systems/snapshot response missing shared array: read rejected",
			Path:    systemsSnapshotPath,
		}
	}

	var entry *systemsSnapshotSharedEntry
	for _, item := range sysSnap.Shared {
		if item == nil {
			return SharedDriveSnapshotState{}, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_snapshot_inventory",
				Message: "systems/snapshot response contains null shared entry: read rejected",
				Path:    systemsSnapshotPath,
			}
		}
		if item.SharedDrive.ID == drive.ID {
			if entry != nil {
				return SharedDriveSnapshotState{}, &Error{
					Kind:    KindContractDrift,
					Status:  http.StatusOK,
					Code:    "invalid_snapshot_inventory",
					Message: fmt.Sprintf("duplicate systems/snapshot entry for drive %q: read rejected", drive.ID),
					Path:    systemsSnapshotPath,
				}
			}
			if item.SharedDrive.Name != drive.Name {
				return SharedDriveSnapshotState{}, &Error{
					Kind:    KindContractDrift,
					Status:  http.StatusOK,
					Code:    "snapshot_drive_name_mismatch",
					Message: fmt.Sprintf("shared drive %q name mismatch between /drives (%q) and /systems/snapshot (%q): read rejected", drive.ID, drive.Name, item.SharedDrive.Name),
					Path:    systemsSnapshotPath,
				}
			}
			entry = item
			continue
		}
		if strings.EqualFold(item.SharedDrive.Name, drive.Name) {
			return SharedDriveSnapshotState{}, &Error{
				Kind:          KindContractDrift,
				Status:        http.StatusOK,
				Code:          "snapshot_drive_name_conflict",
				ConflictingID: item.SharedDrive.ID,
				Message:       fmt.Sprintf("another shared drive (%s) owns name %q in /systems/snapshot (expected drive %s): read rejected", item.SharedDrive.ID, item.SharedDrive.Name, drive.ID),
				Path:          systemsSnapshotPath,
			}
		}
	}
	if entry == nil {
		return SharedDriveSnapshotState{}, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "missing_snapshot_entry",
			Message: fmt.Sprintf("shared drive %q (%s) missing from GET /v1/systems/snapshot: read rejected", drive.Name, drive.ID),
			Path:    systemsSnapshotPath,
		}
	}
	if entry.TotalCount < 0 || entry.LockedCount < 0 || entry.MaxCount < 0 {
		return SharedDriveSnapshotState{}, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_snapshot_inventory",
			Message: fmt.Sprintf("shared drive %q (%s) reported negative snapshot count: read rejected", drive.Name, drive.ID),
			Path:    systemsSnapshotPath,
		}
	}

	settingID := ""
	if entry.SettingID != nil {
		settingID = strings.TrimSpace(*entry.SettingID)
	}
	scheduleEnable := entry.Schedule != nil && entry.Schedule.Enable != nil && *entry.Schedule.Enable
	enabled := settingID != "" || entry.MaxCount > 0 || scheduleEnable
	if enabled && (entry.Schedule == nil || entry.Schedule.Enable == nil) {
		return SharedDriveSnapshotState{}, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_snapshot_schedule",
			Message: fmt.Sprintf("enabled snapshot policy for drive %q (%s) missing explicit schedule or schedule.enable field: read rejected", drive.Name, drive.ID),
			Path:    systemsSnapshotPath,
		}
	}
	var schedule SnapshotSchedule
	if entry.Schedule != nil {
		schedule = SnapshotSchedule{
			Enable:       scheduleEnable,
			Weekdays:     entry.Schedule.Weekdays,
			Monthdays:    entry.Schedule.Monthdays,
			FirstRunTime: entry.Schedule.FirstRunTime,
			LastRunTime:  entry.Schedule.LastRunTime,
			Interval:     entry.Schedule.Interval,
		}
	}

	listPath := "/snapshots/shared/" + url.PathEscape(drive.Name)
	var rawRecords []*SnapshotRecord
	if err := c.callV1(ctx, http.MethodGet, listPath, nil, &rawRecords); err != nil {
		return SharedDriveSnapshotState{}, err
	}
	if rawRecords == nil {
		return SharedDriveSnapshotState{}, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_snapshot_list",
			Message: "snapshots list response missing data array: read rejected",
			Path:    listPath,
		}
	}

	records := make([]SnapshotRecord, 0, len(rawRecords))
	lockedInList := 0
	latestFromList := ""
	for _, rp := range rawRecords {
		if rp == nil {
			return SharedDriveSnapshotState{}, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_snapshot_list",
				Message: "snapshots list response contains null entry: read rejected",
				Path:    listPath,
			}
		}
		rec := *rp
		if rec.Locked {
			lockedInList++
		}
		if rec.CreatedAt != "" && rec.CreatedAt > latestFromList {
			latestFromList = rec.CreatedAt
		}
		records = append(records, rec)
	}

	existingCount := entry.TotalCount
	if len(records) > existingCount {
		existingCount = len(records)
	}
	lockedCount := entry.LockedCount
	if lockedInList > lockedCount {
		lockedCount = lockedInList
	}

	latestTS := latestFromList
	if entry.LastSnapshotTime != nil && strings.TrimSpace(*entry.LastSnapshotTime) != "" {
		latestTS = strings.TrimSpace(*entry.LastSnapshotTime)
	}
	nextTS := ""
	if entry.NextSnapshotTime != nil {
		nextTS = strings.TrimSpace(*entry.NextSnapshotTime)
	}

	return SharedDriveSnapshotState{
		DriveID:   drive.ID,
		DriveName: drive.Name,
		SettingID: settingID,
		Policy: SnapshotPolicy{
			Enabled:      enabled,
			MaxSnapshots: entry.MaxCount,
			Schedule:     schedule,
		},
		ExistingCount:    existingCount,
		LockedCount:      lockedCount,
		LatestTimestamp:  latestTS,
		NextSnapshotTime: nextTS,
		Paused:           entry.Paused,
		CoverageSize:     entry.CoverageSize,
		Snapshots:        records,
	}, nil
}

// PutSharedDriveSnapshotPolicy applies a Drive 4.6.4 snapshot policy under
// driveMu(driveID) via PUT /proxy/drive/api/v1/snapshot-settings/shared/<name>.
//
// Safety invariants:
//   - NEVER calls DELETE /v1/snapshot-settings/shared/<name> (which wipes all
//     snapshots including locked ones); disabling scheduled snapshots uses PUT
//     with enabled=true and schedule.enable=false.
//   - Refuses to lower desired.MaxSnapshots below live.ExistingCount with
//     KindPreconditionFailed unless opts.AllowPruneExistingSnapshots is true.
//   - Verifies opts.ExpectedDigest (SnapshotPolicyDigest) when non-empty.
//   - Re-reads live state to confirm policy convergence.
func (c *Client) PutSharedDriveSnapshotPolicy(
	ctx context.Context,
	driveID string,
	desired SnapshotPolicy,
	opts SnapshotApplyOptions,
) (SharedDriveSnapshotState, error) {
	if strings.TrimSpace(driveID) == "" {
		return SharedDriveSnapshotState{}, &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_drive_id",
			Path:    "/snapshot-settings/shared",
			Message: "drive id must be non-empty",
		}
	}
	if err := ValidateSnapshotPolicy(desired); err != nil {
		return SharedDriveSnapshotState{}, err
	}

	mu := c.driveMu(driveID)
	mu.Lock()
	defer mu.Unlock()

	const maxGuardedAuthAttempts = 4
	for attempt := 0; attempt < maxGuardedAuthAttempts; attempt++ {
		ds, err := c.ListDrives(ctx)
		if err != nil {
			return SharedDriveSnapshotState{}, err
		}
		var current *Drive
		for i := range ds {
			if ds[i].ID == driveID {
				current = &ds[i]
				break
			}
		}
		if current == nil {
			return SharedDriveSnapshotState{}, &Error{
				Kind:    KindNotFound,
				Code:    "not_found",
				Path:    "/drives",
				Message: fmt.Sprintf("drive id %q not found", driveID),
				Cause:   ErrDriveNotFound,
			}
		}
		if current.Type != "shared" {
			return SharedDriveSnapshotState{}, &Error{
				Kind:    KindUnsupported,
				Code:    "not_shared",
				Path:    "/snapshot-settings/shared",
				Message: fmt.Sprintf("%s is not a shared drive (type %q)", driveID, current.Type),
			}
		}
		for _, d := range ds {
			if d.ID != driveID && d.Type == "shared" && strings.EqualFold(d.Name, current.Name) {
				return SharedDriveSnapshotState{}, &Error{
					Kind:          KindConflict,
					Code:          "ambiguous_current_name",
					Path:          "/snapshot-settings/shared",
					ConflictingID: d.ID,
					Message:       fmt.Sprintf("cannot safely update snapshot policy for drive %s: another shared drive (%s) also has name %q", driveID, d.ID, d.Name),
				}
			}
		}

		live, err := c.readSharedDriveSnapshotState(ctx, *current)
		if err != nil {
			return SharedDriveSnapshotState{}, err
		}

		settingPath := "/snapshot-settings/shared/" + url.PathEscape(current.Name)
		if opts.ExpectedDigest != "" {
			actual := SnapshotPolicyDigest(driveID, live.Policy)
			if actual != opts.ExpectedDigest {
				return SharedDriveSnapshotState{}, &Error{
					Kind:    KindPreconditionFailed,
					Code:    "precondition_failed",
					Path:    settingPath,
					Message: fmt.Sprintf("snapshot policy for drive %q (%s) changed on the NAS since plan (expected digest %s, got %s)", current.Name, driveID, opts.ExpectedDigest, actual),
					Detail:  "Re-run plan to refresh snapshot policy state before applying.",
				}
			}
		}

		if err := drivecore.CheckSnapshotPruneGuard(current.Name, desired.MaxSnapshots, live.ExistingCount, opts.AllowPruneExistingSnapshots); err != nil {
			return SharedDriveSnapshotState{}, &Error{
				Kind:    KindPreconditionFailed,
				Code:    "snapshot_prune_blocked",
				Path:    settingPath,
				Message: err.Error(),
				Detail:  "UniFi Drive immediately deletes the oldest unlocked snapshots when maxSnapshots is lowered below the existing count.",
				Cause:   err,
			}
		}

		payload := struct {
			Name         string           `json:"name"`
			Enabled      bool             `json:"enabled"`
			MaxSnapshots int              `json:"maxSnapshots"`
			Schedule     SnapshotSchedule `json:"schedule"`
		}{
			Name:         current.Name,
			Enabled:      true,
			MaxSnapshots: desired.MaxSnapshots,
			Schedule:     desired.Schedule,
		}

		seenGen := c.currentSessionGen()
		if err := c.callV1(ctx, http.MethodPut, settingPath, payload, nil); err != nil {
			if attempt+1 < maxGuardedAuthAttempts && c.isPreExecAuthRejection(err) {
				if loginErr := c.loginIfStale(ctx, seenGen); loginErr != nil {
					return SharedDriveSnapshotState{}, loginErr
				}
				continue
			}
			return SharedDriveSnapshotState{}, err
		}

		afterDrives, err := c.ListDrives(ctx)
		if err != nil {
			return SharedDriveSnapshotState{}, &Error{
				Kind:    KindAmbiguousWrite,
				Code:    "snapshot_policy_readback_failed",
				Path:    settingPath,
				Message: fmt.Sprintf("snapshot policy PUT for drive %q (%s) sent, but confirming drive identity failed", current.Name, driveID),
				Cause:   err,
			}
		}
		var afterDrive *Drive
		for i := range afterDrives {
			if afterDrives[i].ID == driveID {
				afterDrive = &afterDrives[i]
				break
			}
		}
		if afterDrive == nil || afterDrive.Type != "shared" {
			return SharedDriveSnapshotState{}, &Error{
				Kind:    KindContractDrift,
				Code:    "snapshot_policy_readback_drift",
				Path:    settingPath,
				Message: fmt.Sprintf("shared drive %s disappeared or changed type after snapshot policy PUT", driveID),
			}
		}
		if afterDrive.Name != current.Name {
			return SharedDriveSnapshotState{}, &Error{
				Kind:    KindContractDrift,
				Code:    "snapshot_drive_name_mismatch",
				Path:    settingPath,
				Message: fmt.Sprintf("shared drive %s was renamed from %q to %q during snapshot policy PUT", driveID, current.Name, afterDrive.Name),
			}
		}
		for _, d := range afterDrives {
			if d.ID != driveID && d.Type == "shared" && strings.EqualFold(d.Name, current.Name) {
				return SharedDriveSnapshotState{}, &Error{
					Kind:          KindContractDrift,
					Code:          "snapshot_drive_name_conflict",
					Path:          settingPath,
					ConflictingID: d.ID,
					Message:       fmt.Sprintf("another shared drive (%s) also has name %q after snapshot policy PUT for drive %s", d.ID, d.Name, driveID),
				}
			}
		}

		after, err := c.readSharedDriveSnapshotState(ctx, *afterDrive)
		if err != nil {
			if IsKind(err, KindContractDrift) {
				return SharedDriveSnapshotState{}, err
			}
			return SharedDriveSnapshotState{}, &Error{
				Kind:    KindAmbiguousWrite,
				Code:    "snapshot_policy_readback_failed",
				Path:    settingPath,
				Message: fmt.Sprintf("snapshot policy PUT for drive %q (%s) sent, but confirming converged state failed", current.Name, driveID),
				Cause:   err,
			}
		}
		if !snapshotPolicyConverged(after.Policy, desired) {
			return SharedDriveSnapshotState{}, &Error{
				Kind:    KindContractDrift,
				Code:    "snapshot_policy_not_converged",
				Path:    settingPath,
				Message: fmt.Sprintf("snapshot policy for drive %q (%s) did not converge after PUT", current.Name, driveID),
			}
		}
		return after, nil
	}
	return SharedDriveSnapshotState{}, nil
}

func snapshotPolicyConverged(actual, desired SnapshotPolicy) bool {
	return drivecore.SnapshotConverged(actual, desired)
}
