package drivecore

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestStoragePoolDecisions(t *testing.T) {
	t.Parallel()

	p := StoragePool{
		ID:                "pool-1",
		Status:            "fullyOperational",
		DataStatus:        "healthy",
		Capacity:          1000,
		Usage:             400,
		PreferLevel:       "raid5",
		ActiveRAIDGroupID: "rg-1",
		RAIDGroups: []RAIDGroup{
			{ID: "rg-1", ConfigLevel: "raid5", CurrentLevel: "raid1", CurrentProtection: 1, ExpectedProtection: 1},
		},
	}
	if got := p.AvailableBytes(); got != 600 {
		t.Fatalf("AvailableBytes = %d, want 600", got)
	}
	if p.ConfiguredRAIDLevel() != "raid5" || p.ActiveRAIDLevel() != "raid1" {
		t.Fatalf("RAID levels = (%q, %q), want (raid5, raid1)", p.ConfiguredRAIDLevel(), p.ActiveRAIDLevel())
	}
	if p.IsDegraded() || !p.IsOperational() {
		t.Fatalf("healthy 2-disk pool should be operational and not degraded")
	}

	dangling := p
	dangling.ActiveRAIDGroupID = "rg-missing"
	if err := dangling.ValidateRAIDGroups(); !IsViolation(err, ReasonInvalidRAID) {
		t.Fatalf("expected ReasonInvalidRAID for dangling activeRaidGroupId, got %v", err)
	}
	if dangling.IsOperational() {
		t.Fatal("dangling activeRaidGroupId must not be operational")
	}

	if NormalizeRAIDLevel(" unknown ") != "" || NormalizeRAIDLevel(" raid5 ") != "raid5" {
		t.Fatal("NormalizeRAIDLevel misbehaved")
	}
	if !CompareSlotIDs("2", "10") || !CompareSlotIDs("1", "nvme0") {
		t.Fatal("CompareSlotIDs ordering failed")
	}
}

func TestSnapshotPredicatesAndGuards(t *testing.T) {
	t.Parallel()

	pausedA := SnapshotPolicy{
		Enabled:      true,
		MaxSnapshots: 16,
		Schedule: SnapshotSchedule{
			Enable:       false,
			Weekdays:     "*",
			FirstRunTime: "00:00",
			LastRunTime:  "23:59",
		},
	}
	pausedB := pausedA
	pausedB.Schedule.Weekdays = "1,3,5"
	pausedB.Schedule.Interval = 60

	// All 3 predicates preserve distinct semantics:
	if SnapshotAdoptionMatches(pausedB, pausedA) {
		t.Fatal("SnapshotAdoptionMatches must compare full schedule even when paused")
	}
	if !SnapshotConverged(pausedB, pausedA) {
		t.Fatal("SnapshotConverged must ignore inactive schedule fields when paused")
	}
	if SnapshotPolicyDigest("d-1", pausedA) == SnapshotPolicyDigest("d-1", pausedB) {
		t.Fatal("SnapshotPolicyDigest must hash full schedule even when paused")
	}

	if err := ValidateSnapshotPolicy(SnapshotPolicy{Enabled: false, MaxSnapshots: 16}); !IsViolation(err, ReasonSnapshotDisableBlocked) {
		t.Fatalf("expected ReasonSnapshotDisableBlocked, got %v", err)
	}
	if err := CheckSnapshotPruneGuard("Media", 5, 10, false); !IsViolation(err, ReasonSnapshotPruneRequired) {
		t.Fatalf("expected ReasonSnapshotPruneRequired, got %v", err)
	}
	if err := CheckSnapshotPruneGuard("Media", 5, 10, true); err != nil {
		t.Fatalf("allowPrune=true should permit lowering maxSnapshots: %v", err)
	}
}

func TestNFSPlanningSafetyAndMarshalAllowlist(t *testing.T) {
	t.Parallel()

	raw, err := json.Marshal(NFSSharedDrive{
		ID:           "d-1",
		Permission:   PermissionRW,
		NoRootSquash: false,
		Name:         "ShouldNotAppear",
		Status:       "active",
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(raw), "ShouldNotAppear") || strings.Contains(string(raw), "active") {
		t.Fatalf("MarshalJSON leaked read-only fields: %s", raw)
	}

	drives := []Drive{
		{ID: "d-1", Name: "Media", Type: "shared", NFSIsolated: ptr(false)},
		{ID: "d-2", Name: "Isolated", Type: "shared", NFSIsolated: ptr(true)},
	}
	current := NFSSettings{
		Connections: []NFSConnection{
			{Client: "192.0.2.10", SharedDrives: []NFSSharedDrive{{ID: "d-1", Permission: PermissionRW}}},
			{Client: "192.0.2.20", SharedDrives: []NFSSharedDrive{{ID: "d-1", Permission: PermissionRO}}},
		},
	}

	// Forgotten client rejected unless explicitly allowed.
	_, err = PlanNFSWithOptions(current, drives, []DeclaredClient{
		{Client: "192.0.2.10", SharedDrives: map[string]string{"d-1": PermissionRW}},
	}, NFSApplyOptions{})
	var planErr *NFSPlanError
	if !errors.As(err, &planErr) {
		t.Fatalf("expected *NFSPlanError for forgotten client, got %v", err)
	}

	// Explicit AllowRemoveClients succeeds and FindRemovedClients reports it.
	res, err := PlanNFSWithOptions(current, drives, []DeclaredClient{
		{Client: "192.0.2.10", SharedDrives: map[string]string{"d-2": PermissionRO}},
	}, NFSApplyOptions{AllowRemoveClients: []string{" 192.0.2.20 "}})
	if err != nil {
		t.Fatalf("PlanNFSWithOptions: %v", err)
	}
	if len(res.RemovedExports) != 1 || res.RemovedExports[0].DriveID != "d-1" {
		t.Fatalf("unexpected RemovedExports: %+v", res.RemovedExports)
	}
	if !res.Payload.Connections[0].SharedDrives[0].NoRootSquash {
		t.Fatal("expected already-isolated drive d-2 to preserve noRootSquash=true")
	}

	removed := FindRemovedClients(current, []string{"192.0.2.10"})
	if len(removed) != 1 || removed[0] != "192.0.2.20" {
		t.Fatalf("FindRemovedClients = %v, want [192.0.2.20]", removed)
	}

	// CheckNoIsolation blocks setting noRootSquash=true on non-isolated d-1.
	badPayload := NFSSettings{
		Connections: []NFSConnection{{
			Client:       "192.0.2.10",
			SharedDrives: []NFSSharedDrive{{ID: "d-1", Permission: PermissionRW, NoRootSquash: true}},
		}},
	}
	if err := CheckNoIsolation(current, drives, badPayload); !IsViolation(err, ReasonNFSIsolationBlocked) {
		t.Fatalf("expected ReasonNFSIsolationBlocked, got %v", err)
	}
}
