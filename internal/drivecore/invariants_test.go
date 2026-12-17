package drivecore

import (
	"slices"
	"testing"
)

// TestInvariantsFixedDigestVectors pins one deterministic baseline SHA-256
// vector per digest function so wire/canonicalization changes cannot silently
// break stored private-state TOCTOU digests.
func TestInvariantsFixedDigestVectors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		got  string
		want string
	}{
		{
			name: "DriveDigest",
			got: DriveDigest(Drive{
				ID:     "drive-002",
				Name:   "Archive",
				Type:   "shared",
				Status: "active",
				Quota:  -1,
			}),
			want: "sha256:f86bdefefed1411ea0d49ca452c2b7b724d22858c527ac06e9ed18865ae7de28",
		},
		{
			name: "AccessPolicyDigest",
			got: AccessPolicyDigest("drive-001",
				[]DriveMember{{ID: "u-2", Role: "viewer"}, {ID: "u-1", Role: "editor"}},
				[]DriveGroup{{ID: "g-2", Role: "viewer"}, {ID: "g-1", Role: "admin"}},
			),
			want: "sha256:e4c96e47e60084c25e1196fabf221c1686fa2946cc5ed740125eb1795fb2cfce",
		},
		{
			name: "AccessGrantDigest",
			got:  AccessGrantDigest("drive-001", "user", "u-1", true, "editor"),
			want: "sha256:fe04415f61d9b80dc24b5170b2c2809093c239214836138426c8f404475a7b3e",
		},
		{
			name: "SnapshotPolicyDigest",
			got: SnapshotPolicyDigest("drive-001", SnapshotPolicy{
				Enabled:      true,
				MaxSnapshots: 32,
				Schedule: SnapshotSchedule{
					Enable:       true,
					Weekdays:     "1,3,5",
					FirstRunTime: "01:00",
					LastRunTime:  "23:00",
					Interval:     60,
				},
			}),
			want: "sha256:eea2f7400cced598f4431edb633905f3ac12cf178e303cbe297f82d0449e0a2d",
		},
		{
			name: "NFSDigest",
			got:  NFSDigest(NFSSettings{}),
			want: "sha256:bbdcd6b32401259c4e60d24b74c477a9c76d1010ba6fc707d1656ac59ea114a7",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if tc.got != tc.want {
				t.Fatalf("%s vector drifted:\n got: %s\nwant: %s", tc.name, tc.got, tc.want)
			}
			if !IsValidDigest(tc.got) {
				t.Fatalf("%s returned invalid digest %q", tc.name, tc.got)
			}
		})
	}
}

// TestInvariantsPureNoInputMutation verifies pure core entry points never
// mutate caller-owned input slices.
func TestInvariantsPureNoInputMutation(t *testing.T) {
	t.Parallel()

	members := []DriveMember{{ID: "u-2", Role: RoleViewer}, {ID: "u-1", Role: RoleAdmin}}
	groups := []DriveGroup{{ID: "g-2", Role: RoleEditor}, {ID: "g-1", Role: RoleViewer}}
	membersOrig := slices.Clone(members)
	groupsOrig := slices.Clone(groups)
	_ = AccessPolicyDigest("d-1", members, groups)
	if !slices.Equal(members, membersOrig) || !slices.Equal(groups, groupsOrig) {
		t.Fatal("AccessPolicyDigest mutated caller slices")
	}

	conns := []NFSConnection{
		{
			Client: "192.0.2.20",
			SharedDrives: []NFSSharedDrive{
				{ID: "d-2", Permission: PermissionRO},
				{ID: "d-1", Permission: PermissionRW},
			},
		},
		{
			Client: "192.0.2.10",
			SharedDrives: []NFSSharedDrive{
				{ID: "d-1", Permission: PermissionRW},
			},
		},
	}
	_ = NFSDigest(NFSSettings{Connections: conns})
	if conns[0].Client != "192.0.2.20" || conns[0].SharedDrives[0].ID != "d-2" {
		t.Fatal("NFSDigest mutated caller connections or shared drives slice")
	}

	drives := []Drive{
		{ID: "d-2", Name: "B", Type: "shared", NFSIsolated: ptr(false)},
		{ID: "d-1", Name: "A", Type: "shared", NFSIsolated: ptr(true)},
	}
	declared := []DeclaredClient{
		{Client: "192.0.2.20", SharedDrives: map[string]string{"d-2": PermissionRO}},
		{Client: "192.0.2.10", SharedDrives: map[string]string{"d-1": PermissionRW}},
	}
	if _, err := PlanNFS(NFSSettings{Connections: conns}, drives, declared); err != nil {
		t.Fatalf("PlanNFS unexpected error: %v", err)
	}
	if conns[0].Client != "192.0.2.20" || drives[0].ID != "d-2" || declared[0].Client != "192.0.2.20" {
		t.Fatal("PlanNFS mutated caller slices")
	}

	unverifiable := []string{"channel_b", "channel_a"}
	unverifiableOrig := slices.Clone(unverifiable)
	_ = AnalyzeAccess(AccessInputs{
		Drive: Drive{
			ID:      "d-1",
			Name:    "Media",
			Members: members,
			Groups:  groups,
		},
		UnverifiableChannels: unverifiable,
	})
	if !slices.Equal(members, membersOrig) || !slices.Equal(groups, groupsOrig) || !slices.Equal(unverifiable, unverifiableOrig) {
		t.Fatal("AnalyzeAccess mutated caller slices")
	}
}

// TestInvariantsSnapshotThreePredicatesDistinct locks the intentional semantic
// separation between SnapshotAdoptionMatches, SnapshotConverged, and
// SnapshotPolicyDigest when Schedule.Enable is false.
func TestInvariantsSnapshotThreePredicatesDistinct(t *testing.T) {
	t.Parallel()

	pausedA := SnapshotPolicy{
		Enabled:      true,
		MaxSnapshots: 16,
		Schedule: SnapshotSchedule{
			Enable:       false,
			Weekdays:     "*",
			FirstRunTime: "00:00",
			LastRunTime:  "23:59",
			Interval:     0,
		},
	}
	pausedB := SnapshotPolicy{
		Enabled:      true,
		MaxSnapshots: 16,
		Schedule: SnapshotSchedule{
			Enable:       false,
			Weekdays:     "0,6",
			Monthdays:    "1",
			FirstRunTime: "03:00",
			LastRunTime:  "04:00",
			Interval:     30,
		},
	}

	if SnapshotAdoptionMatches(pausedA, pausedB) {
		t.Fatal("SnapshotAdoptionMatches must compare full schedule even when paused")
	}
	if !SnapshotConverged(pausedA, pausedB) {
		t.Fatal("SnapshotConverged must ignore inactive schedule window fields when paused")
	}
	if SnapshotPolicyDigest("d-1", pausedA) == SnapshotPolicyDigest("d-1", pausedB) {
		t.Fatal("SnapshotPolicyDigest must hash the full schedule even when paused")
	}
}

// TestInvariantsRAIDConfiguredVsActiveNonConflation verifies ConfiguredRAIDLevel
// and ActiveRAIDLevel never conflate target configLevel/preferLevel with the
// actual running currentLevel.
func TestInvariantsRAIDConfiguredVsActiveNonConflation(t *testing.T) {
	t.Parallel()

	migrating := StoragePool{
		ID:                "pool-1",
		PreferLevel:       "raid5",
		ActiveRAIDGroupID: "rg-1",
		RAIDGroups: []RAIDGroup{
			{ID: "rg-1", ConfigLevel: "raid6", CurrentLevel: "raid1"},
		},
	}
	if got := migrating.ConfiguredRAIDLevel(); got != "raid6" {
		t.Fatalf("ConfiguredRAIDLevel = %q, want raid6", got)
	}
	if got := migrating.ActiveRAIDLevel(); got != "raid1" {
		t.Fatalf("ActiveRAIDLevel = %q, want raid1", got)
	}

	emptyActive := StoragePool{
		ID:                "pool-2",
		PreferLevel:       "raid5",
		ActiveRAIDGroupID: "rg-2",
		RAIDGroups: []RAIDGroup{
			{ID: "rg-2", ConfigLevel: "raid5", CurrentLevel: ""},
		},
	}
	if got := emptyActive.ConfiguredRAIDLevel(); got != "raid5" {
		t.Fatalf("ConfiguredRAIDLevel = %q, want raid5", got)
	}
	if got := emptyActive.ActiveRAIDLevel(); got != "" {
		t.Fatalf("ActiveRAIDLevel must never fall back to configLevel/preferLevel, got %q", got)
	}
}
