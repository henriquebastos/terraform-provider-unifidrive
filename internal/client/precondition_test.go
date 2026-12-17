package client

import (
	"strings"
	"testing"
)

func TestDriveDigestDeterminismAndSensitivity(t *testing.T) {
	t.Parallel()
	base := Drive{
		ID:                  "d-1",
		Name:                "Media",
		Type:                "shared",
		Status:              "active",
		Quota:               -1,
		Usage:               65536,
		NFSIsolated:         ptr(false),
		Protections:         Protections{EncryptionStatus: "unencrypted", SnapshotEnabled: ptr(true)},
		StoragePoolID:       "pool-1",
		DataSync:            "standard",
		RecordSize:          "128K",
		CompressionLevel:    "lz4",
		Deduplication:       "off",
		SambaRecycleEnabled: ptr(false),
		Security:            SecurityNone,
		Members:             []DriveMember{{ID: "u-1", Role: RoleEditor}},
		Groups:              []DriveGroup{{ID: "g-1", Role: RoleViewer}},
		Snapshot:            &DriveSnapshotSummary{MaxCount: 16, TotalCount: 2},
	}
	d1 := DriveDigest(base)
	d2 := DriveDigest(base)
	if d1 != d2 || !strings.HasPrefix(d1, "sha256:") || len(d1) != len("sha256:")+64 {
		t.Fatalf("unexpected DriveDigest: %q vs %q", d1, d2)
	}

	// Mutating any tracked drive-local field changes the digest.
	renamed := base
	renamed.Name = "Media2"
	if DriveDigest(renamed) == d1 {
		t.Fatal("expected Name change to change DriveDigest")
	}

	quotaChanged := base
	quotaChanged.Quota = 1000
	if DriveDigest(quotaChanged) == d1 {
		t.Fatal("expected Quota change to change DriveDigest")
	}

	nilIso := base
	nilIso.NFSIsolated = nil
	if DriveDigest(nilIso) == d1 {
		t.Fatal("expected NFSIsolated nil vs false to yield different digests")
	}

	trueIso := base
	trueIso.NFSIsolated = ptr(true)
	if DriveDigest(trueIso) == d1 {
		t.Fatal("expected NFSIsolated true vs false to yield different digests")
	}

	recycleOn := base
	recycleOn.SambaRecycleEnabled = ptr(true)
	if DriveDigest(recycleOn) == d1 {
		t.Fatal("expected SambaRecycleEnabled change to change DriveDigest")
	}

	encrypted := base
	encrypted.Security = SecurityEncryption
	encrypted.Protections.EncryptionStatus = "encrypted"
	if DriveDigest(encrypted) == d1 {
		t.Fatal("expected Security/EncryptionStatus change to change DriveDigest")
	}

	// Orthogonal-resource and volatile fields MUST NOT change DriveDigest so
	// concurrent shared_drive + access_grant + snapshot_policy applies never
	// self-sabotage.
	orthogonal := base
	orthogonal.Members = []DriveMember{{ID: "u-2", Role: RoleAdmin}}
	orthogonal.Groups = []DriveGroup{{ID: "g-2", Role: RoleEditor}}
	orthogonal.Snapshot = &DriveSnapshotSummary{MaxCount: 64, TotalCount: 10}
	orthogonal.Protections.SnapshotEnabled = ptr(false)
	orthogonal.Protections.RemoteBackupEnabled = ptr(true)
	orthogonal.Usage = 999_999_999
	orthogonal.MemberCount = 99
	orthogonal.ACL = &DriveACLInfo{State: "rbac", Status: "idle"}
	if DriveDigest(orthogonal) != d1 {
		t.Fatal("expected Members, Groups, Snapshot, SnapshotEnabled, and Usage changes NOT to alter DriveDigest")
	}

	// Consistency between GET /v1/drives (Security == "", protections.encryptionStatus)
	// and GET /v1/shared (Security == "none", top-level encryptionStatus).
	fromV1Drives := base
	fromV1Drives.Security = ""
	fromV1Drives.EncryptionStatus = ""
	fromV1Shared := base
	fromV1Shared.Security = SecurityNone
	fromV1Shared.EncryptionStatus = "unencrypted"
	fromV1Shared.Protections = Protections{}
	if DriveDigest(fromV1Drives) != DriveDigest(fromV1Shared) {
		t.Fatalf("expected identical DriveDigest across /v1/drives and /v1/shared views: %s vs %s", DriveDigest(fromV1Drives), DriveDigest(fromV1Shared))
	}
}

func TestAccessPolicyAndGrantDigests(t *testing.T) {
	t.Parallel()
	a := AccessPolicyDigest("d-1",
		[]DriveMember{{ID: "u-2", Role: RoleViewer}, {ID: "u-1", Role: RoleEditor}},
		[]DriveGroup{{ID: "g-2", Role: RoleViewer}, {ID: "g-1", Role: RoleAdmin}},
	)
	b := AccessPolicyDigest("d-1",
		[]DriveMember{{ID: "u-1", Role: RoleEditor}, {ID: "u-2", Role: RoleViewer}},
		[]DriveGroup{{ID: "g-1", Role: RoleAdmin}, {ID: "g-2", Role: RoleViewer}},
	)
	if a != b || !strings.HasPrefix(a, "sha256:") {
		t.Fatalf("expected order-independent AccessPolicyDigest: %q vs %q", a, b)
	}
	if AccessPolicyDigest("d-1", nil, nil) != AccessPolicyDigest("d-1", []DriveMember{}, []DriveGroup{}) {
		t.Fatal("expected nil and empty slices to canonicalize identically in AccessPolicyDigest")
	}
	changed := AccessPolicyDigest("d-1",
		[]DriveMember{{ID: "u-1", Role: RoleAdmin}, {ID: "u-2", Role: RoleViewer}},
		[]DriveGroup{{ID: "g-1", Role: RoleAdmin}, {ID: "g-2", Role: RoleViewer}},
	)
	if changed == a {
		t.Fatal("expected role change to alter AccessPolicyDigest")
	}

	gAbsent1 := AccessGrantDigest("d-1", PrincipalTypeUser, "u-1", false, "")
	gAbsent2 := AccessGrantDigest("d-1", PrincipalTypeUser, "u-1", false, RoleEditor)
	if gAbsent1 != gAbsent2 {
		t.Fatal("expected absent AccessGrantDigest to canonicalize role to empty")
	}
	gPresent := AccessGrantDigest("d-1", PrincipalTypeUser, "u-1", true, RoleEditor)
	if gPresent == gAbsent1 {
		t.Fatal("expected present vs absent AccessGrantDigest to differ")
	}
	if AccessGrantDigest("d-1", PrincipalTypeUser, "u-1", true, RoleAdmin) == gPresent {
		t.Fatal("expected role change to alter AccessGrantDigest")
	}
}

func TestSnapshotPolicyDigest(t *testing.T) {
	t.Parallel()
	p1 := SnapshotPolicy{
		Enabled:      true,
		MaxSnapshots: 16,
		Schedule: SnapshotSchedule{
			Enable:       true,
			Weekdays:     "*",
			FirstRunTime: "02:00",
			LastRunTime:  "02:00",
			Interval:     0,
		},
	}
	d1 := SnapshotPolicyDigest("d-1", p1)
	if d1 != SnapshotPolicyDigest("d-1", p1) || !strings.HasPrefix(d1, "sha256:") {
		t.Fatalf("unexpected SnapshotPolicyDigest: %q", d1)
	}
	p2 := p1
	p2.MaxSnapshots = 32
	if SnapshotPolicyDigest("d-1", p2) == d1 {
		t.Fatal("expected MaxSnapshots change to alter SnapshotPolicyDigest")
	}
	p3 := p1
	p3.Schedule.Enable = false
	if SnapshotPolicyDigest("d-1", p3) == d1 {
		t.Fatal("expected Schedule.Enable change to alter SnapshotPolicyDigest")
	}
}

func TestNFSDigestOrderIndependenceAndTotalOrdering(t *testing.T) {
	t.Parallel()
	a := NFSSettings{Connections: []NFSConnection{
		{
			Client: "192.0.2.20",
			Async:  false,
			SharedDrives: []NFSSharedDrive{
				{ID: "d-b", Permission: "ro", Name: "NameB", Status: "active"},
				{ID: "d-a", Permission: "rw", Name: "NameA", Status: "active"},
			},
		},
		{
			Client:       "192.0.2.10",
			Async:        true,
			SharedDrives: []NFSSharedDrive{{ID: "d-c", Permission: "rw"}},
		},
	}}
	// Reordered connections, reordered shares, casing/whitespace, omitted read-only Name/Status.
	b := NFSSettings{Connections: []NFSConnection{
		{
			Client:       " 192.0.2.10 ",
			Async:        true,
			SharedDrives: []NFSSharedDrive{{ID: "d-c", Permission: "rw"}},
		},
		{
			Client: "192.0.2.20",
			Async:  false,
			SharedDrives: []NFSSharedDrive{
				{ID: "d-a", Permission: "rw"},
				{ID: "d-b", Permission: "ro"},
			},
		},
	}}

	da, db := NFSDigest(a), NFSDigest(b)
	if da != db {
		t.Fatalf("expected identical NFSDigest regardless of order/read-only fields: %q vs %q", da, db)
	}

	// Total ordering tie-breaker when (Client, Async) are equal.
	dup1 := NFSSettings{Connections: []NFSConnection{
		{Client: "192.0.2.10", Async: false, SharedDrives: []NFSSharedDrive{{ID: "d-a", Permission: "rw"}}},
		{Client: "192.0.2.10", Async: false, SharedDrives: []NFSSharedDrive{{ID: "d-b", Permission: "ro"}}},
	}}
	dup2 := NFSSettings{Connections: []NFSConnection{
		{Client: "192.0.2.10", Async: false, SharedDrives: []NFSSharedDrive{{ID: "d-b", Permission: "ro"}}},
		{Client: "192.0.2.10", Async: false, SharedDrives: []NFSSharedDrive{{ID: "d-a", Permission: "rw"}}},
	}}
	if NFSDigest(dup1) != NFSDigest(dup2) {
		t.Fatal("expected NFSDigest to break (Client, Async) ties deterministically using SharedDrives")
	}

	// Nil vs empty Connections canonicalize identically.
	if NFSDigest(NFSSettings{}) != NFSDigest(NFSSettings{Connections: []NFSConnection{}}) {
		t.Fatal("expected empty and nil Connections to have the same NFSDigest")
	}

	// Changing a permission changes the digest.
	c := b
	c.Connections = append([]NFSConnection(nil), b.Connections...)
	c.Connections[0].SharedDrives = []NFSSharedDrive{{ID: "d-c", Permission: "ro"}}
	if NFSDigest(c) == da {
		t.Fatal("expected permission change to change NFSDigest")
	}
}
