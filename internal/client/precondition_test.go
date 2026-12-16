package client

import (
	"strings"
	"testing"
)

func TestDriveDigestDeterminismAndSensitivity(t *testing.T) {
	base := Drive{
		ID:               "d-1",
		Name:             "Media",
		Type:             "shared",
		Status:           "active",
		Quota:            -1,
		NFSIsolated:      ptr(false),
		Protections:      Protections{EncryptionStatus: "unencrypted", SnapshotEnabled: ptr(true)},
		StoragePoolID:    "pool-1",
		DataSync:         "standard",
		RecordSize:       "128K",
		CompressionLevel: "lz4",
		Deduplication:    "off",
	}
	d1 := DriveDigest(base)
	d2 := DriveDigest(base)
	if d1 != d2 || !strings.HasPrefix(d1, "sha256:") || len(d1) != len("sha256:")+64 {
		t.Fatalf("unexpected DriveDigest: %q vs %q", d1, d2)
	}

	// Mutating any tracked field changes the digest.
	renamed := base
	renamed.Name = "Media2"
	if DriveDigest(renamed) == d1 {
		t.Fatal("expected Name change to change DriveDigest")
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

	snapOff := base
	snapOff.Protections.SnapshotEnabled = ptr(false)
	if DriveDigest(snapOff) == d1 {
		t.Fatal("expected Protections change to change DriveDigest")
	}

	snapNil := base
	snapNil.Protections.SnapshotEnabled = nil
	if DriveDigest(snapNil) == DriveDigest(snapOff) {
		t.Fatal("expected SnapshotEnabled nil vs false to yield different digests")
	}
}

func TestNFSDigestOrderIndependenceAndTotalOrdering(t *testing.T) {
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
