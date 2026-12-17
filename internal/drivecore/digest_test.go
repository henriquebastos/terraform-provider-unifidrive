package drivecore

import "testing"

func ptr[T any](v T) *T { return &v }

// TestDigestFixedVectors5aead31 verifies all 13 exact SHA-256 hex digest
// vectors captured at baseline commit 5aead31 across all 5 digest functions.
func TestDigestFixedVectors5aead31(t *testing.T) {
	t.Parallel()

	driveFull := Drive{
		ID:                  "drive-001",
		Name:                "Media",
		Type:                "shared",
		Status:              "active",
		StoragePoolID:       "pool-1",
		Quota:               100_000_000_000,
		Usage:               42_000,
		NFSIsolated:         ptr(false),
		EncryptionStatus:    "",
		Protections:         Protections{EncryptionStatus: "unencrypted", SnapshotEnabled: ptr(true)},
		SambaRecycleEnabled: ptr(true),
		Security:            "",
		DataSync:            "standard",
		RecordSize:          "128K",
		CompressionLevel:    "lz4",
		Deduplication:       "off",
		Members:             []DriveMember{{ID: "u-1", Role: "admin"}},
		Groups:              []DriveGroup{{ID: "g-1", Role: "viewer"}},
		Snapshot:            &DriveSnapshotSummary{MaxCount: 16, TotalCount: 3},
	}
	driveMinimal := Drive{
		ID:     "drive-002",
		Name:   "Archive",
		Type:   "shared",
		Status: "active",
		Quota:  -1,
	}
	driveEncrypted := Drive{
		ID:                  "drive-003",
		Name:                "Vault",
		Type:                "shared",
		Status:              "active",
		StoragePoolID:       "pool-2",
		Quota:               500_000_000_000,
		NFSIsolated:         ptr(true),
		EncryptionStatus:    "encrypted",
		SambaRecycleEnabled: ptr(false),
		Security:            SecurityEncryption,
	}

	snapActive := SnapshotPolicy{
		Enabled:      true,
		MaxSnapshots: 32,
		Schedule: SnapshotSchedule{
			Enable:       true,
			Weekdays:     "1,3,5",
			Monthdays:    "",
			FirstRunTime: "01:00",
			LastRunTime:  "23:00",
			Interval:     60,
		},
	}
	snapInactiveA := SnapshotPolicy{
		Enabled:      true,
		MaxSnapshots: 16,
		Schedule: SnapshotSchedule{
			Enable:       false,
			Weekdays:     "*",
			Monthdays:    "",
			FirstRunTime: "00:00",
			LastRunTime:  "23:59",
			Interval:     0,
		},
	}
	snapInactiveB := SnapshotPolicy{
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

	nfsMulti := NFSSettings{
		Connections: []NFSConnection{
			{
				Client: " 192.0.2.20 ",
				Async:  false,
				SharedDrives: []NFSSharedDrive{
					{ID: "d-2", Permission: "ro", NoRootSquash: true, Name: "IgnoredName", Status: "active"},
					{ID: "d-1", Permission: "rw", NoRootSquash: false},
				},
			},
			{
				Client: "192.0.2.10",
				Async:  true,
				SharedDrives: []NFSSharedDrive{
					{ID: "d-3", Permission: "rw", NoRootSquash: false},
				},
			},
		},
	}

	cases := []struct {
		name string
		got  string
		want string
	}{
		{
			name: "DriveDigest/full",
			got:  DriveDigest(driveFull),
			want: "sha256:5cf8b34039ac91fcc85c8852dd77a91bdfe8c7579c5fefbe4d70841f9ef4dad5",
		},
		{
			name: "DriveDigest/minimal_nil_ptrs",
			got:  DriveDigest(driveMinimal),
			want: "sha256:f86bdefefed1411ea0d49ca452c2b7b724d22858c527ac06e9ed18865ae7de28",
		},
		{
			name: "DriveDigest/encrypted",
			got:  DriveDigest(driveEncrypted),
			want: "sha256:0d878e5c7b0fe8816e2ccd4975185c8efdb4578b838854cbb687458c7322233b",
		},
		{
			name: "AccessPolicyDigest/populated",
			got: AccessPolicyDigest("drive-001",
				[]DriveMember{{ID: "u-2", Role: "viewer"}, {ID: "u-1", Role: "editor"}},
				[]DriveGroup{{ID: "g-2", Role: "viewer"}, {ID: "g-1", Role: "admin"}},
			),
			want: "sha256:e4c96e47e60084c25e1196fabf221c1686fa2946cc5ed740125eb1795fb2cfce",
		},
		{
			name: "AccessPolicyDigest/empty",
			got:  AccessPolicyDigest("drive-001", nil, nil),
			want: "sha256:131683229cc82e5d4066fe4b423316190b36bd3964be0cbef6f095d5746b6a52",
		},
		{
			name: "AccessGrantDigest/present_user",
			got:  AccessGrantDigest("drive-001", "user", "u-1", true, "editor"),
			want: "sha256:fe04415f61d9b80dc24b5170b2c2809093c239214836138426c8f404475a7b3e",
		},
		{
			name: "AccessGrantDigest/present_group",
			got:  AccessGrantDigest("drive-001", "group", "g-1", true, "admin"),
			want: "sha256:034dd3c8587ecd4f970a644b8623a4ad1cb9b56a1b5f02737e68d027147befa9",
		},
		{
			name: "AccessGrantDigest/absent_canonicalizes_role",
			got:  AccessGrantDigest("drive-001", "user", "u-1", false, "editor"),
			want: "sha256:a2f3fe8a712e1ccb4404996677338223f0960476abe8cf778cd03c95ac627653",
		},
		{
			name: "SnapshotPolicyDigest/active",
			got:  SnapshotPolicyDigest("drive-001", snapActive),
			want: "sha256:eea2f7400cced598f4431edb633905f3ac12cf178e303cbe297f82d0449e0a2d",
		},
		{
			name: "SnapshotPolicyDigest/inactive_a",
			got:  SnapshotPolicyDigest("drive-001", snapInactiveA),
			want: "sha256:9a4ea7aa2f96cc722c1b4ae49a52d2eedb3cabe9d7d159d4f8f86da3268647ee",
		},
		{
			name: "SnapshotPolicyDigest/inactive_b",
			got:  SnapshotPolicyDigest("drive-001", snapInactiveB),
			want: "sha256:6ae313a61cdb131075158e58bc6cba5c65cccc8116601a526292041175a95899",
		},
		{
			name: "NFSDigest/multi_connection",
			got:  NFSDigest(nfsMulti),
			want: "sha256:47fe9fff4d5dec5c4bd0a94c540fa348c8b52fd4bbd0dbc0025b1c18c80e0804",
		},
		{
			name: "NFSDigest/empty",
			got:  NFSDigest(NFSSettings{}),
			want: "sha256:bbdcd6b32401259c4e60d24b74c477a9c76d1010ba6fc707d1656ac59ea114a7",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if tc.got != tc.want {
				t.Fatalf("%s:\n got: %q\nwant: %q", tc.name, tc.got, tc.want)
			}
			if !IsValidDigest(tc.got) {
				t.Fatalf("expected IsValidDigest(%q) = true", tc.got)
			}
		})
	}
}

func TestIsValidDigest(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in   string
		want bool
	}{
		{"sha256:5cf8b34039ac91fcc85c8852dd77a91bdfe8c7579c5fefbe4d70841f9ef4dad5", true},
		{"", false},
		{"md5:5cf8b34039ac91fcc85c8852dd77a91bdfe8c7579c5fefbe4d70841f9ef4dad5", false},
		{"sha256:5cf8b340", false},
		{"sha256:5CF8B34039AC91FCC85C8852DD77A91BDFE8C7579C5FEFBE4D70841F9EF4DAD5", false},
		{"sha256:5cf8b34039ac91fcc85c8852dd77a91bdfe8c7579c5fefbe4d70841f9ef4dadg", false},
	}
	for _, tc := range cases {
		if got := IsValidDigest(tc.in); got != tc.want {
			t.Errorf("IsValidDigest(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
