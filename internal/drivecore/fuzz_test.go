package drivecore

import (
	"slices"
	"strings"
	"testing"
	"unicode"
)

func FuzzDigestAccessPolicy(f *testing.F) {
	f.Add("drive-1", []byte{2, 2, 'u', '1', 0, 'v', 'i', 'e', 'w', 'e', 'r', 0, 'u', '2', 0, 'e', 'd', 'i', 't', 'o', 'r', 0})
	f.Add("drive-2", []byte{})
	f.Add("", []byte{3, 1, 'a', 0, 'b', 0, 'c', 0, 'd', 0})

	f.Fuzz(func(t *testing.T, driveID string, data []byte) {
		tokens := strings.Split(string(data), "\x00")
		var members []DriveMember
		var groups []DriveGroup
		for i := 0; i+1 < len(tokens) && len(members)+len(groups) < 16; i += 2 {
			if (i/2)%2 == 0 {
				members = append(members, DriveMember{ID: tokens[i], Role: tokens[i+1]})
			} else {
				groups = append(groups, DriveGroup{ID: tokens[i], Role: tokens[i+1]})
			}
		}

		origMembers := slices.Clone(members)
		origGroups := slices.Clone(groups)

		d1 := AccessPolicyDigest(driveID, members, groups)
		if !IsValidDigest(d1) {
			t.Fatalf("AccessPolicyDigest returned invalid digest %q", d1)
		}
		if !slices.Equal(members, origMembers) {
			t.Fatalf("AccessPolicyDigest mutated input members slice")
		}
		if !slices.Equal(groups, origGroups) {
			t.Fatalf("AccessPolicyDigest mutated input groups slice")
		}

		// Reversed order must yield identical digest.
		revMembers := slices.Clone(members)
		slices.Reverse(revMembers)
		revGroups := slices.Clone(groups)
		slices.Reverse(revGroups)
		if dRev := AccessPolicyDigest(driveID, revMembers, revGroups); dRev != d1 {
			t.Fatalf("AccessPolicyDigest not reverse-invariant: %q != %q", dRev, d1)
		}

		// Rotated order must yield identical digest.
		rotMembers := rotateSlice(members)
		rotGroups := rotateSlice(groups)
		if dRot := AccessPolicyDigest(driveID, rotMembers, rotGroups); dRot != d1 {
			t.Fatalf("AccessPolicyDigest not rotation-invariant: %q != %q", dRot, d1)
		}
	})
}

func FuzzDigestNFS(f *testing.F) {
	f.Add([]byte("192.0.2.10\x00d-1\x00rw\x001\x00192.0.2.20\x00d-2\x00ro\x000"))
	f.Add([]byte{})
	f.Add([]byte("clientA\x00d-2\x00ro\x000\x00d-1\x00rw\x001"))

	f.Fuzz(func(t *testing.T, data []byte) {
		tokens := strings.Split(string(data), "\x00")
		var conns []NFSConnection
		for i := 0; i < len(tokens) && len(conns) < 8; {
			client := tokens[i]
			i++
			async := len(client)%2 == 1
			var shares []NFSSharedDrive
			for j := 0; j < 3 && i+1 < len(tokens); j++ {
				id := tokens[i]
				perm := tokens[i+1]
				i += 2
				noRoot := len(id)%2 == 1
				shares = append(shares, NFSSharedDrive{
					ID:           id,
					Permission:   perm,
					NoRootSquash: noRoot,
					Name:         "volatile-" + id,
					Status:       "active",
				})
			}
			conns = append(conns, NFSConnection{
				Client:       client,
				Async:        async,
				SharedDrives: shares,
			})
		}

		settings := NFSSettings{Connections: conns}
		d1 := NFSDigest(settings)
		if !IsValidDigest(d1) {
			t.Fatalf("NFSDigest returned invalid digest %q", d1)
		}

		// Reverse both connections and each connection's shared drives, and
		// mutate volatile/whitespace fields that must be ignored.
		permConns := make([]NFSConnection, len(conns))
		for i, c := range conns {
			shares := slices.Clone(c.SharedDrives)
			slices.Reverse(shares)
			for j := range shares {
				shares[j].Name = "different-volatile-name"
				shares[j].Status = "deactivated"
			}
			permConns[len(conns)-1-i] = NFSConnection{
				Client:       "  " + c.Client + "\t",
				Async:        c.Async,
				SharedDrives: shares,
			}
		}

		if d2 := NFSDigest(NFSSettings{Connections: permConns}); d2 != d1 {
			t.Fatalf("NFSDigest not permutation-invariant: %q != %q", d2, d1)
		}

		rotConns := rotateSlice(conns)
		for i := range rotConns {
			rotConns[i].SharedDrives = rotateSlice(rotConns[i].SharedDrives)
		}
		if d3 := NFSDigest(NFSSettings{Connections: rotConns}); d3 != d1 {
			t.Fatalf("NFSDigest not rotation-invariant: %q != %q", d3, d1)
		}
	})
}

func FuzzValidateSharedDriveName(f *testing.F) {
	seeds := []string{
		"",
		"   ",
		"Media",
		"valid_share.1",
		".hidden",
		"a..b",
		"..",
		"root",
		"ROOT",
		"unifi-drive",
		"has space",
		"has\ttab",
		"has\nnewline",
		"has\x00null",
		"bad/slash",
		strings.Repeat("a", 63),
		strings.Repeat("a", 64),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, name string) {
		err := ValidateSharedDriveName(name)
		if err != nil {
			return
		}
		if strings.TrimSpace(name) == "" {
			t.Fatalf("accepted empty/blank name %q", name)
		}
		if strings.HasPrefix(name, ".") {
			t.Fatalf("accepted leading-dot name %q", name)
		}
		if strings.Contains(name, "..") {
			t.Fatalf("accepted '..' name %q", name)
		}
		if len(name) > maxNameLen {
			t.Fatalf("accepted >%d byte name (%d bytes): %q", maxNameLen, len(name), name)
		}
		if strings.IndexFunc(name, unicode.IsSpace) >= 0 {
			t.Fatalf("accepted whitespace in name %q", name)
		}
		if strings.IndexFunc(name, unicode.IsControl) >= 0 {
			t.Fatalf("accepted control character in name %q", name)
		}
		if strings.ContainsAny(name, forbiddenChars) {
			t.Fatalf("accepted forbidden character in name %q", name)
		}
		if reservedNames[strings.ToLower(name)] {
			t.Fatalf("accepted reserved system name %q", name)
		}
	})
}

func FuzzValidateSnapshotPolicy(f *testing.F) {
	f.Add(true, 16, true, "1,3,5", "", "01:00", "23:00", 60)
	f.Add(true, 1, false, "", "", "", "", 0)
	f.Add(true, 256, true, "*", "*", "00:00", "23:59", 720)
	f.Add(false, 16, false, "", "", "", "", 0)
	f.Add(true, 0, false, "", "", "", "", 0)
	f.Add(true, 257, false, "", "", "", "", 0)
	f.Add(true, 16, true, "1", "", "01:00", "23:00", -1)
	f.Add(true, 16, true, "1", "", "01:00", "23:00", 721)
	f.Add(true, 16, true, "0,6", "1,15", "22:00", "02:00", 30)

	f.Fuzz(func(t *testing.T, enabled bool, maxSnapshots int, schedEnable bool, weekdays, monthdays, firstRun, lastRun string, interval int) {
		policy := SnapshotPolicy{
			Enabled:      enabled,
			MaxSnapshots: maxSnapshots,
			Schedule: SnapshotSchedule{
				Enable:       schedEnable,
				Weekdays:     weekdays,
				Monthdays:    monthdays,
				FirstRunTime: firstRun,
				LastRunTime:  lastRun,
				Interval:     interval,
			},
		}

		err := ValidateSnapshotPolicy(policy)
		if !enabled && err == nil {
			t.Fatalf("accepted disabled snapshot policy: %+v", policy)
		}
		if (maxSnapshots < MinMaxSnapshotsShared || maxSnapshots > MaxSnapshotsShared) && err == nil {
			t.Fatalf("accepted out-of-range MaxSnapshots=%d: %+v", maxSnapshots, policy)
		}
		if (interval < 0 || interval > MaxSnapshotIntervalMinutes) && err == nil {
			t.Fatalf("accepted out-of-range Interval=%d: %+v", interval, policy)
		}
		if schedEnable && (firstRun == "" || (weekdays == "" && monthdays == "")) && err == nil {
			t.Fatalf("accepted enabled schedule missing required window/days: %+v", policy)
		}
	})
}

func rotateSlice[T any](in []T) []T {
	if len(in) <= 1 {
		return slices.Clone(in)
	}
	out := make([]T, len(in))
	copy(out, in[1:])
	out[len(in)-1] = in[0]
	return out
}
