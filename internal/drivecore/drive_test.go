package drivecore

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDriveUnmarshalJSONKnownFlags(t *testing.T) {
	t.Parallel()

	t.Run("explicit_zero_and_empty_slices", func(t *testing.T) {
		t.Parallel()
		var d Drive
		raw := `{"id":"d1","name":"Media","usage":0,"memberCount":0,"members":[],"groups":[]}`
		if err := json.Unmarshal([]byte(raw), &d); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if !d.UsageKnown || d.Usage != 0 {
			t.Fatalf("expected UsageKnown=true Usage=0, got %v %d", d.UsageKnown, d.Usage)
		}
		if !d.MemberCountKnown || d.MemberCount != 0 {
			t.Fatalf("expected MemberCountKnown=true, got %v %d", d.MemberCountKnown, d.MemberCount)
		}
		if !d.MembersKnown || len(d.Members) != 0 {
			t.Fatalf("expected MembersKnown=true empty, got %v %v", d.MembersKnown, d.Members)
		}
		if !d.GroupsKnown || len(d.Groups) != 0 {
			t.Fatalf("expected GroupsKnown=true empty, got %v %v", d.GroupsKnown, d.Groups)
		}
	})

	t.Run("omitted_and_null_fields", func(t *testing.T) {
		t.Parallel()
		var d Drive
		raw := `{"id":"d2","name":"Archive","usage":null,"members":null}`
		if err := json.Unmarshal([]byte(raw), &d); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if d.UsageKnown || d.MemberCountKnown || d.MembersKnown || d.GroupsKnown {
			t.Fatalf("expected all *Known flags false, got %+v", d)
		}
	})
}

func TestDriveNameValidationAndBlacklist(t *testing.T) {
	t.Parallel()

	for _, ok := range []string{"Media", "team_01.data", "a", strings.Repeat("a", 63)} {
		if err := ValidateSharedDriveName(ok); err != nil {
			t.Errorf("ValidateSharedDriveName(%q) unexpected error: %v", ok, err)
		}
	}

	badCases := []struct {
		name   string
		reason ViolationReason
	}{
		{"", ReasonInvalidName},
		{"   ", ReasonInvalidName},
		{".hidden", ReasonInvalidName},
		{"a..b", ReasonInvalidName},
		{strings.Repeat("a", 64), ReasonInvalidName},
		{"my drive", ReasonInvalidName},
		{"bad\nname", ReasonInvalidName},
		{"bad-hyphen", ReasonInvalidName},
		{"Root", ReasonReservedName},
		{"homes", ReasonReservedName},
	}
	for _, tc := range badCases {
		err := ValidateSharedDriveName(tc.name)
		if !IsViolation(err, tc.reason) {
			t.Errorf("ValidateSharedDriveName(%q) = %v, want reason %q", tc.name, err, tc.reason)
		}
	}

	if !IsSafeRenamePathSegment("My Docs") {
		t.Error("expected spaces to be allowed in existing drive rename segment")
	}
	for _, unsafe := range []string{"", ".", "..", "a/b", `a\b`, "a\x00b"} {
		if IsSafeRenamePathSegment(unsafe) {
			t.Errorf("expected IsSafeRenamePathSegment(%q) = false", unsafe)
		}
	}

	if !IsBlacklistedName([]string{"TimeMachine", "root"}, "timemachine") {
		t.Error("expected case-insensitive blacklist match")
	}
	if IsBlacklistedName([]string{"TimeMachine"}, "Media") {
		t.Error("unexpected blacklist match")
	}
}

func TestQuotaValidationAndUsageGuard(t *testing.T) {
	t.Parallel()

	if err := ValidateQuotaGB(-1); err != nil {
		t.Fatalf("unlimited quota rejected: %v", err)
	}
	if err := ValidateQuotaGB(100); err != nil {
		t.Fatalf("valid finite quota rejected: %v", err)
	}
	for _, bad := range []int64{0, -2, MaxQuotaGB + 1} {
		if err := ValidateQuotaGB(bad); !IsViolation(err, ReasonInvalidQuota) {
			t.Fatalf("ValidateQuotaGB(%d) = %v, want ReasonInvalidQuota", bad, err)
		}
	}

	unknownUsage := Drive{ID: "d-1", Name: "Media", Quota: -1, UsageKnown: false}
	if err := CheckQuotaAgainstUsage(unknownUsage, 50, false); !IsViolation(err, ReasonUsageUnknown) {
		t.Fatalf("expected ReasonUsageUnknown, got %v", err)
	}
	if err := CheckQuotaAgainstUsage(unknownUsage, 50, true); err != nil {
		t.Fatalf("allowBelowUsage=true should bypass unknown usage: %v", err)
	}

	used80GB := Drive{ID: "d-1", Name: "Media", Quota: 100, Usage: 80 * SIBytesPerGB, UsageKnown: true}
	if err := CheckQuotaAgainstUsage(used80GB, 60, false); !IsViolation(err, ReasonQuotaBelowUsage) {
		t.Fatalf("expected ReasonQuotaBelowUsage, got %v", err)
	}
	if err := CheckQuotaAgainstUsage(used80GB, 60, true); err != nil {
		t.Fatalf("allowBelowUsage=true should allow shrinking below usage: %v", err)
	}
	if err := CheckQuotaAgainstUsage(used80GB, 80, false); err != nil {
		t.Fatalf("quota equal to usage should succeed: %v", err)
	}
	if err := CheckQuotaAgainstUsage(used80GB, -1, false); err != nil {
		t.Fatalf("switching to unlimited should succeed: %v", err)
	}
}

func TestPlanCreateSharedDrivePoolSemantics(t *testing.T) {
	t.Parallel()

	existing := []Drive{{ID: "d-1", Name: "Media", Type: "shared", StoragePoolID: "pool-1"}}

	// nil pools falls back to existing shared drives.
	pool, tmpl, err := PlanCreateSharedDriveWithPools(existing, nil, "Archive", "")
	if err != nil || pool != "pool-1" || tmpl.ID != "d-1" {
		t.Fatalf("nil pools fallback: got (%q, %q, %v)", pool, tmpl.ID, err)
	}

	// Non-nil empty pools is authoritative (no fallback to existing drives).
	if _, _, err := PlanCreateSharedDriveWithPools(existing, []StoragePool{}, "Archive", ""); !IsViolation(err, ReasonNoPools) {
		t.Fatalf("expected ReasonNoPools for empty authoritative pools, got %v", err)
	}
	if _, _, err := PlanCreateSharedDriveWithPools(existing, []StoragePool{}, "Archive", "pool-1"); !IsViolation(err, ReasonPoolUnknown) {
		t.Fatalf("expected ReasonPoolUnknown for explicit pool on empty inventory, got %v", err)
	}

	// Name collision is case-insensitive.
	if _, _, err := PlanCreateSharedDriveWithPools(existing, []StoragePool{{ID: "pool-1", Status: "fullyOperational"}}, "media", ""); !IsViolation(err, ReasonNameCollision) {
		t.Fatalf("expected ReasonNameCollision, got %v", err)
	}

	// Ambiguous pools.
	twoPools := []StoragePool{
		{ID: "p1", Status: "fullyOperational"},
		{ID: "p2", Status: "fullyOperational"},
	}
	if _, _, err := PlanCreateSharedDriveWithPools(nil, twoPools, "Archive", ""); !IsViolation(err, ReasonPoolAmbiguous) {
		t.Fatalf("expected ReasonPoolAmbiguous, got %v", err)
	}

	// Degraded pool rejected + PII/token scrubbing in error string.
	const emailID = "owner@private.example"
	const tokenID = "Bearer_super_secret_token_abcdefghijklmnopqrstuvwxyz123456"
	badPools := []StoragePool{{ID: emailID, Status: "degraded"}, {ID: tokenID, Status: "degraded"}}
	_, _, err = PlanCreateSharedDriveWithPools(nil, badPools, "Archive", "")
	if !IsViolation(err, ReasonPoolNotOperational) {
		t.Fatalf("expected ReasonPoolNotOperational, got %v", err)
	}
	if strings.Contains(err.Error(), emailID) || strings.Contains(err.Error(), tokenID) {
		t.Fatalf("violation message leaked sensitive pool identifier: %v", err)
	}
}

func TestValidateCreateOptionsAndMatchAndConvergence(t *testing.T) {
	t.Parallel()

	sec, members, groups, err := ValidateCreateOptions(CreateSharedDriveOptions{
		Name:    "Media",
		QuotaGB: 100,
		Members: []DriveMember{{ID: "u-2", Role: "viewer"}, {ID: "u-1", Role: "admin"}},
		Groups:  []DriveGroup{{ID: "g-1", Role: "editor"}},
	})
	if err != nil {
		t.Fatalf("ValidateCreateOptions: %v", err)
	}
	if sec != SecurityNone || len(members) != 2 || members[0].ID != "u-1" || len(groups) != 1 {
		t.Fatalf("unexpected canonical output: sec=%q members=%+v groups=%+v", sec, members, groups)
	}

	if _, _, _, err := ValidateCreateOptions(CreateSharedDriveOptions{
		Name:     "Vault",
		QuotaGB:  -1,
		Security: SecurityEncryption,
	}); !IsViolation(err, ReasonMissingEncryptionPassword) {
		t.Fatalf("expected ReasonMissingEncryptionPassword, got %v", err)
	}

	matched, ok, err := MatchCreatedDrive(
		[]Drive{
			{ID: "d-old", Name: "Media", Type: "shared", StoragePoolID: "p1"},
			{ID: "d-new", Name: "Media", Type: "shared", StoragePoolID: "p1"},
		},
		map[string]bool{"d-old": true},
		"media",
		"p1",
	)
	if err != nil || !ok || matched.ID != "d-new" {
		t.Fatalf("MatchCreatedDrive = (%+v, %v, %v)", matched, ok, err)
	}

	created := Drive{
		ID:                  "d-new",
		Name:                "Media",
		Quota:               100,
		Security:            SecurityNone,
		EncryptionStatus:    "unencrypted",
		SambaRecycleEnabled: ptr(true),
		Members:             []DriveMember{{ID: "u-1", Role: "admin"}, {ID: "u-2", Role: "viewer"}},
		Groups:              []DriveGroup{{ID: "g-1", Role: "editor"}},
	}
	if err := VerifyCreatedDriveConvergence(created, SecurityNone, 100, true, members, groups); err != nil {
		t.Fatalf("VerifyCreatedDriveConvergence unexpected err: %v", err)
	}
	created.Quota = 200
	if err := VerifyCreatedDriveConvergence(created, SecurityNone, 100, true, members, groups); !IsViolation(err, ReasonCreateNotConverged) {
		t.Fatalf("expected ReasonCreateNotConverged on quota drift, got %v", err)
	}
}
