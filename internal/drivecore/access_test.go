package drivecore

import (
	"strings"
	"testing"
)

func TestRoleValidationRankingAndDiffing(t *testing.T) {
	t.Parallel()

	for _, r := range []string{RoleAdmin, RoleOwner, RoleEditor, RoleViewer} {
		if err := ValidateDriveRole(r); err != nil {
			t.Errorf("ValidateDriveRole(%q) unexpected error: %v", r, err)
		}
	}
	if err := ValidateDriveRole("superuser"); !IsViolation(err, ReasonInvalidRole) {
		t.Fatalf("expected ReasonInvalidRole, got %v", err)
	}
	if err := ValidatePrincipalType(PrincipalUser); err != nil {
		t.Fatalf("ValidatePrincipalType(user): %v", err)
	}
	if err := ValidatePrincipalType(PrincipalGroup); err != nil {
		t.Fatalf("ValidatePrincipalType(group): %v", err)
	}
	if err := ValidatePrincipalType("service"); !IsViolation(err, ReasonInvalidPrincipalType) {
		t.Fatalf("expected ReasonInvalidPrincipalType, got %v", err)
	}

	if HigherRole(RoleViewer, RoleEditor) != RoleEditor || HigherRole(RoleAdmin, RoleOwner) != RoleAdmin {
		t.Fatal("HigherRole ranking failed")
	}

	upsertM, revokeM := DiffDriveMembers(
		[]DriveMember{{ID: "u-1", Role: RoleViewer}, {ID: "u-2", Role: RoleEditor}},
		[]DriveMember{{ID: "u-1", Role: RoleEditor}, {ID: "u-3", Role: RoleViewer}},
	)
	if len(upsertM) != 2 || upsertM[0].ID != "u-1" || upsertM[1].ID != "u-3" {
		t.Fatalf("unexpected member upserts: %+v", upsertM)
	}
	if len(revokeM) != 1 || revokeM[0] != "u-2" {
		t.Fatalf("unexpected member revokes: %+v", revokeM)
	}

	upsertG, revokeG := DiffDriveGroups(
		[]DriveGroup{{ID: "g-1", Role: RoleViewer}},
		[]DriveGroup{{ID: "g-2", Role: RoleAdmin}},
	)
	if len(upsertG) != 1 || upsertG[0].ID != "g-2" || len(revokeG) != 1 || revokeG[0] != "g-1" {
		t.Fatalf("unexpected group diff: upsert=%+v revoke=%+v", upsertG, revokeG)
	}

	d := Drive{
		ID:      "d-1",
		Members: []DriveMember{{ID: "u-1", Role: RoleEditor}},
		Groups:  []DriveGroup{{ID: "g-1", Role: RoleViewer}},
	}
	if ok, role := FindGrantRole(d, PrincipalUser, "u-1"); !ok || role != RoleEditor {
		t.Fatalf("FindGrantRole(user) = (%v, %q)", ok, role)
	}
	if ok, role := FindGrantRole(d, PrincipalGroup, "g-1"); !ok || role != RoleViewer {
		t.Fatalf("FindGrantRole(group) = (%v, %q)", ok, role)
	}
	if ok, _ := FindGrantRole(d, PrincipalUser, "missing"); ok {
		t.Fatal("expected missing user grant to return false")
	}
}

func TestIsDriveAdminPrecedence(t *testing.T) {
	t.Parallel()

	// Authoritative drive.management viewer overrides system role name "Owner".
	if IsDriveAdmin(
		map[string][]string{"drive.management": {"viewer"}},
		[]AccessUserRole{{Name: "Owner", SystemRole: true}},
	) {
		t.Fatal("explicit non-admin drive.management must override system role fallback")
	}

	// Authoritative drive.management admin grants admin.
	if !IsDriveAdmin(map[string][]string{"drive.management": {"admin"}}, nil) {
		t.Fatal("drive.management=admin must grant admin")
	}

	// Without drive.management, non-system role named "Owner" must NOT grant admin.
	if IsDriveAdmin(nil, []AccessUserRole{{Name: "Owner", SystemRole: false}}) {
		t.Fatal("custom non-system role must not grant Drive admin")
	}

	// Without drive.management, system role "Super Admin" grants admin.
	if !IsDriveAdmin(nil, []AccessUserRole{{Name: "Super Admin", SystemRole: true}}) {
		t.Fatal("system role Super Admin must grant Drive admin")
	}
}

func TestAnalyzeAccessAndEvaluateExclusivityProof(t *testing.T) {
	t.Parallel()

	baseInputs := AccessInputs{
		Drive: Drive{
			ID:          "d-media",
			Name:        "Media",
			Type:        "shared",
			NFSIsolated: ptr(false),
			ACL:         &DriveACLInfo{State: "rbac"},
			Members:     []DriveMember{{ID: "u-alice", Role: RoleViewer}},
			Groups:      []DriveGroup{{ID: "g-eng", Role: RoleEditor}},
		},
		Users: []AccessUser{
			{ID: "u-alice", Username: "alice", Permissions: map[string][]string{"drive.management": {"viewer"}}},
			{ID: "u-bob", Username: "bob", GroupIDs: []string{"g-eng"}, Permissions: map[string][]string{"drive.management": {"viewer"}}},
			{ID: "u-admin", Username: "admin", Permissions: map[string][]string{"drive.management": {"admin"}}},
		},
		IdentityGroups: []AccessGroup{
			{ID: "g-eng", MemberUserIDs: []string{"u-alice", "u-bob"}, MembershipKnown: true},
			{ID: "g-empty", MemberUserIDs: []string{}, MembershipKnown: true},
			{ID: "g-unknown", MembershipKnown: false},
		},
	}

	analysis := AnalyzeAccess(baseInputs)
	if !analysis.ExclusivityVerifiable {
		t.Fatalf("expected clean RBAC drive to be exclusivity verifiable, unverifiable=%v", analysis.UnverifiableChannels)
	}
	if len(analysis.EffectiveUsers) != 3 {
		t.Fatalf("expected 3 effective users, got %+v", analysis.EffectiveUsers)
	}
	// u-alice gets editor via g-eng (higher than direct viewer), with both sources.
	var foundAlice bool
	for _, eu := range analysis.EffectiveUsers {
		if eu.UserID == "u-alice" {
			foundAlice = true
			if eu.EffectiveRole != RoleEditor || len(eu.Sources) != 2 {
				t.Fatalf("unexpected u-alice effective access: %+v", eu)
			}
		}
	}
	if !foundAlice {
		t.Fatal("missing u-alice from EffectiveUsers")
	}

	// Clean analysis + known-empty proposed group passes exclusivity proof.
	if gaps := EvaluateExclusivityProof(analysis, []DriveGroup{{ID: "g-empty", Role: RoleViewer}}); len(gaps) != 0 {
		t.Fatalf("expected 0 exclusivity gaps for known-empty group, got %+v", gaps)
	}

	// Unknown-membership proposed group fails exclusivity proof.
	gaps := EvaluateExclusivityProof(analysis, []DriveGroup{{ID: "g-unknown", Role: RoleViewer}})
	if len(gaps) != 1 || gaps[0].Kind != ExclusivityGapUnverifiableChannels || !strings.Contains(gaps[0].Summary, "group:g-unknown:membership_unresolvable") {
		t.Fatalf("expected unverifiable channel gap for g-unknown, got %+v", gaps)
	}

	// NFS exports, public links, and unattributable links / advanced ACL produce distinct gaps.
	dirty := baseInputs
	dirty.AdvancedACLEnabled = true
	dirty.NFS = NFSSettings{
		Connections: []NFSConnection{{
			Client:       "192.0.2.10",
			SharedDrives: []NFSSharedDrive{{ID: "d-media", Permission: PermissionRW}},
		}},
	}
	dirty.PublicLinks = []FileSharingLink{
		{ID: "l-1", Path: "/shared/Media/doc.txt"},
		{ID: "l-2", Path: ""}, // unattributable
		{ID: "l-3", Path: "/personal/alice/note.txt"},
	}
	dirtyAnalysis := AnalyzeAccess(dirty)
	if dirtyAnalysis.ExclusivityVerifiable {
		t.Fatal("expected dirty analysis not to be exclusivity verifiable")
	}
	if len(dirtyAnalysis.PublicLinks) != 1 || dirtyAnalysis.PublicLinks[0].ID != "l-1" {
		t.Fatalf("expected only l-1 attributed to Media, got %+v", dirtyAnalysis.PublicLinks)
	}
	dirtyGaps := EvaluateExclusivityProof(dirtyAnalysis, nil)
	if len(dirtyGaps) != 3 {
		t.Fatalf("expected 3 exclusivity gaps (unverifiable, nfs, links), got %+v", dirtyGaps)
	}
}
