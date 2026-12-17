package client

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"testing"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func TestValidateDriveRole(t *testing.T) {
	for _, role := range []string{RoleAdmin, RoleOwner, RoleEditor, RoleViewer} {
		if err := ValidateDriveRole(role); err != nil {
			t.Fatalf("expected valid role %q, got %v", role, err)
		}
	}
	for _, bad := range []string{"", "rw", "ro", "ADMIN", "superuser"} {
		if err := ValidateDriveRole(bad); !IsKind(err, KindUnsupported) {
			t.Fatalf("expected KindUnsupported for role %q, got %v", bad, err)
		}
	}
}

func TestReconcileDriveAccessPolicyAndPreconditions(t *testing.T) {
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()

	initial, err := c.SharedDriveByID(ctx, "d-media")
	if err != nil {
		t.Fatalf("SharedDriveByID: %v", err)
	}
	d0 := AccessPolicyDigest("d-media", initial.Members, initial.Groups)

	// Reconcile adds 2 members and 1 group.
	state, err := c.ReconcileDriveAccessPolicy(
		ctx,
		"d-media",
		[]DriveMember{{ID: "u-2", Role: RoleViewer}, {ID: "u-1", Role: RoleEditor}},
		[]DriveGroup{{ID: "g-1", Role: RoleViewer}},
		d0,
	)
	if err != nil {
		t.Fatalf("ReconcileDriveAccessPolicy initial: %v", err)
	}
	if len(state.Members) != 2 || state.Members[0].ID != "u-1" || state.Members[1].ID != "u-2" {
		t.Fatalf("unexpected reconciled members: %+v", state.Members)
	}
	if len(state.Groups) != 1 || state.Groups[0].ID != "g-1" {
		t.Fatalf("unexpected reconciled groups: %+v", state.Groups)
	}

	// Stale digest fails with KindPreconditionFailed.
	_, err = c.ReconcileDriveAccessPolicy(ctx, "d-media", nil, nil, d0)
	if !IsKind(err, KindPreconditionFailed) {
		t.Fatalf("expected KindPreconditionFailed for stale policy digest, got %v", err)
	}

	// Minimal diff: update u-1 role to admin, revoke u-2, revoke g-1, add g-2.
	d1 := AccessPolicyDigest("d-media", state.Members, state.Groups)
	state2, err := c.ReconcileDriveAccessPolicy(
		ctx,
		"d-media",
		[]DriveMember{{ID: "u-1", Role: RoleAdmin}},
		[]DriveGroup{{ID: "g-2", Role: RoleEditor}},
		d1,
	)
	if err != nil {
		t.Fatalf("ReconcileDriveAccessPolicy update: %v", err)
	}
	if len(state2.Members) != 1 || state2.Members[0] != (DriveMember{ID: "u-1", Role: RoleAdmin}) {
		t.Fatalf("unexpected updated members: %+v", state2.Members)
	}
	if len(state2.Groups) != 1 || state2.Groups[0] != (DriveGroup{ID: "g-2", Role: RoleEditor}) {
		t.Fatalf("unexpected updated groups: %+v", state2.Groups)
	}

	// Contract drift if NAS silently drops a grant (inject 200 no-op on POST /members).
	srv.InjectMethodRawBody(http.MethodPost, "/proxy/drive/api/v2/drives/d-media/members", http.StatusOK, `{"type":"single","data":null,"err":null}`)
	_, err = c.ReconcileDriveAccessPolicy(ctx, "d-media", []DriveMember{{ID: "u-9", Role: RoleViewer}}, state2.Groups, "")
	if !IsKind(err, KindContractDrift) {
		t.Fatalf("expected KindContractDrift when NAS silently drops grant, got %v", err)
	}
	srv.ClearFaults()

	// API key mode rejected with KindAuthModeUnsupported.
	apiClient, err := New(Config{URL: srv.URL(), APIKey: testnas.DefaultAPIKey, CAPEM: srv.CAPEM()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := apiClient.ReconcileDriveAccessPolicy(ctx, "d-media", nil, nil, ""); !IsKind(err, KindAuthModeUnsupported) {
		t.Fatalf("expected KindAuthModeUnsupported under api_key, got %v", err)
	}
}

func TestSurgicalAccessGrantUpsertRevokeAndVanishedDrive(t *testing.T) {
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()

	// Seed an unrelated member and group directly on the NAS.
	srv.MutateDrive("d-media", func(d *testnas.Drive) {
		d.Members = []testnas.DriveMember{{ID: "u-keep", Role: RoleOwner}}
		d.Groups = []testnas.DriveGroup{{ID: "g-keep", Role: RoleViewer}}
	})

	// Upsert u-new with absent digest.
	absentDigest := AccessGrantDigest("d-media", PrincipalTypeUser, "u-new", false, "")
	st, err := c.UpsertDriveAccessGrant(ctx, "d-media", PrincipalTypeUser, "u-new", RoleEditor, absentDigest)
	if err != nil {
		t.Fatalf("UpsertDriveAccessGrant user: %v", err)
	}
	if len(st.Members) != 2 || len(st.Groups) != 1 {
		t.Fatalf("expected surgical user grant to preserve existing members/groups, got %+v", st)
	}

	// Upsert g-new with absent digest.
	gAbsent := AccessGrantDigest("d-media", PrincipalTypeGroup, "g-new", false, "")
	st, err = c.UpsertDriveAccessGrant(ctx, "d-media", PrincipalTypeGroup, "g-new", RoleViewer, gAbsent)
	if err != nil {
		t.Fatalf("UpsertDriveAccessGrant group: %v", err)
	}
	if len(st.Members) != 2 || len(st.Groups) != 2 {
		t.Fatalf("expected surgical group grant to preserve existing members/groups, got %+v", st)
	}

	// Stale grant digest fails with KindPreconditionFailed.
	if _, err := c.UpsertDriveAccessGrant(ctx, "d-media", PrincipalTypeUser, "u-new", RoleAdmin, absentDigest); !IsKind(err, KindPreconditionFailed) {
		t.Fatalf("expected KindPreconditionFailed for stale grant digest, got %v", err)
	}

	// Revoke u-new using current grant digest; u-keep and groups remain untouched.
	presentDigest := AccessGrantDigest("d-media", PrincipalTypeUser, "u-new", true, RoleEditor)
	if err := c.RevokeDriveAccessGrant(ctx, "d-media", PrincipalTypeUser, "u-new", presentDigest); err != nil {
		t.Fatalf("RevokeDriveAccessGrant user: %v", err)
	}
	after, err := c.SharedDriveByID(ctx, "d-media")
	if err != nil {
		t.Fatalf("SharedDriveByID after revoke: %v", err)
	}
	if len(after.Members) != 1 || after.Members[0].ID != "u-keep" || len(after.Groups) != 2 {
		t.Fatalf("expected only u-new revoked, got members=%+v groups=%+v", after.Members, after.Groups)
	}

	// Revoke when parent drive vanished returns ErrDriveNotFound cleanly (no deadlock).
	srv.DropDrive("d-docs")
	err = c.RevokeDriveAccessGrant(ctx, "d-docs", PrincipalTypeUser, "u-1", "")
	if !errors.Is(err, ErrDriveNotFound) || !IsKind(err, KindNotFound) {
		t.Fatalf("expected KindNotFound wrapping ErrDriveNotFound for vanished drive, got %v", err)
	}
}

func TestGetSharedDriveAccessAnalysisAndExclusivityVerifiability(t *testing.T) {
	const (
		ownerID    = "44444444-4444-4444-8444-444444444444"
		aliceID    = "66666666-6666-4666-8666-666666666666"
		engGroupID = "77777777-7777-4777-8777-777777777777"
		dmGroupID  = "99999999-9999-4999-8999-999999999999"
	)
	srv := testnas.New(t)
	srv.MutateDrive("d-media", func(d *testnas.Drive) {
		d.Members = []testnas.DriveMember{{ID: aliceID, Role: RoleViewer}}
		d.Groups = []testnas.DriveGroup{{ID: engGroupID, Role: RoleEditor}}
	})
	srv.MutateServices(func(svc *testnas.ServicesState) {
		svc.FileSharingLinks = []testnas.FileSharingLink{
			{ID: "lnk-1", Type: "public", Path: "/Media/releases", Status: "active"},
			{ID: "lnk-other", Type: "public", Path: "/backups/archive", Status: "active"},
		}
	})

	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()

	analysis, err := c.GetSharedDriveAccessAnalysis(ctx, "d-media")
	if err != nil {
		t.Fatalf("GetSharedDriveAccessAnalysis: %v", err)
	}
	if !analysis.ExclusivityVerifiable || len(analysis.UnverifiableChannels) != 0 {
		t.Fatalf("expected verifiable RBAC state, got verifiable=%t channels=%v", analysis.ExclusivityVerifiable, analysis.UnverifiableChannels)
	}
	if !analysis.SMBEnabled || !analysis.TimeMachineEnabled || analysis.AdvancedACLEnabled {
		t.Fatalf("unexpected service flags: smb=%t tm=%t acl=%t", analysis.SMBEnabled, analysis.TimeMachineEnabled, analysis.AdvancedACLEnabled)
	}
	if !slices.Equal(analysis.ImplicitAdminIDs, []string{ownerID}) {
		t.Fatalf("expected implicit admin [%s], got %v", ownerID, analysis.ImplicitAdminIDs)
	}
	if len(analysis.NFSExports) != 1 || analysis.NFSExports[0].Client != "192.0.2.10" || analysis.NFSExports[0].Permission != "rw" {
		t.Fatalf("unexpected NFS exports: %+v", analysis.NFSExports)
	}
	if len(analysis.PublicLinks) != 1 || analysis.PublicLinks[0].ID != "lnk-1" {
		t.Fatalf("expected 1 matching public link lnk-1, got %+v", analysis.PublicLinks)
	}
	// Effective users: owner (drive_admin -> admin) and alice (direct viewer + group engineering editor -> editor).
	if len(analysis.EffectiveUsers) != 2 {
		t.Fatalf("expected 2 effective users, got %+v", analysis.EffectiveUsers)
	}
	byID := map[string]EffectiveUserAccess{}
	for _, eu := range analysis.EffectiveUsers {
		byID[eu.UserID] = eu
	}
	if byID[ownerID].EffectiveRole != RoleAdmin || !byID[ownerID].IsDriveAdmin || !slices.Equal(byID[ownerID].Sources, []string{"drive_admin"}) {
		t.Fatalf("unexpected owner effective access: %+v", byID[ownerID])
	}
	if byID[aliceID].EffectiveRole != RoleEditor || byID[aliceID].IsDriveAdmin || !slices.Equal(byID[aliceID].Sources, []string{"direct", "group:" + engGroupID}) {
		t.Fatalf("unexpected alice effective access: %+v", byID[aliceID])
	}

	// Drive-native group from GET /v1/groups ("Drive Manager") resolves cleanly without marking unverifiable.
	srv.MutateDrive("d-media", func(d *testnas.Drive) {
		d.Groups = append(d.Groups, testnas.DriveGroup{ID: dmGroupID, Role: RoleAdmin})
	})
	analysisDM, err := c.GetSharedDriveAccessAnalysis(ctx, "d-media")
	if err != nil {
		t.Fatalf("GetSharedDriveAccessAnalysis with Drive Manager group: %v", err)
	}
	if !analysisDM.ExclusivityVerifiable {
		t.Fatalf("expected Drive Manager group from /v1/groups to resolve cleanly, got channels=%v", analysisDM.UnverifiableChannels)
	}

	// Non-RBAC ACL state + global ACL enabled + unreadable links + unresolvable group -> ExclusivityVerifiable=false.
	srv.MutateDrive("d-media", func(d *testnas.Drive) {
		d.ACL = &testnas.DriveACLInfo{State: "acl", Status: "idle"}
		d.Groups = append(d.Groups, testnas.DriveGroup{ID: "g-ghost", Role: RoleViewer})
	})
	srv.MutateServices(func(svc *testnas.ServicesState) {
		svc.ACLEnabled = true
	})
	srv.InjectStatus("/proxy/drive/api/v1/file-sharing/links", http.StatusForbidden)

	unverifiable, err := c.GetSharedDriveAccessAnalysis(ctx, "d-media")
	if err != nil {
		t.Fatalf("GetSharedDriveAccessAnalysis unverifiable case: %v", err)
	}
	if unverifiable.ExclusivityVerifiable {
		t.Fatal("expected ExclusivityVerifiable=false when ACL is non-RBAC and links are unreadable")
	}
	for _, want := range []string{
		"acl:non_rbac_state:acl",
		"acl:global_advanced_acl_enabled",
		"file_sharing:links_unreadable",
		"group:g-ghost:membership_unresolvable",
	} {
		if !slices.Contains(unverifiable.UnverifiableChannels, want) {
			t.Fatalf("expected %q in UnverifiableChannels, got %v", want, unverifiable.UnverifiableChannels)
		}
	}
}

func TestConcurrentDriveAccessAndSnapshotAppliesDoNotSelfSabotage(t *testing.T) {
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()

	// Snapshot initial digests before concurrent orthogonal mutations on d-media.
	driveBefore, err := c.SharedDriveByID(ctx, "d-media")
	if err != nil {
		t.Fatal(err)
	}
	driveDigest := DriveDigest(driveBefore)

	snapBefore, err := c.GetSharedDriveSnapshotState(ctx, "d-media")
	if err != nil {
		t.Fatal(err)
	}
	snapDigest := SnapshotPolicyDigest("d-media", snapBefore.Policy)

	g1Digest := AccessGrantDigest("d-media", PrincipalTypeUser, "u-a", false, "")
	g2Digest := AccessGrantDigest("d-media", PrincipalTypeUser, "u-b", false, "")

	var wg sync.WaitGroup
	errs := make([]error, 4)

	wg.Add(4)
	go func() {
		defer wg.Done()
		q := int64(200)
		_, errs[0] = c.UpdateSharedDrive(ctx, "d-media", UpdateSharedDriveOptions{
			QuotaGB:        &q,
			ExpectedDigest: driveDigest,
		})
	}()
	go func() {
		defer wg.Done()
		_, errs[1] = c.UpsertDriveAccessGrant(ctx, "d-media", PrincipalTypeUser, "u-a", RoleEditor, g1Digest)
	}()
	go func() {
		defer wg.Done()
		_, errs[2] = c.UpsertDriveAccessGrant(ctx, "d-media", PrincipalTypeUser, "u-b", RoleViewer, g2Digest)
	}()
	go func() {
		defer wg.Done()
		_, errs[3] = c.PutSharedDriveSnapshotPolicy(ctx, "d-media", SnapshotPolicy{
			Enabled:      true,
			MaxSnapshots: 16,
			Schedule: SnapshotSchedule{
				Enable:       true,
				Weekdays:     "*",
				FirstRunTime: "02:00",
				LastRunTime:  "02:00",
				Interval:     1440,
			},
		}, SnapshotApplyOptions{ExpectedDigest: snapDigest})
	}()
	wg.Wait()

	for i, e := range errs {
		if e != nil {
			t.Fatalf("concurrent orthogonal op %d failed: %v", i, e)
		}
	}

	finalDrive, err := c.SharedDriveByID(ctx, "d-media")
	if err != nil {
		t.Fatal(err)
	}
	if finalDrive.Quota != 200 || len(finalDrive.Members) != 2 {
		t.Fatalf("expected quota=200 and 2 members after concurrent ops, got quota=%d members=%+v", finalDrive.Quota, finalDrive.Members)
	}
}
