package client

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func TestListSharedDrivesAndLookupGoldenFixtures(t *testing.T) {
	srv := testnas.New(t)
	srv.InjectRawBody("/proxy/drive/api/v1/drives", http.StatusOK, loadSessionFixture(t, filepath.Join("fixtures", "v1_drives.json")))
	srv.InjectRawBody("/proxy/drive/api/v1/shared", http.StatusOK, loadSessionFixture(t, filepath.Join("extra", "v1_shared.json")))

	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()

	shared, err := c.ListSharedDrives(ctx)
	if err != nil {
		t.Fatalf("ListSharedDrives: %v", err)
	}
	if len(shared) != 1 {
		t.Fatalf("expected 1 shared drive, got %d", len(shared))
	}
	d := shared[0]
	const wantID = "77777777-7777-4777-8777-777777777777"
	if d.ID != wantID || d.Name != "Shared_Drive_Example" || d.Type != "shared" {
		t.Fatalf("unexpected shared drive identity: %+v", d)
	}
	if d.Quota != -1 || d.Usage != 65536 || d.Security != SecurityNone || d.EffectiveEncryptionStatus() != "unencrypted" {
		t.Fatalf("unexpected shared drive attributes: %+v", d)
	}
	if d.SambaRecycleEnabled == nil || *d.SambaRecycleEnabled {
		t.Fatalf("expected sambaRecycleEnabled=false, got %v", d.SambaRecycleEnabled)
	}
	if d.Snapshot == nil || d.Snapshot.Schedule.Enable || d.Snapshot.TotalCount != 0 {
		t.Fatalf("unexpected snapshot summary: %+v", d.Snapshot)
	}

	combined, err := c.SharedDriveByID(ctx, wantID)
	if err != nil {
		t.Fatalf("SharedDriveByID: %v", err)
	}
	if combined.ACL == nil || combined.ACL.State != "rbac" || combined.Role != "admin" || combined.MemberCount != 2 {
		t.Fatalf("expected merged /v1/drives + /v1/shared fields, got %+v", combined)
	}

	// Looking up a personal drive ID fails closed with KindUnsupported.
	if _, err := c.SharedDriveByID(ctx, "88888888-8888-4888-8888-888888888888"); !IsKind(err, KindUnsupported) {
		t.Fatalf("expected KindUnsupported for personal drive ID, got %v", err)
	}

	// Looking up a missing ID whose expectedName matches another drive returns KindIdentityMismatch.
	_, err = c.LookupSharedDriveByID(ctx, "00000000-0000-4000-8000-000000000000", "shared_drive_example")
	var ce *Error
	if !errors.As(err, &ce) || ce.Kind != KindIdentityMismatch || ce.ConflictingID != wantID {
		t.Fatalf("expected KindIdentityMismatch with ConflictingID=%s, got %v", wantID, err)
	}

	// Looking up an unknown ID returns KindNotFound wrapping ErrDriveNotFound.
	if _, err := c.SharedDriveByID(ctx, "00000000-0000-4000-8000-000000000000"); !errors.Is(err, ErrDriveNotFound) || !IsKind(err, KindNotFound) {
		t.Fatalf("expected KindNotFound wrapping ErrDriveNotFound, got %v", err)
	}
}

func TestCreateSharedDriveWithOptionsAtomicPrivateAndValidation(t *testing.T) {
	srv := testnas.New(t, testnas.WithDrives([]testnas.Drive{}))
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()

	// Invalid options are rejected before any HTTP write.
	badCases := []struct {
		name string
		opts CreateSharedDriveOptions
	}{
		{"zero_quota", CreateSharedDriveOptions{Name: "models", QuotaGB: 0}},
		{"negative_quota", CreateSharedDriveOptions{Name: "models", QuotaGB: -2}},
		{"invalid_member_role", CreateSharedDriveOptions{Name: "models", QuotaGB: -1, Members: []DriveMember{{ID: "u1", Role: "superuser"}}}},
		{"blank_member_id", CreateSharedDriveOptions{Name: "models", QuotaGB: -1, Members: []DriveMember{{ID: " ", Role: RoleEditor}}}},
		{"duplicate_member", CreateSharedDriveOptions{Name: "models", QuotaGB: -1, Members: []DriveMember{{ID: "u1", Role: RoleEditor}, {ID: "u1", Role: RoleViewer}}}},
		{"duplicate_group", CreateSharedDriveOptions{Name: "models", QuotaGB: -1, Groups: []DriveGroup{{ID: "g1", Role: RoleViewer}, {ID: "g1", Role: RoleEditor}}}},
		{"invalid_security", CreateSharedDriveOptions{Name: "models", QuotaGB: -1, Security: "aes256"}},
		{"encrypted_without_password", CreateSharedDriveOptions{Name: "models", QuotaGB: -1, Security: SecurityEncryption}},
	}
	for _, tc := range badCases {
		if _, err := c.CreateSharedDriveWithOptions(ctx, tc.opts); err == nil {
			t.Fatalf("%s: expected validation error, got nil", tc.name)
		}
	}
	if len(srv.Creates()) != 0 {
		t.Fatalf("expected 0 POST /shared after validation rejections, got %d", len(srv.Creates()))
	}

	// Atomic private creation on empty NAS with explicit quota, members, groups, and recycle bin.
	created, err := c.CreateSharedDriveWithOptions(ctx, CreateSharedDriveOptions{
		Name:    "models",
		QuotaGB: 1000,
		Members: []DriveMember{
			{ID: "u-2", Role: RoleViewer},
			{ID: "u-1", Role: RoleEditor},
		},
		Groups: []DriveGroup{
			{ID: "g-1", Role: RoleViewer},
		},
		Security:            SecurityNone,
		SambaRecycleEnabled: true,
	})
	if err != nil {
		t.Fatalf("CreateSharedDriveWithOptions: %v", err)
	}
	if created.Name != "models" || created.Quota != 1000 || created.StoragePoolID != "pool-1" {
		t.Fatalf("unexpected created drive: %+v", created)
	}
	if created.SambaRecycleEnabled == nil || !*created.SambaRecycleEnabled {
		t.Fatalf("expected sambaRecycleEnabled=true, got %v", created.SambaRecycleEnabled)
	}
	if len(created.Members) != 2 || created.Members[0].ID != "u-1" || created.Members[1].ID != "u-2" {
		t.Fatalf("expected sorted atomic members, got %+v", created.Members)
	}
	if len(created.Groups) != 1 || created.Groups[0].ID != "g-1" || created.Groups[0].Role != RoleViewer {
		t.Fatalf("expected atomic groups, got %+v", created.Groups)
	}
}

func TestCreateSharedDriveEncryptedPoolAuthTokenScopedAndRedacted(t *testing.T) {
	const wrongPass = "wrong-super-secret-pool-pass-999"
	srv := testnas.New(t, testnas.WithDrives([]testnas.Drive{}))
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()

	// Wrong encryption password fails with KindAuthFailed and NEVER leaks password.
	_, err := c.CreateSharedDriveWithOptions(ctx, CreateSharedDriveOptions{
		Name:                   "vault_bad",
		QuotaGB:                500,
		Security:               SecurityEncryption,
		EncryptionPoolPassword: wrongPass,
	})
	if !IsKind(err, KindAuthFailed) {
		t.Fatalf("expected KindAuthFailed for wrong pool password, got %v", err)
	}
	if strings.Contains(err.Error(), wrongPass) {
		t.Fatalf("encryption pool password leaked in error: %v", err)
	}
	if len(srv.Creates()) != 0 {
		t.Fatalf("expected 0 POST /shared after failed pool auth, got %d", len(srv.Creates()))
	}

	// Correct encryption password exchanges for short-lived Bearer token sent ONLY on POST /v1/shared.
	created, err := c.CreateSharedDriveWithOptions(ctx, CreateSharedDriveOptions{
		Name:                   "vault_ok",
		QuotaGB:                250,
		Security:               SecurityEncryption,
		EncryptionPoolPassword: testnas.DefaultPoolEncryptionPassword,
	})
	if err != nil {
		t.Fatalf("encrypted create failed: %v", err)
	}
	if created.Security != SecurityEncryption || created.EffectiveEncryptionStatus() != "encrypted" {
		t.Fatalf("expected encrypted shared drive, got security=%q enc=%q", created.Security, created.EffectiveEncryptionStatus())
	}

	// Verify Authorization: Bearer was sent ONLY on POST /proxy/drive/api/v1/shared.
	bearerPostCount := 0
	for _, req := range srv.Requests() {
		if req.HasBearerAuth {
			if req.Method != http.MethodPost || req.Path != "/proxy/drive/api/v1/shared" {
				t.Fatalf("Bearer token leaked onto non-POST-/shared request: %+v", req)
			}
			bearerPostCount++
		}
	}
	if bearerPostCount != 1 {
		t.Fatalf("expected Bearer auth on exactly 1 POST /shared, got %d", bearerPostCount)
	}
}

func TestUpdateSharedDriveQuotaBelowUsageGuardAndMinimalPatch(t *testing.T) {
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()

	// d-backups in DefaultDrives has Quota=500 GB and Usage=100 GB (100_000_000_000 bytes).
	before, err := c.SharedDriveByID(ctx, "d-backups")
	if err != nil {
		t.Fatalf("SharedDriveByID: %v", err)
	}
	digest := DriveDigest(before)

	// Lowering quota to 50 GB (< 100 GB usage) is blocked with KindPreconditionFailed.
	lowQuota := int64(50)
	_, err = c.UpdateSharedDrive(ctx, "d-backups", UpdateSharedDriveOptions{
		QuotaGB:        &lowQuota,
		ExpectedDigest: digest,
	})
	if !IsKind(err, KindPreconditionFailed) {
		t.Fatalf("expected KindPreconditionFailed when quota < usage, got %v", err)
	}
	if len(srv.DrivePatches()) != 0 {
		t.Fatalf("expected 0 PATCH requests when quota < usage blocked, got %d", len(srv.DrivePatches()))
	}

	// Explicit AllowBelowUsage=true allows shrinking quota, sending ONLY {"quota": 50}.
	updated, err := c.UpdateSharedDrive(ctx, "d-backups", UpdateSharedDriveOptions{
		QuotaGB:         &lowQuota,
		AllowBelowUsage: true,
		ExpectedDigest:  digest,
	})
	if err != nil {
		t.Fatalf("UpdateSharedDrive with AllowBelowUsage=true: %v", err)
	}
	if updated.Quota != 50 {
		t.Fatalf("expected converged quota=50, got %d", updated.Quota)
	}
	patches := srv.DrivePatches()
	if len(patches) != 1 || len(patches[0]) != 1 || patches[0]["quota"] != float64(50) {
		t.Fatalf("expected minimal PATCH containing only quota=50, got %+v", patches)
	}

	// Stale digest is rejected with KindPreconditionFailed.
	recycleOn := true
	_, err = c.UpdateSharedDrive(ctx, "d-backups", UpdateSharedDriveOptions{
		SambaRecycleEnabled: &recycleOn,
		ExpectedDigest:      digest,
	})
	if !IsKind(err, KindPreconditionFailed) {
		t.Fatalf("expected KindPreconditionFailed for stale digest, got %v", err)
	}

	// Fresh digest updates recycle bin + renames in one PATCH.
	newName := "backups_archive"
	updated2, err := c.UpdateSharedDrive(ctx, "d-backups", UpdateSharedDriveOptions{
		Name:                &newName,
		SambaRecycleEnabled: &recycleOn,
		ExpectedDigest:      DriveDigest(updated),
	})
	if err != nil {
		t.Fatalf("UpdateSharedDrive rename + recycle: %v", err)
	}
	if updated2.Name != newName || updated2.SambaRecycleEnabled == nil || !*updated2.SambaRecycleEnabled {
		t.Fatalf("expected converged name & recycle, got %+v", updated2)
	}

	// No-op update sends 0 additional PATCHes.
	beforeCount := len(srv.DrivePatches())
	if _, err := c.UpdateSharedDrive(ctx, "d-backups", UpdateSharedDriveOptions{
		Name:                &newName,
		QuotaGB:             &lowQuota,
		SambaRecycleEnabled: &recycleOn,
		ExpectedDigest:      DriveDigest(updated2),
	}); err != nil {
		t.Fatalf("no-op UpdateSharedDrive: %v", err)
	}
	if len(srv.DrivePatches()) != beforeCount {
		t.Fatalf("expected 0 PATCHes on no-op update, got %d new", len(srv.DrivePatches())-beforeCount)
	}
}

func TestDeleteDisposableSharedDrivePrefixGuard(t *testing.T) {
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()

	// Empty prefix is rejected immediately before any HTTP call.
	if err := c.DeleteDisposableSharedDrive(ctx, "d-media", ""); !IsKind(err, KindPreconditionFailed) {
		t.Fatalf("expected KindPreconditionFailed for empty prefix, got %v", err)
	}
	// Production drive name without disposable prefix is rejected.
	if err := c.DeleteDisposableSharedDrive(ctx, "d-media", "tfacc_"); !IsKind(err, KindPreconditionFailed) {
		t.Fatalf("expected KindPreconditionFailed for non-matching prefix, got %v", err)
	}
	if len(srv.BatchOperations()) != 0 {
		t.Fatalf("expected 0 batch operations after prefix rejections, got %d", len(srv.BatchOperations()))
	}

	// Create a disposable tfacc_ share and delete it cleanly.
	disposable, err := c.CreateSharedDrive(ctx, "tfacc_disposable_1", "pool-1")
	if err != nil {
		t.Fatalf("CreateSharedDrive disposable: %v", err)
	}
	if err := c.DeleteDisposableSharedDrive(ctx, disposable.ID, "tfacc_"); err != nil {
		t.Fatalf("DeleteDisposableSharedDrive: %v", err)
	}
	if len(srv.BatchOperations()) != 1 || srv.BatchOperations()[0]["action"] != "delete" {
		t.Fatalf("unexpected batch operations: %+v", srv.BatchOperations())
	}
	if _, err := c.DriveByID(ctx, disposable.ID); !errors.Is(err, ErrDriveNotFound) {
		t.Fatalf("expected disposable drive to be deleted, got %v", err)
	}
}

func TestPartialCollectionAndNegativeUsageFailClosed(t *testing.T) {
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()

	// Truncated collection envelope (total=5, len(data)=1) fails closed with KindContractDrift.
	srv.InjectRawBody("/proxy/drive/api/v1/shared", http.StatusOK,
		`{"type":"collection","err":null,"limit":1,"offset":0,"total":5,"data":[{"id":"d-1","name":"One","quota":-1,"usage":0}]}`)
	if _, err := c.ListSharedDrives(ctx); !IsKind(err, KindContractDrift) {
		t.Fatalf("expected KindContractDrift for partial collection, got %v", err)
	}

	// Negative usage in /v1/shared fails closed with KindContractDrift.
	srv.InjectRawBody("/proxy/drive/api/v1/shared", http.StatusOK,
		`{"type":"collection","err":null,"limit":0,"offset":0,"total":1,"data":[{"id":"d-1","name":"One","quota":-1,"usage":-10}]}`)
	if _, err := c.ListSharedDrives(ctx); !IsKind(err, KindContractDrift) {
		t.Fatalf("expected KindContractDrift for negative usage, got %v", err)
	}
}
