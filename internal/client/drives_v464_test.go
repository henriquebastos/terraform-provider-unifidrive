package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func TestListSharedDrivesAndLookupGoldenFixtures(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()

	// Empty prefix or empty/non-prefixed expectedName is rejected immediately before any HTTP call.
	if err := c.DeleteDisposableSharedDrive(ctx, "d-media", "", "tfacc_x"); !IsKind(err, KindPreconditionFailed) {
		t.Fatalf("expected KindPreconditionFailed for empty prefix, got %v", err)
	}
	if err := c.DeleteDisposableSharedDrive(ctx, "d-media", "tfacc_", ""); !IsKind(err, KindPreconditionFailed) {
		t.Fatalf("expected KindPreconditionFailed for empty expectedName, got %v", err)
	}
	if err := c.DeleteDisposableSharedDrive(ctx, "d-media", "tfacc_", "Media"); !IsKind(err, KindPreconditionFailed) {
		t.Fatalf("expected KindPreconditionFailed for expectedName lacking prefix, got %v", err)
	}
	// Production drive name without disposable prefix is rejected.
	if err := c.DeleteDisposableSharedDrive(ctx, "d-media", "tfacc_", "tfacc_media"); !IsKind(err, KindPreconditionFailed) {
		t.Fatalf("expected KindPreconditionFailed for non-matching prefix, got %v", err)
	}
	if len(srv.BatchOperations()) != 0 {
		t.Fatalf("expected 0 batch operations after prefix rejections, got %d", len(srv.BatchOperations()))
	}

	// Create a disposable tfacc_ share and verify a mismatched tfacc_ expectedName is rejected!
	disposable, err := c.CreateSharedDrive(ctx, "tfacc_disposable_1", "pool-1")
	if err != nil {
		t.Fatalf("CreateSharedDrive disposable: %v", err)
	}
	if err := c.DeleteDisposableSharedDrive(ctx, disposable.ID, "tfacc_", "tfacc_different_name"); !IsKind(err, KindPreconditionFailed) {
		t.Fatalf("expected KindPreconditionFailed for mismatched exact disposable name, got %v", err)
	}
	if len(srv.BatchOperations()) != 0 {
		t.Fatalf("expected 0 batch operations after exact name mismatch, got %d", len(srv.BatchOperations()))
	}

	// Exact match deactivates then deletes cleanly (Drive 4.6.4 requires deactivation before delete).
	if err := c.DeleteDisposableSharedDrive(ctx, disposable.ID, "tfacc_", "tfacc_disposable_1"); err != nil {
		t.Fatalf("DeleteDisposableSharedDrive: %v", err)
	}
	ops := srv.BatchOperations()
	if len(ops) != 2 || ops[0]["action"] != "deactivate" || ops[1]["action"] != "delete" {
		t.Fatalf("unexpected batch operations: %+v", ops)
	}
	if _, err := c.DriveByID(ctx, disposable.ID); !errors.Is(err, ErrDriveNotFound) {
		t.Fatalf("expected disposable drive to be deleted, got %v", err)
	}
}

func TestPartialCollectionAndNegativeUsageFailClosed(t *testing.T) {
	t.Parallel()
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
		`{"type":"collection","err":null,"limit":0,"offset":0,"total":1,"data":[{"id":"d-1","name":"One","quota":-1,"usage":-10,"members":[],"groups":[]}]}`)
	if _, err := c.ListSharedDrives(ctx); !IsKind(err, KindContractDrift) {
		t.Fatalf("expected KindContractDrift for negative usage, got %v", err)
	}

	// Blocker 7: collection envelope metadata checks (malformed total, missing total, total < len, non-zero offset).
	badEnvelopes := []struct {
		name string
		body string
	}{
		{"malformed_total", `{"type":"collection","err":null,"total":"bad","offset":0,"data":[]}`},
		{"missing_total", `{"type":"collection","err":null,"offset":0,"data":[]}`},
		{"negative_total", `{"type":"collection","err":null,"total":-1,"offset":0,"data":[]}`},
		{"total_lt_len", `{"type":"collection","err":null,"total":0,"offset":0,"data":[{"id":"d-1","name":"One","quota":-1,"usage":0,"members":[],"groups":[]}]}`},
		{"nonzero_offset", `{"type":"collection","err":null,"total":0,"offset":10,"data":[]}`},
	}
	for _, tc := range badEnvelopes {
		t.Run(tc.name, func(t *testing.T) {
			srv.InjectRawBody("/proxy/drive/api/v1/shared", http.StatusOK, tc.body)
			if _, err := c.ListSharedDrives(ctx); !IsKind(err, KindContractDrift) {
				t.Fatalf("%s: expected KindContractDrift, got %v", tc.name, err)
			}
		})
	}
}

func TestEncryptionErrorsNeverLeakCredentialsAcrossStatuses(t *testing.T) {
	t.Parallel()
	const (
		secretPass  = "pool-pw-echo-98765" //nolint:gosec // G101: synthetic redaction test fixture
		shortBearer = "tok999"
	)
	for _, status := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError} {
		t.Run("pool_auth_"+http.StatusText(status), func(t *testing.T) {
			srv := testnas.New(t, testnas.WithDrives([]testnas.Drive{}))
			srv.InjectMethodRawBody(http.MethodPost, "/proxy/drive/api/v1/encryption/storage/pools/pool-1/auth", status,
				`{"err":{"code":"ECHO_`+secretPass+`","msg":"rejected password `+secretPass+`"}}`)
			c := newTestClient(t, srv, testnas.DefaultPassword)
			_, err := c.CreateSharedDriveWithOptions(context.Background(), CreateSharedDriveOptions{
				Name:                   "enc_leak_auth",
				QuotaGB:                100,
				Security:               SecurityEncryption,
				EncryptionPoolPassword: secretPass,
			})
			if err == nil {
				t.Fatalf("status %d: expected error", status)
			}
			if strings.Contains(err.Error(), secretPass) {
				t.Fatalf("status %d: pool password leaked in error: %v", status, err)
			}
		})

		t.Run("encrypted_post_shared_"+http.StatusText(status), func(t *testing.T) {
			srv := testnas.New(t, testnas.WithDrives([]testnas.Drive{}))
			srv.InjectMethodRawBody(http.MethodPost, "/proxy/drive/api/v1/encryption/storage/pools/pool-1/auth", http.StatusOK,
				`{"type":"single","err":null,"data":{"accessToken":"`+shortBearer+`"}}`)
			srv.InjectMethodRawBody(http.MethodPost, "/proxy/drive/api/v1/shared", status,
				`{"err":{"code":"BAD_`+shortBearer+`","msg":"failed with token `+shortBearer+` and pass `+secretPass+`"}}`)
			c := newTestClient(t, srv, testnas.DefaultPassword)
			_, err := c.CreateSharedDriveWithOptions(context.Background(), CreateSharedDriveOptions{
				Name:                   "enc_leak_post",
				QuotaGB:                100,
				Security:               SecurityEncryption,
				EncryptionPoolPassword: secretPass,
			})
			if err == nil {
				t.Fatalf("status %d: expected error", status)
			}
			if strings.Contains(err.Error(), shortBearer) || strings.Contains(err.Error(), secretPass) {
				t.Fatalf("status %d: credential leaked in encrypted POST /shared error: %v", status, err)
			}
		})
	}
}

func TestSharedInventoryStrictValidationAndConflictRejection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Blocker 4: missing/null members/groups, duplicate principals, and invalid roles fail closed.
	badSharedBodies := []struct {
		name string
		body string
	}{
		{"missing_members", `{"type":"collection","err":null,"total":1,"offset":0,"data":[{"id":"d-media","name":"Media","quota":-1,"usage":0,"groups":[]}]}`},
		{"null_members", `{"type":"collection","err":null,"total":1,"offset":0,"data":[{"id":"d-media","name":"Media","quota":-1,"usage":0,"members":null,"groups":[]}]}`},
		{"missing_groups", `{"type":"collection","err":null,"total":1,"offset":0,"data":[{"id":"d-media","name":"Media","quota":-1,"usage":0,"members":[]}]}`},
		{"null_groups", `{"type":"collection","err":null,"total":1,"offset":0,"data":[{"id":"d-media","name":"Media","quota":-1,"usage":0,"members":[],"groups":null}]}`},
		{"dup_member", `{"type":"collection","err":null,"total":1,"offset":0,"data":[{"id":"d-media","name":"Media","quota":-1,"usage":0,"members":[{"id":"u1","role":"editor"},{"id":"u1","role":"viewer"}],"groups":[]}]}`},
		{"invalid_role", `{"type":"collection","err":null,"total":1,"offset":0,"data":[{"id":"d-media","name":"Media","quota":-1,"usage":0,"members":[{"id":"u1","role":"bogus"}],"groups":[]}]}`},
	}
	for _, tc := range badSharedBodies {
		t.Run(tc.name, func(t *testing.T) {
			srv := testnas.New(t)
			srv.InjectRawBody("/proxy/drive/api/v1/shared", http.StatusOK, tc.body)
			c := newTestClient(t, srv, testnas.DefaultPassword)
			if _, err := c.ListSharedDrives(ctx); !IsKind(err, KindContractDrift) {
				t.Fatalf("%s: expected KindContractDrift, got %v", tc.name, err)
			}
		})
	}

	// Blocker 5: contradictory /drives vs /shared inventories (type, name, storagePoolId, or shared-only) fail closed.
	conflictCases := []struct {
		name   string
		id     string
		shared string
	}{
		{
			"personal_in_drives_but_in_shared",
			"d-personal",
			`{"type":"collection","err":null,"total":1,"offset":0,"data":[{"id":"d-personal","name":"jdoe","quota":-1,"usage":0,"members":[],"groups":[]}]}`,
		},
		{
			"name_mismatch",
			"d-media",
			`{"type":"collection","err":null,"total":1,"offset":0,"data":[{"id":"d-media","name":"OtherName","storagePoolId":"pool-1","quota":-1,"usage":0,"members":[],"groups":[]}]}`,
		},
		{
			"pool_mismatch",
			"d-media",
			`{"type":"collection","err":null,"total":1,"offset":0,"data":[{"id":"d-media","name":"Media","storagePoolId":"pool-other","quota":-1,"usage":0,"members":[],"groups":[]}]}`,
		},
		{
			"shared_only_missing_from_drives",
			"d-ghost",
			`{"type":"collection","err":null,"total":1,"offset":0,"data":[{"id":"d-ghost","name":"Ghost","storagePoolId":"pool-1","quota":-1,"usage":0,"members":[],"groups":[]}]}`,
		},
	}
	for _, tc := range conflictCases {
		t.Run(tc.name, func(t *testing.T) {
			srv := testnas.New(t)
			srv.InjectRawBody("/proxy/drive/api/v1/shared", http.StatusOK, tc.shared)
			c := newTestClient(t, srv, testnas.DefaultPassword)
			if _, err := c.SharedDriveByID(ctx, tc.id); !IsKind(err, KindContractDrift) {
				t.Fatalf("%s: expected KindContractDrift, got %v", tc.name, err)
			}
		})
	}
}

func TestUpdateSharedDriveUnknownUsageBlockedAndExplicitZeroAllowed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Missing usage on both /drives and /shared -> UsageKnown == false -> finite quota rejected unless AllowBelowUsage.
	srv := testnas.New(t)
	srv.InjectMethodRawBody(http.MethodGet, "/proxy/drive/api/v1/drives", http.StatusOK,
		`{"drives":[{"id":"d-1","name":"Share1","type":"shared","status":"active","quota":-1,"nfsIsolated":false,"storagePoolId":"pool-1","protections":{"encryptionStatus":"unencrypted"}}]}`)
	srv.InjectMethodRawBody(http.MethodGet, "/proxy/drive/api/v1/shared", http.StatusOK,
		`{"type":"collection","err":null,"total":1,"offset":0,"data":[{"id":"d-1","name":"Share1","status":"active","quota":-1,"nfsIsolated":false,"storagePoolId":"pool-1","security":"none","encryptionStatus":"unencrypted","members":[],"groups":[]}]}`)
	c := newTestClient(t, srv, testnas.DefaultPassword)

	q := int64(100)
	_, err := c.UpdateSharedDrive(ctx, "d-1", UpdateSharedDriveOptions{QuotaGB: &q})
	if !IsKind(err, KindPreconditionFailed) {
		t.Fatalf("expected KindPreconditionFailed when usage is omitted, got %v", err)
	}

	// Explicit usage: 0 -> UsageKnown == true -> finite quota allowed without AllowBelowUsage.
	srvZero := testnas.New(t, testnas.WithDrives([]testnas.Drive{
		{
			ID:                  "d-zero",
			Name:                "ZeroShare",
			Type:                "shared",
			Status:              "active",
			Quota:               -1,
			Usage:               0,
			NFSIsolated:         testnas.BoolPtr(false),
			StoragePoolID:       "pool-1",
			Protections:         testnas.Protections{EncryptionStatus: "unencrypted"},
			SambaRecycleEnabled: testnas.BoolPtr(false),
			Security:            "none",
			ACL:                 &testnas.DriveACLInfo{State: "rbac", Status: "idle"},
		},
	}))
	cZero := newTestClient(t, srvZero, testnas.DefaultPassword)
	updated, err := cZero.UpdateSharedDrive(ctx, "d-zero", UpdateSharedDriveOptions{QuotaGB: &q})
	if err != nil {
		t.Fatalf("expected explicit usage=0 to allow finite quota, got %v", err)
	}
	if !updated.UsageKnown || updated.Usage != 0 || updated.Quota != 100 {
		t.Fatalf("unexpected updated drive: %+v", updated)
	}
}

func TestCreateAndUpdateConvergenceChecksEncryptionAndGrants(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Blocker 8a: encrypted create readback reports security="none" -> KindContractDrift with CreatedID preserved.
	srv := testnas.New(t, testnas.WithDrives([]testnas.Drive{}))
	srv.InjectMethodRawBody(http.MethodGet, "/proxy/drive/api/v1/shared", http.StatusOK,
		`{"type":"collection","err":null,"total":1,"offset":0,"data":[{"id":"d-new-1","name":"vault_drift","status":"active","quota":100,"usage":0,"nfsIsolated":false,"storagePoolId":"pool-1","security":"none","encryptionStatus":"unencrypted","members":[],"groups":[]}]}`)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	_, err := c.CreateSharedDriveWithOptions(ctx, CreateSharedDriveOptions{
		Name:                   "vault_drift",
		QuotaGB:                100,
		Security:               SecurityEncryption,
		EncryptionPoolPassword: testnas.DefaultPoolEncryptionPassword,
	})
	var ce *Error
	if !errors.As(err, &ce) || ce.Kind != KindContractDrift || ce.CreatedID != "d-new-1" {
		t.Fatalf("expected KindContractDrift with CreatedID=d-new-1 on security mismatch, got %v", err)
	}

	// Blocker 8b: PATCH readback reports unexpected implicit encryption change -> KindContractDrift.
	var patched atomic.Bool
	encFlipSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/auth/login":
			http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "sess-1", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			w.Header().Set("X-CSRF-Token", "csrf-1")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"username":"terraform"}`))
		case r.URL.Path == "/proxy/drive/api/v1/drives":
			enc, quotaStr := "unencrypted", "-1"
			if patched.Load() {
				enc, quotaStr = "encrypted", "200"
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"drives":[{"id":"d-1","name":"Media","type":"shared","status":"active","quota":` + quotaStr + `,"usage":0,"nfsIsolated":false,"storagePoolId":"pool-1","protections":{"encryptionStatus":"` + enc + `"}}]}`))
		case r.URL.Path == "/proxy/drive/api/v1/shared":
			sec, enc, quotaStr := "none", "unencrypted", "-1"
			if patched.Load() {
				sec, enc, quotaStr = "encryption", "encrypted", "200"
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"type":"collection","err":null,"total":1,"offset":0,"data":[{"id":"d-1","name":"Media","status":"active","quota":` + quotaStr + `,"usage":0,"nfsIsolated":false,"storagePoolId":"pool-1","security":"` + sec + `","encryptionStatus":"` + enc + `","members":[],"groups":[]}]}`))
		case r.URL.Path == "/proxy/drive/api/v1/shared/Media" && r.Method == http.MethodPatch:
			patched.Store(true)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"type":"single","data":null,"err":null}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer encFlipSrv.Close()
	cFlip, err := New(Config{URL: encFlipSrv.URL, Username: "terraform", Password: "secret", InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	q200 := int64(200)
	if _, err := cFlip.UpdateSharedDrive(ctx, "d-1", UpdateSharedDriveOptions{QuotaGB: &q200}); !IsKind(err, KindContractDrift) {
		t.Fatalf("expected KindContractDrift when PATCH readback shows unexpected encryption transition, got %v", err)
	}
	// Verify create with dropped atomic members fails with KindContractDrift + CreatedID.
	srv3 := testnas.New(t, testnas.WithDrives([]testnas.Drive{}))
	srv3.InjectMethodRawBody(http.MethodGet, "/proxy/drive/api/v1/shared", http.StatusOK,
		`{"type":"collection","err":null,"total":1,"offset":0,"data":[{"id":"d-new-1","name":"priv_dropped","status":"active","quota":-1,"usage":0,"nfsIsolated":false,"storagePoolId":"pool-1","security":"none","encryptionStatus":"unencrypted","members":[],"groups":[]}]}`)
	c3 := newTestClient(t, srv3, testnas.DefaultPassword)
	_, err = c3.CreateSharedDriveWithOptions(ctx, CreateSharedDriveOptions{
		Name:     "priv_dropped",
		QuotaGB:  -1,
		Security: SecurityNone,
		Members:  []DriveMember{{ID: "u-1", Role: RoleEditor}},
	})
	if !errors.As(err, &ce) || ce.Kind != KindContractDrift || ce.CreatedID != "d-new-1" {
		t.Fatalf("expected KindContractDrift with CreatedID=d-new-1 when NAS dropped initial members, got %v", err)
	}
}

func TestResidualGuardsSharedTypeAndCreateConvergence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. ListSharedDrives rejects non-"shared" type in /shared.
	srv := testnas.New(t)
	srv.InjectMethodRawBody(http.MethodGet, "/proxy/drive/api/v1/shared", http.StatusOK,
		`{"type":"collection","err":null,"total":1,"offset":0,"data":[{"id":"d-media","name":"Media","type":"personal","status":"active","quota":-1,"usage":0,"nfsIsolated":false,"storagePoolId":"pool-1","security":"none","encryptionStatus":"unencrypted","sambaRecycleEnabled":false,"members":[],"groups":[]}]}`)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	if _, err := c.ListSharedDrives(ctx); !IsKind(err, KindContractDrift) {
		t.Fatalf("expected KindContractDrift for non-shared type in /shared, got %v", err)
	}

	// 2. mergeDriveWithShared rejects non-empty shared.Type != "shared".
	if _, err := mergeDriveWithShared(
		Drive{ID: "d-1", Name: "Media", Type: "shared", StoragePoolID: "pool-1"},
		Drive{ID: "d-1", Name: "Media", Type: "personal", StoragePoolID: "pool-1"},
	); !IsKind(err, KindContractDrift) {
		t.Fatalf("expected KindContractDrift for non-shared shared.Type in mergeDriveWithShared, got %v", err)
	}

	// 3. verifyCreatedDriveConvergence rejects sambaRecycleEnabled=true when wantRecycle=false,
	//    and rejects encryptionStatus="encrypted" when wantSecurity="none".
	tBool := true
	fBool := false
	if err := verifyCreatedDriveConvergence(
		Drive{ID: "d-1", Name: "a", Security: SecurityNone, EncryptionStatus: "unencrypted", Quota: -1, SambaRecycleEnabled: &tBool},
		SecurityNone, -1, false, nil, nil,
	); !IsKind(err, KindContractDrift) {
		t.Fatalf("expected KindContractDrift when sambaRecycleEnabled=true but wantRecycle=false, got %v", err)
	}
	if err := verifyCreatedDriveConvergence(
		Drive{ID: "d-1", Name: "a", Security: SecurityNone, EncryptionStatus: "unencrypted", Quota: -1, SambaRecycleEnabled: nil},
		SecurityNone, -1, false, nil, nil,
	); !IsKind(err, KindContractDrift) {
		t.Fatalf("expected KindContractDrift when sambaRecycleEnabled is omitted on readback, got %v", err)
	}
	if err := verifyCreatedDriveConvergence(
		Drive{ID: "d-1", Name: "a", Security: SecurityNone, EncryptionStatus: "encrypted", Quota: -1, SambaRecycleEnabled: &fBool},
		SecurityNone, -1, false, nil, nil,
	); !IsKind(err, KindContractDrift) {
		t.Fatalf("expected KindContractDrift when encryptionStatus=encrypted but wantSecurity=none, got %v", err)
	}
}
