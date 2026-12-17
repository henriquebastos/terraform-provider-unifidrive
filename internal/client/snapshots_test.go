package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func TestGetSharedDriveSnapshotStateGoldenFixtures(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	srv.InjectRawBody("/proxy/drive/api/v1/drives", http.StatusOK, loadSessionFixture(t, filepath.Join("fixtures", "v1_drives.json")))
	srv.InjectRawBody("/proxy/drive/api/v1/systems/snapshot", http.StatusOK, loadSessionFixture(t, filepath.Join("fixtures", "v1_systems_snapshot.json")))
	srv.InjectRawBody("/proxy/drive/api/v1/snapshots/shared/Shared_Drive_Example", http.StatusOK, loadSessionFixture(t, filepath.Join("extra", "v1_snapshots_shared_example.json")))

	c := newTestClient(t, srv, testnas.DefaultPassword)
	st, err := c.GetSharedDriveSnapshotState(context.Background(), "77777777-7777-4777-8777-777777777777")
	if err != nil {
		t.Fatalf("GetSharedDriveSnapshotState: %v", err)
	}
	if st.DriveName != "Shared_Drive_Example" || st.Policy.Enabled || st.Policy.MaxSnapshots != 0 || st.ExistingCount != 0 || st.LockedCount != 0 {
		t.Fatalf("unexpected snapshot state from golden fixtures: %+v", st)
	}
}

func TestPutSharedDriveSnapshotPolicyPruneGuardAndNoDelete(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	srv.MutateDrive("d-media", func(d *testnas.Drive) {
		d.Snapshot = &testnas.DriveSnapshotConfig{
			SettingID:        "snap-setting-media",
			Enabled:          true,
			MaxCount:         16,
			LastSnapshotTime: "2026-01-05T02:00:00Z",
			Schedule: testnas.SnapshotSchedule{
				Enable:       true,
				Weekdays:     "*",
				FirstRunTime: "02:00",
				LastRunTime:  "02:00",
				Interval:     0,
			},
			Records: []testnas.SnapshotRecord{
				{ID: "s1", CreatedAt: "2026-01-01T02:00:00Z", Locked: false},
				{ID: "s2", CreatedAt: "2026-01-02T02:00:00Z", Locked: true},
				{ID: "s3", CreatedAt: "2026-01-03T02:00:00Z", Locked: false},
				{ID: "s4", CreatedAt: "2026-01-04T02:00:00Z", Locked: false},
				{ID: "s5", CreatedAt: "2026-01-05T02:00:00Z", Locked: false},
			},
		}
	})

	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()

	live, err := c.GetSharedDriveSnapshotState(ctx, "d-media")
	if err != nil {
		t.Fatalf("GetSharedDriveSnapshotState: %v", err)
	}
	if live.ExistingCount != 5 || live.LockedCount != 1 || live.LatestTimestamp != "2026-01-05T02:00:00Z" {
		t.Fatalf("unexpected live snapshot state: %+v", live)
	}
	digest := SnapshotPolicyDigest("d-media", live.Policy)

	// Validation rejections: enabled=false (destructive), out-of-range maxSnapshots, malformed schedule.
	invalidPolicies := []SnapshotPolicy{
		{Enabled: false, MaxSnapshots: 16},
		{Enabled: true, MaxSnapshots: 0},
		{Enabled: true, MaxSnapshots: 257},
		{Enabled: true, MaxSnapshots: 16, Schedule: SnapshotSchedule{Enable: true, Weekdays: "*", FirstRunTime: "25:00"}},
		{Enabled: true, MaxSnapshots: 16, Schedule: SnapshotSchedule{Enable: true, Weekdays: "9", FirstRunTime: "02:00"}},
		{Enabled: true, MaxSnapshots: 16, Schedule: SnapshotSchedule{Enable: true, Monthdays: "0", FirstRunTime: "02:00"}},
		{Enabled: true, MaxSnapshots: 16, Schedule: SnapshotSchedule{Enable: true, FirstRunTime: "02:00"}},
		{Enabled: true, MaxSnapshots: 16, Schedule: SnapshotSchedule{Enable: true, Weekdays: "*", FirstRunTime: "10:00", LastRunTime: "08:00"}},
		{Enabled: true, MaxSnapshots: 16, Schedule: SnapshotSchedule{Enable: false, Weekdays: "*", FirstRunTime: "00:00", LastRunTime: "23:59", Interval: 721}},
		{Enabled: true, MaxSnapshots: 16, Schedule: SnapshotSchedule{Enable: false, Weekdays: "*", FirstRunTime: "00:00", LastRunTime: "23:59", Interval: 1440}},
	}
	for i, bad := range invalidPolicies {
		if _, err := c.PutSharedDriveSnapshotPolicy(ctx, "d-media", bad, SnapshotApplyOptions{}); !IsKind(err, KindUnsupported) {
			t.Fatalf("invalid policy[%d]: expected KindUnsupported, got %v", i, err)
		}
	}

	// CRITICAL NON-DESTRUCTIVE GUARD: lowering maxSnapshots below existing count (3 < 5)
	// MUST be rejected with KindPreconditionFailed when AllowPruneExistingSnapshots is false.
	lowerPolicy := live.Policy
	lowerPolicy.MaxSnapshots = 3
	_, err = c.PutSharedDriveSnapshotPolicy(ctx, "d-media", lowerPolicy, SnapshotApplyOptions{
		ExpectedDigest:              digest,
		AllowPruneExistingSnapshots: false,
	})
	if !IsKind(err, KindPreconditionFailed) {
		t.Fatalf("expected KindPreconditionFailed when lowering maxSnapshots below existing count, got %v", err)
	}
	if len(srv.SnapshotSettingUpdates()) != 0 {
		t.Fatalf("expected 0 PUTs when prune guard blocked, got %d", len(srv.SnapshotSettingUpdates()))
	}

	// Taking a new snapshot on the NAS (changing count/timestamp) does NOT break SnapshotPolicyDigest.
	srv.MutateDrive("d-media", func(d *testnas.Drive) {
		d.Snapshot.Records = append(d.Snapshot.Records, testnas.SnapshotRecord{
			ID: "s6", CreatedAt: "2026-01-06T02:00:00Z", Locked: false,
		})
		d.Snapshot.LastSnapshotTime = "2026-01-06T02:00:00Z"
	})

	// Explicit opt-in AllowPruneExistingSnapshots=true succeeds and prunes oldest UNLOCKED snapshots.
	pruned, err := c.PutSharedDriveSnapshotPolicy(ctx, "d-media", lowerPolicy, SnapshotApplyOptions{
		ExpectedDigest:              digest,
		AllowPruneExistingSnapshots: true,
	})
	if err != nil {
		t.Fatalf("PutSharedDriveSnapshotPolicy with AllowPruneExistingSnapshots=true: %v", err)
	}
	if pruned.Policy.MaxSnapshots != 3 || pruned.ExistingCount != 3 || pruned.LockedCount != 1 {
		t.Fatalf("expected converged max=3, existing=3, locked=1, got %+v", pruned)
	}

	// Stale digest rejected with KindPreconditionFailed.
	if _, err := c.PutSharedDriveSnapshotPolicy(ctx, "d-media", lowerPolicy, SnapshotApplyOptions{ExpectedDigest: digest}); !IsKind(err, KindPreconditionFailed) {
		t.Fatalf("expected KindPreconditionFailed for stale snapshot policy digest, got %v", err)
	}

	// Disabling scheduling uses PUT with enabled=true, schedule.enable=false — NEVER DELETE!
	pausePolicy := SnapshotPolicy{
		Enabled:      true,
		MaxSnapshots: 3,
		Schedule:     SnapshotSchedule{Enable: false},
	}
	paused, err := c.PutSharedDriveSnapshotPolicy(ctx, "d-media", pausePolicy, SnapshotApplyOptions{
		ExpectedDigest: SnapshotPolicyDigest("d-media", pruned.Policy),
	})
	if err != nil {
		t.Fatalf("PutSharedDriveSnapshotPolicy pause schedule: %v", err)
	}
	if !paused.Policy.Enabled || paused.Policy.Schedule.Enable || paused.ExistingCount != 3 {
		t.Fatalf("expected enabled=true, schedule.enable=false, 3 snapshots preserved, got %+v", paused)
	}
	if len(srv.SnapshotSettingDeletes()) != 0 {
		t.Fatalf("client MUST NEVER call DELETE /snapshot-settings/shared/:name, got %v", srv.SnapshotSettingDeletes())
	}
}

func TestSnapshotBlockers2And9NameMismatchAndMissingSchedule(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Blocker 2: mismatched sharedDrive.name between /drives and /systems/snapshot fails closed before PUT/list.
	t.Run("name_mismatch_between_drives_and_systems_snapshot", func(t *testing.T) {
		srv := testnas.New(t)
		srv.InjectRawBody("/proxy/drive/api/v1/systems/snapshot", http.StatusOK,
			`{"type":"single","err":null,"data":{"personal":[],"shared":[{"settingId":null,"totalCount":0,"lockedCount":0,"maxCount":0,"schedule":{"enable":false,"weekdays":"","monthdays":"","firstRunTime":"","lastRunTime":"","interval":0},"sharedDrive":{"id":"d-media","name":"Renamed_Externally","status":"active"}}]}}`)
		c := newTestClient(t, srv, testnas.DefaultPassword)
		if _, err := c.GetSharedDriveSnapshotState(ctx, "d-media"); !IsKind(err, KindContractDrift) {
			t.Fatalf("expected KindContractDrift on snapshot drive name mismatch, got %v", err)
		}
		_, err := c.PutSharedDriveSnapshotPolicy(ctx, "d-media", SnapshotPolicy{
			Enabled:      true,
			MaxSnapshots: 8,
			Schedule:     SnapshotSchedule{Enable: false},
		}, SnapshotApplyOptions{})
		if !IsKind(err, KindContractDrift) {
			t.Fatalf("expected KindContractDrift before PUT on name mismatch, got %v", err)
		}
		if len(srv.SnapshotSettingUpdates()) != 0 {
			t.Fatalf("expected 0 PUTs on name mismatch, got %d", len(srv.SnapshotSettingUpdates()))
		}
	})

	// Blocker 9: enabled snapshot policy missing schedule or schedule.enable fails closed with KindContractDrift.
	for _, tc := range []struct {
		name string
		body string
	}{
		{
			"missing_schedule_object",
			`{"type":"single","err":null,"data":{"personal":[],"shared":[{"settingId":"set-1","totalCount":0,"lockedCount":0,"maxCount":8,"sharedDrive":{"id":"d-media","name":"Media","status":"active"}}]}}`,
		},
		{
			"missing_schedule_enable",
			`{"type":"single","err":null,"data":{"personal":[],"shared":[{"settingId":"set-1","totalCount":0,"lockedCount":0,"maxCount":8,"schedule":{"weekdays":"*"},"sharedDrive":{"id":"d-media","name":"Media","status":"active"}}]}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := testnas.New(t)
			srv.InjectRawBody("/proxy/drive/api/v1/systems/snapshot", http.StatusOK, tc.body)
			c := newTestClient(t, srv, testnas.DefaultPassword)
			if _, err := c.GetSharedDriveSnapshotState(ctx, "d-media"); !IsKind(err, KindContractDrift) {
				t.Fatalf("%s: expected KindContractDrift, got %v", tc.name, err)
			}
		})
	}
}

func TestPutSnapshotPolicyRejectsPostPutDuplicateDriveName(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var putSent bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/auth/login":
			http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "sess-1", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			w.Header().Set("X-CSRF-Token", "csrf-1")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"username":"terraform"}`))
		case r.URL.Path == "/proxy/drive/api/v1/drives":
			w.WriteHeader(http.StatusOK)
			if !putSent {
				_, _ = w.Write([]byte(`{"drives":[{"id":"d-media","name":"Media","type":"shared","status":"active","quota":-1,"usage":0,"storagePoolId":"pool-1"}]}`))
				return
			}
			// After PUT, another shared drive also holds the same name.
			_, _ = w.Write([]byte(`{"drives":[{"id":"d-media","name":"Media","type":"shared","status":"active","quota":-1,"usage":0,"storagePoolId":"pool-1"},{"id":"d-dup","name":"media","type":"shared","status":"active","quota":-1,"usage":0,"storagePoolId":"pool-1"}]}`))
		case r.URL.Path == "/proxy/drive/api/v1/systems/snapshot":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"type":"single","err":null,"data":{"personal":[],"shared":[{"settingId":null,"totalCount":0,"lockedCount":0,"maxCount":0,"schedule":{"enable":false,"weekdays":"","monthdays":"","firstRunTime":"","lastRunTime":"","interval":0},"sharedDrive":{"id":"d-media","name":"Media","status":"active"}}]}}`))
		case r.URL.Path == "/proxy/drive/api/v1/snapshots/shared/Media":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"type":"collection","err":null,"total":0,"offset":0,"data":[]}`))
		case r.URL.Path == "/proxy/drive/api/v1/snapshot-settings/shared/Media" && r.Method == http.MethodPut:
			putSent = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"type":"single","err":null,"data":null}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c, err := New(Config{URL: srv.URL, Username: "terraform", Password: "secret", InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.PutSharedDriveSnapshotPolicy(ctx, "d-media", SnapshotPolicy{
		Enabled:      true,
		MaxSnapshots: 7,
		Schedule:     SnapshotSchedule{Enable: false},
	}, SnapshotApplyOptions{})
	if !IsKind(err, KindContractDrift) {
		t.Fatalf("expected KindContractDrift when post-PUT /drives contains duplicate shared drive name, got %v", err)
	}
}
