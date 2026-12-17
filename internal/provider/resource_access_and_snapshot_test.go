package provider

import (
	"fmt"
	"net/http"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func TestSharedDriveAccessPolicyLifecycleDriftAndExclusivity(t *testing.T) {
	t.Parallel()
	const (
		ownerID    = "44444444-4444-4444-8444-444444444444"
		aliceID    = "66666666-6666-4666-8666-666666666666"
		engGroupID = "77777777-7777-4777-8777-777777777777"
	)
	srv := startNAS(t)
	// Seed a clean drive with NO NFS exports for exclusivity proof checks.
	srv.SetDrives(append(srv.Drives(), testnas.Drive{
		ID:                  "d-private",
		Name:                "private_models",
		Type:                "shared",
		Status:              "active",
		Quota:               -1,
		Usage:               1024,
		NFSIsolated:         testnas.BoolPtr(false),
		StoragePoolID:       "pool-1",
		SambaRecycleEnabled: testnas.BoolPtr(false),
		Security:            "none",
		Protections:         testnas.Protections{EncryptionStatus: "unencrypted"},
		ACL:                 &testnas.DriveACLInfo{State: "rbac", Status: "idle"},
	}))

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			// 1. require_exclusivity_proof = true fails on d-media because d-media has an active NFS export!
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive_access_policy" "media" {
  shared_drive_id           = "d-media"
  members                   = []
  groups                    = []
  require_exclusivity_proof = true
}
`,
				ExpectError: regexp.MustCompile(`Exclusivity proof failed[\s\S]*active NFS exports`),
			},
			// 2. Create authoritative policy on d-private with require_exclusivity_proof = true.
			{
				Config: providerConfig(srv) + fmt.Sprintf(`
resource "unifidrive_shared_drive_access_policy" "priv" {
  shared_drive_id           = "d-private"
  require_exclusivity_proof = true
  members = [
    { user_id = %q, role = "editor" },
    { user_id = %q, role = "admin" },
  ]
  groups = [
    { group_id = %q, role = "viewer" },
  ]
}
`, aliceID, ownerID, engGroupID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("unifidrive_shared_drive_access_policy.priv", "id", "d-private"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_access_policy.priv", "exclusivity_verifiable", "true"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_access_policy.priv", "public_link_count", "0"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_access_policy.priv", "nfs_export_clients.#", "0"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_access_policy.priv", "implicit_admin_ids.0", ownerID),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_access_policy.priv", "smb_enabled", "true"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_access_policy.priv", "time_machine_enabled", "true"),
				),
			},
			// 3. Reordering members produces ZERO diff!
			{
				Config: providerConfig(srv) + fmt.Sprintf(`
resource "unifidrive_shared_drive_access_policy" "priv" {
  shared_drive_id           = "d-private"
  require_exclusivity_proof = true
  members = [
    { user_id = %q, role = "admin" },
    { user_id = %q, role = "editor" },
  ]
  groups = [
    { group_id = %q, role = "viewer" },
  ]
}
`, ownerID, aliceID, engGroupID),
				PlanOnly: true,
			},
			// 4. External UI grant injected on NAS appears as drift (ExpectNonEmptyPlan).
			{
				PreConfig: func() {
					srv.MutateDrive("d-private", func(d *testnas.Drive) {
						d.Members = append(d.Members, testnas.DriveMember{ID: "u-rogue", Role: "viewer"})
					})
				},
				Config: providerConfig(srv) + fmt.Sprintf(`
resource "unifidrive_shared_drive_access_policy" "priv" {
  shared_drive_id           = "d-private"
  require_exclusivity_proof = true
  members = [
    { user_id = %q, role = "editor" },
    { user_id = %q, role = "admin" },
  ]
  groups = [
    { group_id = %q, role = "viewer" },
  ]
}
`, aliceID, ownerID, engGroupID),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			// 5. Re-applying reconciles away u-rogue!
			{
				Config: providerConfig(srv) + fmt.Sprintf(`
resource "unifidrive_shared_drive_access_policy" "priv" {
  shared_drive_id           = "d-private"
  require_exclusivity_proof = true
  members = [
    { user_id = %q, role = "editor" },
    { user_id = %q, role = "admin" },
  ]
  groups = [
    { group_id = %q, role = "viewer" },
  ]
}
`, aliceID, ownerID, engGroupID),
				Check: func(*terraform.State) error {
					for _, d := range srv.Drives() {
						if d.ID == "d-private" {
							for _, m := range d.Members {
								if m.ID == "u-rogue" {
									return fmt.Errorf("expected u-rogue to be revoked by authoritative policy")
								}
							}
							if len(d.Members) != 2 || len(d.Groups) != 1 {
								return fmt.Errorf("unexpected members/groups after reconcile: %+v / %+v", d.Members, d.Groups)
							}
						}
					}
					return nil
				},
			},
			// 6. Changing shared_drive_id is rejected.
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive_access_policy" "priv" {
  shared_drive_id = "d-backups"
  members         = []
  groups          = []
}
`,
				ExpectError: regexp.MustCompile(`shared_drive_id is immutable`),
			},
			// 7. Import by shared_drive_id works cleanly.
			{
				ResourceName:            "unifidrive_shared_drive_access_policy.priv",
				ImportState:             true,
				ImportStateId:           "d-private",
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"require_exclusivity_proof"},
			},
		},
	})

	// Destroy at end of UnitTest is detach-only: NAS members & groups MUST remain untouched!
	for _, d := range srv.Drives() {
		if d.ID == "d-private" {
			if len(d.Members) != 2 || len(d.Groups) != 1 {
				t.Fatalf("expected detach-only Delete to preserve NAS grants, got members=%+v groups=%+v", d.Members, d.Groups)
			}
		}
	}
}

func TestSharedDriveAccessGrantSurgicalLifecycleAndVanishedParentDelete(t *testing.T) {
	t.Parallel()
	const (
		aliceID    = "66666666-6666-4666-8666-666666666666"
		engGroupID = "77777777-7777-4777-8777-777777777777"
	)
	srv := startNAS(t)
	// Seed an unmanaged external grant that MUST be preserved across all grant operations.
	srv.MutateDrive("d-media", func(d *testnas.Drive) {
		d.Members = []testnas.DriveMember{{ID: "u-external", Role: "owner"}}
	})

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			// 1. Create surgical user + group grants while preserving u-external.
			{
				Config: providerConfig(srv) + fmt.Sprintf(`
resource "unifidrive_shared_drive_access_grant" "alice" {
  shared_drive_id = "d-media"
  principal_type  = "user"
  principal_id    = %q
  role            = "editor"
}

resource "unifidrive_shared_drive_access_grant" "eng" {
  shared_drive_id = "d-media"
  principal_type  = "group"
  principal_id    = %q
  role            = "viewer"
}
`, aliceID, engGroupID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("unifidrive_shared_drive_access_grant.alice", "id", "d-media:user:"+aliceID),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_access_grant.eng", "id", "d-media:group:"+engGroupID),
					func(*terraform.State) error {
						for _, d := range srv.Drives() {
							if d.ID == "d-media" {
								if len(d.Members) != 2 || len(d.Groups) != 1 {
									return fmt.Errorf("expected u-external + alice + eng, got members=%+v groups=%+v", d.Members, d.Groups)
								}
							}
						}
						return nil
					},
				),
			},
			// 2. External single-grant revocation triggers recreate plan (while parent drive still exists).
			{
				PreConfig: func() {
					srv.MutateDrive("d-media", func(d *testnas.Drive) {
						d.Groups = nil
					})
				},
				Config: providerConfig(srv) + fmt.Sprintf(`
resource "unifidrive_shared_drive_access_grant" "alice" {
  shared_drive_id = "d-media"
  principal_type  = "user"
  principal_id    = %q
  role            = "editor"
}

resource "unifidrive_shared_drive_access_grant" "eng" {
  shared_drive_id = "d-media"
  principal_type  = "group"
  principal_id    = %q
  role            = "viewer"
}
`, aliceID, engGroupID),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			// 3. Re-apply restores group grant & updates alice role editor -> admin.
			{
				Config: providerConfig(srv) + fmt.Sprintf(`
resource "unifidrive_shared_drive_access_grant" "alice" {
  shared_drive_id = "d-media"
  principal_type  = "user"
  principal_id    = %q
  role            = "admin"
}

resource "unifidrive_shared_drive_access_grant" "eng" {
  shared_drive_id = "d-media"
  principal_type  = "group"
  principal_id    = %q
  role            = "viewer"
}
`, aliceID, engGroupID),
				Check: resource.TestCheckResourceAttr("unifidrive_shared_drive_access_grant.alice", "role", "admin"),
			},
			// 4. Import grant by composite id.
			{
				ResourceName:      "unifidrive_shared_drive_access_grant.alice",
				ImportState:       true,
				ImportStateId:     "d-media:user:" + aliceID,
				ImportStateVerify: true,
			},
			// 5. Destroy ONLY eng grant -> revokes eng while keeping alice & u-external intact!
			{
				Config: providerConfig(srv) + fmt.Sprintf(`
resource "unifidrive_shared_drive_access_grant" "alice" {
  shared_drive_id = "d-media"
  principal_type  = "user"
  principal_id    = %q
  role            = "admin"
}
`, aliceID),
				Check: func(*terraform.State) error {
					for _, d := range srv.Drives() {
						if d.ID == "d-media" {
							if len(d.Groups) != 0 || len(d.Members) != 2 {
								return fmt.Errorf("expected only eng revoked and alice+u-external preserved, got members=%+v groups=%+v", d.Members, d.Groups)
							}
						}
					}
					return nil
				},
			},
		},
	})

	// After UnitTest destroy of alice, u-external MUST still be untouched on the NAS!
	for _, d := range srv.Drives() {
		if d.ID == "d-media" {
			if len(d.Members) != 1 || d.Members[0].ID != "u-external" {
				t.Fatalf("expected u-external to survive surgical grant destroy, got %+v", d.Members)
			}
		}
	}
}

func TestSharedDriveAccessGrantVanishedParentReadFailsAndDeleteDoesNotDeadlock(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	h := newCLIHarness(t)

	const aliceID = "66666666-6666-4666-8666-666666666666"
	h.writeMainTF(srv, fmt.Sprintf(`
resource "unifidrive_shared_drive_access_grant" "alice" {
  shared_drive_id = "d-media"
  principal_type  = "user"
  principal_id    = %q
  role            = "editor"
}
`, aliceID))
	h.mustRun("apply", "-auto-approve")

	// Drop parent drive externally.
	if !srv.DropDrive("d-media") {
		t.Fatal("failed to drop d-media")
	}

	// Normal plan/refresh MUST fail closed (exit 1, NEVER exit 2).
	out, code := h.run("plan", "-detailed-exitcode")
	if code != 1 {
		t.Fatalf("expected exit 1 on vanished parent drive, got %d:\n%s", code, out)
	}

	// Destroy with -refresh=false MUST detach cleanly without deadlocking!
	out, code = h.run("destroy", "-refresh=false", "-auto-approve")
	if code != 0 {
		t.Fatalf("expected clean destroy without deadlock when parent drive vanished, got exit %d:\n%s", code, out)
	}
}

func TestSharedDriveSnapshotPolicyLifecyclePruneGuardAndNonDestructiveDetach(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	srv.MutateDrive("d-backups", func(d *testnas.Drive) {
		d.Snapshot = &testnas.DriveSnapshotConfig{
			SettingID:        "snap-1",
			Enabled:          true,
			MaxCount:         10,
			LastSnapshotTime: "2026-12-15T00:00:00Z",
			Schedule: testnas.SnapshotSchedule{
				Enable:       true,
				Weekdays:     "*",
				Monthdays:    "",
				FirstRunTime: "00:00",
				LastRunTime:  "23:59",
				Interval:     0,
			},
			Records: []testnas.SnapshotRecord{
				{ID: "s1", CreatedAt: "2026-12-13T00:00:00Z"},
				{ID: "s2", CreatedAt: "2026-12-14T00:00:00Z"},
				{ID: "s3", CreatedAt: "2026-12-15T00:00:00Z", Locked: true},
				{ID: "s4", CreatedAt: "2026-12-15T12:00:00Z"},
			},
		}
	})

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			// 1. Create over an already-enabled differing snapshot policy is blocked (requires import first)!
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive_snapshot_policy" "backups" {
  shared_drive_id  = "d-backups"
  schedule_enabled = true
  max_snapshots    = 7
}
`,
				ExpectError: regexp.MustCompile(`Existing snapshot policy differs on NAS[\s\S]*tofu import`),
			},
			// 2. Import existing enabled snapshot policy on d-backups.
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive_snapshot_policy" "backups" {
  shared_drive_id  = "d-backups"
  schedule_enabled = true
  max_snapshots    = 10
}
`,
				ResourceName:       "unifidrive_shared_drive_snapshot_policy.backups",
				ImportState:        true,
				ImportStateId:      "d-backups",
				ImportStatePersist: true,
			},
			// 3. Lowering max_snapshots below existing_snapshot_count (4) is blocked without opt-in!
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive_snapshot_policy" "backups" {
  shared_drive_id  = "d-backups"
  schedule_enabled = true
  max_snapshots    = 2
}
`,
				ExpectError: regexp.MustCompile(`Snapshot pruning blocked`),
			},
			// 4. Update policy to max_snapshots = 7 (>= 4 existing).
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive_snapshot_policy" "backups" {
  shared_drive_id  = "d-backups"
  schedule_enabled = true
  max_snapshots    = 7
}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("unifidrive_shared_drive_snapshot_policy.backups", "id", "d-backups"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_snapshot_policy.backups", "schedule_enabled", "true"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_snapshot_policy.backups", "max_snapshots", "7"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_snapshot_policy.backups", "existing_snapshot_count", "4"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_snapshot_policy.backups", "locked_snapshot_count", "1"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_snapshot_policy.backups", "independent_backup", "false"),
				),
			},
			// 5. Pause schedule (schedule_enabled = false) via PUT without deleting existing snapshots!
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive_snapshot_policy" "backups" {
  shared_drive_id  = "d-backups"
  schedule_enabled = false
  max_snapshots    = 7
}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("unifidrive_shared_drive_snapshot_policy.backups", "schedule_enabled", "false"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_snapshot_policy.backups", "existing_snapshot_count", "4"),
				),
			},
			// 6. Opt in to allow_prune_existing_snapshots = true to lower cap from 7 -> 2.
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive_snapshot_policy" "backups" {
  shared_drive_id                = "d-backups"
  schedule_enabled               = false
  max_snapshots                  = 2
  allow_prune_existing_snapshots = true
}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("unifidrive_shared_drive_snapshot_policy.backups", "max_snapshots", "2"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_snapshot_policy.backups", "existing_snapshot_count", "2"),
				),
			},
			// 7. Import verify on paused policy (Enabled=true, Schedule.Enable=false) succeeds!
			{
				ResourceName:            "unifidrive_shared_drive_snapshot_policy.backups",
				ImportState:             true,
				ImportStateId:           "d-backups",
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"allow_prune_existing_snapshots"},
			},
		},
	})

	// Critical invariant: destructive DELETE /v1/snapshot-settings/shared/:name is NEVER called!
	if deletes := srv.SnapshotSettingDeletes(); len(deletes) != 0 {
		t.Fatalf("destructive DELETE /v1/snapshot-settings/shared must NEVER be called, got %v", deletes)
	}
}

// Proves scoped TOCTOU digests allow concurrent shared_drive + access_grant +
// snapshot_policy updates on the same drive without self-sabotaging.
func TestScopedTOCTOUConcurrentSharedDriveGrantAndSnapshotApply(t *testing.T) {
	t.Parallel()
	const (
		aliceID    = "66666666-6666-4666-8666-666666666666"
		engGroupID = "77777777-7777-4777-8777-777777777777"
	)
	srv := startNAS(t)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			{
				Config: providerConfig(srv) + fmt.Sprintf(`
resource "unifidrive_shared_drive" "models" {
  name            = "models"
  storage_pool_id = "pool-1"
  quota_policy = {
    limit_gb = 500
  }
  recycle_bin = {
    enabled = false
  }
}

resource "unifidrive_shared_drive_access_grant" "alice" {
  shared_drive_id = unifidrive_shared_drive.models.id
  principal_type  = "user"
  principal_id    = %q
  role            = "viewer"
}

resource "unifidrive_shared_drive_access_grant" "eng" {
  shared_drive_id = unifidrive_shared_drive.models.id
  principal_type  = "group"
  principal_id    = %q
  role            = "viewer"
}

resource "unifidrive_shared_drive_snapshot_policy" "models" {
  shared_drive_id  = unifidrive_shared_drive.models.id
  schedule_enabled = false
  max_snapshots    = 7
}
`, aliceID, engGroupID),
			},
			// Concurrently update ALL FOUR resources in a single apply!
			{
				Config: providerConfig(srv) + fmt.Sprintf(`
resource "unifidrive_shared_drive" "models" {
  name            = "models"
  storage_pool_id = "pool-1"
  quota_policy = {
    limit_gb = 1000
  }
  recycle_bin = {
    enabled = true
  }
}

resource "unifidrive_shared_drive_access_grant" "alice" {
  shared_drive_id = unifidrive_shared_drive.models.id
  principal_type  = "user"
  principal_id    = %q
  role            = "editor"
}

resource "unifidrive_shared_drive_access_grant" "eng" {
  shared_drive_id = unifidrive_shared_drive.models.id
  principal_type  = "group"
  principal_id    = %q
  role            = "editor"
}

resource "unifidrive_shared_drive_snapshot_policy" "models" {
  shared_drive_id  = unifidrive_shared_drive.models.id
  schedule_enabled = true
  max_snapshots    = 14
}
`, aliceID, engGroupID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("unifidrive_shared_drive.models", "observed_quota_gb", "1000"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.models", "samba_recycle_enabled", "true"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_access_grant.alice", "role", "editor"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_access_grant.eng", "role", "editor"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_snapshot_policy.models", "schedule_enabled", "true"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_snapshot_policy.models", "max_snapshots", "14"),
				),
			},
		},
	})
	_ = http.StatusOK
}
