package provider

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func hclDrive(name string) string {
	return `
resource "unifidrive_shared_drive" "media" {
  name = "` + name + `"
}
`
}

func hclDriveRenamable(name string) string {
	return `
resource "unifidrive_shared_drive" "media" {
  name         = "` + name + `"
  allow_rename = true
}
`
}

// driveWrites: exactly these renames, and no other write.
func driveWrites(srv *testnas.Server, renames ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		gotRenames := srv.Renames()
		if strings.Join(gotRenames, ",") != strings.Join(renames, ",") {
			return fmt.Errorf("renames %v, expected %v", gotRenames, renames)
		}
		if len(srv.OtherWrites()) != 0 || len(srv.Patches()) != 0 || len(srv.CreatedNames()) != 0 {
			return fmt.Errorf("unexpected writes: %v, %d NFS PATCH, creations %v", srv.OtherWrites(), len(srv.Patches()), srv.CreatedNames())
		}
		return nil
	}
}

// createsOnly: exactly these creations, and no other write.
func createsOnly(srv *testnas.Server, names ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		gotCreated := srv.CreatedNames()
		if strings.Join(gotCreated, ",") != strings.Join(names, ",") {
			return fmt.Errorf("creations %v, expected %v", gotCreated, names)
		}
		if len(srv.OtherWrites()) != 0 || len(srv.Patches()) != 0 || len(srv.Renames()) != 0 {
			return fmt.Errorf("unexpected writes: %v, %d NFS PATCH, renames %v", srv.OtherWrites(), len(srv.Patches()), srv.Renames())
		}
		return nil
	}
}

func TestSharedDriveImportEmptyPlanAndDeleteWithoutWrite(t *testing.T) {
	srv := startNAS(t)
	importChecked := false
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		CheckDestroy:             driveWrites(srv),
		Steps: []resource.TestStep{
			{
				Config:             providerConfig(srv) + hclDrive("Media"),
				ResourceName:       "unifidrive_shared_drive.media",
				ImportState:        true,
				ImportStateId:      "d-media",
				ImportStatePersist: true,
				ImportStateCheck: func(states []*terraform.InstanceState) error {
					importChecked = true
					if len(states) != 1 {
						return fmt.Errorf("expected 1 imported instance, got %d", len(states))
					}
					attrs := states[0].Attributes
					want := map[string]string{
						"id":                    "d-media",
						"type":                  "shared",
						"nfs_isolated":          "false",
						"storage_pool_id":       "pool-1",
						"observed_quota_known":  "false",
						"snapshot_enabled":      "false",
						"remote_backup_enabled": "true",
					}
					for k, w := range want {
						if got := attrs[k]; got != w {
							return fmt.Errorf("imported attr %s = %q, want %q", k, got, w)
						}
					}
					return nil
				},
			},
			{
				// Empty plan check after import.
				Config:   providerConfig(srv) + hclDrive("Media"),
				PlanOnly: true,
			},
		},
	})
	if !importChecked {
		t.Fatal("ImportStateCheck did not execute")
	}
}

func TestSharedDriveRename(t *testing.T) {
	srv := startNAS(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		// A single rename (the apply); the final destroy writes nothing.
		CheckDestroy: driveWrites(srv, "Media->Media_new"),
		Steps: []resource.TestStep{
			{
				Config:             providerConfig(srv) + hclDrive("Media"),
				ResourceName:       "unifidrive_shared_drive.media",
				ImportState:        true,
				ImportStateId:      "d-media",
				ImportStatePersist: true,
			},
			{
				// Without allow_rename: rejected at plan time, nothing is sent.
				Config:      providerConfig(srv) + hclDrive("Media_new"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Rename rejected[\s\S]*allow_rename\s*=\s*true`),
			},
			{
				Config: providerConfig(srv) + hclDriveRenamable("Media_new"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("unifidrive_shared_drive.media", "name", "Media_new"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.media", "id", "d-media"),
					driveWrites(srv, "Media->Media_new"),
				),
			},
			{Config: providerConfig(srv) + hclDriveRenamable("Media_new"), PlanOnly: true},
		},
	})
}

// Creation: a single POST, pool chosen automatically, empty plan afterwards,
// and removing the resource writes nothing.
func TestSharedDriveCreate(t *testing.T) {
	srv := startNAS(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		CheckDestroy:             createsOnly(srv, "projects"),
		Steps: []resource.TestStep{
			{
				Config: providerConfig(srv) + hclDrive("projects"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("unifidrive_shared_drive.media", "id", "d-new-1"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.media", "storage_pool_id", "pool-1"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.media", "nfs_isolated", "false"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.media", "allow_rename", "false"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.media", "observed_quota_known", "true"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.media", "observed_quota_unlimited", "true"),
					resource.TestCheckNoResourceAttr("unifidrive_shared_drive.media", "observed_quota_bytes"),
					// Unreported protections on newly created drive stay null (not false).
					resource.TestCheckNoResourceAttr("unifidrive_shared_drive.media", "snapshot_enabled"),
					resource.TestCheckNoResourceAttr("unifidrive_shared_drive.media", "remote_backup_enabled"),
					createsOnly(srv, "projects"),
				),
			},
			{Config: providerConfig(srv) + hclDrive("projects"), PlanOnly: true},
		},
	})
}

func TestSharedDriveCreateRejected(t *testing.T) {
	srv := startNAS(t)
	cases := []struct{ hcl, pattern string }{
		// Name already taken, case-insensitively: import it, do not create it.
		{hclDrive("media"), `Creation rejected[\s\S]*import\s+it\s+instead[\s\S]*d-media`},
		{`
resource "unifidrive_shared_drive" "media" {
  name            = "scratch"
  storage_pool_id = "pool-x"
}
`, `Creation rejected[\s\S]*unknown\s+pool`},
		// Blocker #9: explicit empty storage_pool_id fails validation cleanly.
		{`
resource "unifidrive_shared_drive" "media" {
  name            = "scratch"
  storage_pool_id = ""
}
`, `Invalid Attribute Value Length|string length must be at least 1`},
	}
	for _, tc := range cases {
		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: providerFactories(),
			Steps: []resource.TestStep{{
				Config:      providerConfig(srv) + tc.hcl,
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(tc.pattern),
			}},
		})
	}
	if err := driveWrites(srv)(nil); err != nil {
		t.Fatal(err)
	}
}

func TestSharedDrivePoolChangeRejected(t *testing.T) {
	srv := startNAS(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			{
				Config:             providerConfig(srv) + hclDrive("Media"),
				ResourceName:       "unifidrive_shared_drive.media",
				ImportState:        true,
				ImportStateId:      "d-media",
				ImportStatePersist: true,
			},
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive" "media" {
  name            = "Media"
  storage_pool_id = "pool-2"
}
`,
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Storage pool change rejected`),
			},
		},
	})
	if err := driveWrites(srv)(nil); err != nil {
		t.Fatal(err)
	}
}

func TestSharedDrivePersonalRejected(t *testing.T) {
	srv := startNAS(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{{
			Config:        providerConfig(srv) + hclDrive("jdoe"),
			ResourceName:  "unifidrive_shared_drive.media",
			ImportState:   true,
			ImportStateId: "d-personal",
			ExpectError:   regexp.MustCompile(`Not a shared drive`),
		}},
	})
	if err := driveWrites(srv)(nil); err != nil {
		t.Fatal(err)
	}
}

func TestSharedDriveInvalidName(t *testing.T) {
	srv := startNAS(t)
	for _, name := range []string{"..", " Media", "a?b"} {
		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: providerFactories(),
			Steps: []resource.TestStep{{
				Config:      providerConfig(srv) + hclDriveRenamable(name),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Invalid shared drive name`),
			}},
		})
	}
	if err := driveWrites(srv)(nil); err != nil {
		t.Fatal(err)
	}
}

// allow_rename true -> false: in-place change without any write.
func TestSharedDriveDisableAllowRenameWithoutWrite(t *testing.T) {
	srv := startNAS(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		CheckDestroy:             driveWrites(srv),
		Steps: []resource.TestStep{
			{
				Config:             providerConfig(srv) + hclDriveRenamable("Media"),
				ResourceName:       "unifidrive_shared_drive.media",
				ImportState:        true,
				ImportStateId:      "d-media",
				ImportStatePersist: true,
			},
			{Config: providerConfig(srv) + hclDriveRenamable("Media")},
			{
				Config: providerConfig(srv) + hclDrive("Media"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("unifidrive_shared_drive.media", "allow_rename", "false"),
					driveWrites(srv),
				),
			},
			{Config: providerConfig(srv) + hclDrive("Media"), PlanOnly: true},
		},
	})
}

// Fail-closed Read: a vanished drive stays in state and fails with multiline
// removed/state rm/import recovery guidance instead of proposing empty recreate.
func TestSharedDriveReadFailClosedVanished(t *testing.T) {
	srv := startNAS(t)
	initialDrives := srv.Drives()
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		CheckDestroy:             driveWrites(srv),
		Steps: []resource.TestStep{
			{
				Config:             providerConfig(srv) + hclDrive("Media"),
				ResourceName:       "unifidrive_shared_drive.media",
				ImportState:        true,
				ImportStateId:      "d-media",
				ImportStatePersist: true,
			},
			{
				PreConfig: func() {
					if !srv.DropDrive("d-media") {
						t.Fatal("failed to drop d-media")
					}
				},
				Config:      providerConfig(srv) + hclDrive("Media"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Shared drive not found on NAS[\s\S]*removed[\s\S]*-refresh=false[\s\S]*state rm[\s\S]*import`),
			},
			{
				// Restore before UnitTest automatic destroy teardown runs refresh.
				PreConfig: func() {
					srv.SetDrives(initialDrives)
				},
				Config:   providerConfig(srv) + hclDrive("Media"),
				PlanOnly: true,
			},
		},
	})
}

// Blocker #4: Route-level HTTP 404 on /drives must NOT emit detach/import guidance.
func TestSharedDriveReadRoute404NoDetachGuidance(t *testing.T) {
	ctx := context.Background()
	srv := startNAS(t)
	ps := configuredProtoServer(t, srv)
	typ := protoSharedDriveType(t, ps)

	srv.InjectStatus("/drives", http.StatusNotFound)
	defer srv.ClearFaults()

	resp, err := ps.ReadResource(ctx, &tfprotov6.ReadResourceRequest{
		TypeName:     "unifidrive_shared_drive",
		CurrentState: mustDynamicValue(t, typ, protoSharedDriveVal(typ, "d-media", "Media", false)),
	})
	if err != nil {
		t.Fatalf("ReadResource rpc err: %v", err)
	}
	if !diagHasErrorContaining(resp.Diagnostics, "UniFi Drive endpoint or resource not found") {
		t.Fatalf("expected endpoint not found diagnostic, got: %+v", resp.Diagnostics)
	}
	for _, d := range resp.Diagnostics {
		text := d.Summary + "\n" + d.Detail
		for _, forbidden := range []string{"removed {", "state rm", "tofu import", "terraform import"} {
			if strings.Contains(text, forbidden) {
				t.Fatalf("route-404 diagnostic must not contain detach/import guidance %q:\n%s", forbidden, text)
			}
		}
	}
}

// Fail-closed Read: when another drive takes the same name under a new ID,
// Read fails with IdentityMismatch naming the ConflictingID and refuses silent adoption.
func TestSharedDriveReadFailClosedIdentityMismatch(t *testing.T) {
	srv := startNAS(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		CheckDestroy:             driveWrites(srv),
		Steps: []resource.TestStep{
			{
				Config:             providerConfig(srv) + hclDrive("Media"),
				ResourceName:       "unifidrive_shared_drive.media",
				ImportState:        true,
				ImportStateId:      "d-media",
				ImportStatePersist: true,
			},
			{
				PreConfig: func() {
					if !srv.ReplaceDriveID("d-media", "d-media-replaced") {
						t.Fatal("failed to replace d-media id")
					}
				},
				Config:      providerConfig(srv) + hclDrive("Media"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Shared drive identity mismatch[\s\S]*d-media-replaced[\s\S]*refuses to silently adopt`),
			},
			{
				// Restore before UnitTest automatic destroy teardown runs refresh.
				PreConfig: func() {
					if !srv.ReplaceDriveID("d-media-replaced", "d-media") {
						t.Fatal("failed to restore d-media id")
					}
				},
				Config:   providerConfig(srv) + hclDrive("Media"),
				PlanOnly: true,
			},
		},
	})
}

// AmbiguousWrite during POST /shared reconciles once, reports CreatedID and
// exact import command, and never retries creation.
func TestSharedDriveCreateAmbiguousWrite(t *testing.T) {
	srv := startNAS(t)
	srv.FailNextCreateAfterWrite(http.StatusBadGateway)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{{
			Config:      providerConfig(srv) + hclDrive("projects"),
			ExpectError: regexp.MustCompile(`Ambiguous write result: drive created on NAS[\s\S]*d-new-1[\s\S]*tofu import unifidrive_shared_drive\.<name> d-new-1`),
		}},
	})
	if got := srv.CreatedNames(); len(got) != 1 || got[0] != "projects" {
		t.Fatalf("expected exactly 1 create attempt (no retry), got %v", got)
	}
}

// Rename ModifyPlan warning lists affected NFS clients, export path change, and
// SMB/Time Machine impact (and degrades gracefully if ReadNFS fails).
func TestSharedDriveRenameImpactWarning(t *testing.T) {
	ctx := context.Background()
	srv := startNAS(t)
	ps := configuredProtoServer(t, srv)
	typ := protoSharedDriveType(t, ps)
	digest := liveDriveDigest(t, srv, "d-media")

	priorDV := mustDynamicValue(t, typ, protoSharedDriveVal(typ, "d-media", "Media", true))
	proposedDV := mustDynamicValue(t, typ, protoSharedDriveVal(typ, "d-media", "Media_new", true))
	priv := protoPrivateMap(t, map[string]any{privateKeyDriveDigest: digest})

	runPlan := func() *tfprotov6.PlanResourceChangeResponse {
		resp, err := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
			TypeName:         "unifidrive_shared_drive",
			PriorState:       priorDV,
			ProposedNewState: proposedDV,
			Config:           proposedDV,
			PriorPrivate:     priv,
		})
		if err != nil {
			t.Fatalf("PlanResourceChange rpc err: %v", err)
		}
		return resp
	}

	// Live ReadNFS succeeds: warning lists affected client 192.0.2.10 (rw), paths, and SMB/Time Machine.
	resp := runPlan()
	var warnDetail string
	for _, d := range resp.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			t.Fatalf("unexpected error: %s: %s", d.Summary, d.Detail)
		}
		if d.Severity == tfprotov6.DiagnosticSeverityWarning && d.Summary == "Renaming a shared drive" {
			warnDetail = d.Detail
		}
	}
	for _, want := range []string{
		"/var/nfs/shared/Media -> /var/nfs/shared/Media_new",
		"192.0.2.10 (rw)",
		"SMB / Time Machine",
	} {
		if !strings.Contains(warnDetail, want) {
			t.Errorf("rename warning missing %q:\n%s", want, warnDetail)
		}
	}

	// Best-effort ReadNFS failure: still warns cleanly without failing plan.
	srv.InjectStatus("/services/nfs/advanced-settings", http.StatusInternalServerError)
	defer srv.ClearFaults()

	resp2 := runPlan()
	var warnDetail2 string
	for _, d := range resp2.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			t.Fatalf("expected best-effort warning on ReadNFS failure, got error: %s: %s", d.Summary, d.Detail)
		}
		if d.Severity == tfprotov6.DiagnosticSeverityWarning && d.Summary == "Renaming a shared drive" {
			warnDetail2 = d.Detail
		}
	}
	if !strings.Contains(warnDetail2, "unable to inspect live NFS exports") {
		t.Errorf("expected fallback NFS warning detail, got:\n%s", warnDetail2)
	}
}

// First shared drive creation on an empty NAS (0 existing shared drives)
// resolves storage_pool_id via GET /proxy/drive/api/v2/storage.
func TestSharedDriveCreateFirstShareOnEmptyNAS(t *testing.T) {
	srv := startNAS(t, testnas.WithDrives([]testnas.Drive{}))
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		CheckDestroy:             createsOnly(srv, "first_share"),
		Steps: []resource.TestStep{
			{
				Config: providerConfig(srv) + hclDrive("first_share"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("unifidrive_shared_drive.media", "id", "d-new-1"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.media", "name", "first_share"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.media", "storage_pool_id", "pool-1"),
					createsOnly(srv, "first_share"),
				),
			},
			{Config: providerConfig(srv) + hclDrive("first_share"), PlanOnly: true},
		},
	})
}

// Degraded / non-operational pools are rejected at plan time (both explicit and
// automatic pool selection) with zero writes to the NAS.
func TestSharedDriveCreateDegradedPoolRejectedAtPlanTime(t *testing.T) {
	degradedOverview := testnas.StorageOverview{
		Pools: []testnas.StoragePool{
			{
				ID:                "pool-deg",
				Number:            1,
				Status:            "degraded",
				DataStatus:        "degraded",
				Capacity:          8000000000000,
				Usage:             1000,
				PreferLevel:       "raid5",
				ActiveRAIDGroupID: "rg-deg",
				RAIDGroups: []testnas.RAIDGroup{
					{
						ID:                 "rg-deg",
						Number:             1,
						ConfigLevel:        "raid5",
						CurrentLevel:       "raid1",
						CurrentProtection:  0,
						ExpectedProtection: 1,
					},
				},
			},
		},
	}

	t.Run("explicit_degraded_pool", func(t *testing.T) {
		srv := startNAS(t,
			testnas.WithDrives([]testnas.Drive{}),
			testnas.WithStorageOverview(degradedOverview),
		)
		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: providerFactories(),
			Steps: []resource.TestStep{{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive" "media" {
  name            = "projects"
  storage_pool_id = "pool-deg"
}
`,
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Storage pool is not operational[\s\S]*pool-deg`),
			}},
		})
		assertNoMutatingHTTPRequests(t, srv, 0)
	})

	t.Run("auto_selected_degraded_pool", func(t *testing.T) {
		srv := startNAS(t,
			testnas.WithDrives([]testnas.Drive{}),
			testnas.WithStorageOverview(degradedOverview),
		)
		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: providerFactories(),
			Steps: []resource.TestStep{{
				Config:      providerConfig(srv) + hclDrive("projects"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Creation rejected[\s\S]*no operational storage pool`),
			}},
		})
		assertNoMutatingHTTPRequests(t, srv, 0)
	})
}

// Legacy fallback only triggers on confirmed 404/405 for v2/storage; 5xx fails closed.
func TestSharedDriveCreateStorageRouteFallbackAndFailClosed(t *testing.T) {
	t.Run("fallback_on_storage_404", func(t *testing.T) {
		srv := startNAS(t)
		srv.InjectStatus("/proxy/drive/api/v2/storage", http.StatusNotFound)
		defer srv.ClearFaults()

		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: providerFactories(),
			CheckDestroy:             createsOnly(srv, "legacy_share"),
			Steps: []resource.TestStep{{
				Config: providerConfig(srv) + hclDrive("legacy_share"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("unifidrive_shared_drive.media", "storage_pool_id", "pool-1"),
					createsOnly(srv, "legacy_share"),
				),
			}},
		})
	})

	t.Run("fail_closed_on_storage_500", func(t *testing.T) {
		srv := startNAS(t)
		srv.InjectStatus("/proxy/drive/api/v2/storage", http.StatusInternalServerError)
		defer srv.ClearFaults()

		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: providerFactories(),
			Steps: []resource.TestStep{{
				Config:      providerConfig(srv) + hclDrive("projects"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`UniFi Drive NAS unavailable[\s\S]*500`),
			}},
		})
		assertNoMutatingHTTPRequests(t, srv, 0)
	})
}

// Live GET /proxy/drive/api/v1/blacklist is enforced at plan time for both
// creation and rename, fails closed on unexpected errors, and skips best-effort
// only when the blacklist route returns 404/405.
func TestSharedDriveLiveBlacklistCreateAndRename(t *testing.T) {
	t.Run("create_rejected_by_live_blacklist", func(t *testing.T) {
		srv := startNAS(t, testnas.WithBlacklist([]string{"custom_reserved_share"}))
		for _, name := range []string{"custom_reserved_share", "CUSTOM_RESERVED_SHARE"} {
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: providerFactories(),
				Steps: []resource.TestStep{{
					Config:      providerConfig(srv) + hclDrive(name),
					PlanOnly:    true,
					ExpectError: regexp.MustCompile(`Reserved shared drive name[\s\S]*blacklist`),
				}},
			})
		}
		assertNoMutatingHTTPRequests(t, srv, 0)
	})

	t.Run("rename_rejected_by_live_blacklist", func(t *testing.T) {
		srv := startNAS(t, testnas.WithBlacklist([]string{"custom_reserved_share"}))
		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: providerFactories(),
			CheckDestroy:             driveWrites(srv),
			Steps: []resource.TestStep{
				{
					Config:             providerConfig(srv) + hclDrive("Media"),
					ResourceName:       "unifidrive_shared_drive.media",
					ImportState:        true,
					ImportStateId:      "d-media",
					ImportStatePersist: true,
				},
				{
					Config:      providerConfig(srv) + hclDriveRenamable("custom_reserved_share"),
					PlanOnly:    true,
					ExpectError: regexp.MustCompile(`Reserved shared drive name[\s\S]*blacklist`),
				},
			},
		})
	})

	t.Run("blacklist_500_fails_closed", func(t *testing.T) {
		srv := startNAS(t)
		srv.InjectStatus("/proxy/drive/api/v1/blacklist", http.StatusInternalServerError)
		defer srv.ClearFaults()

		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: providerFactories(),
			Steps: []resource.TestStep{{
				Config:      providerConfig(srv) + hclDrive("projects"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`UniFi Drive NAS unavailable[\s\S]*500`),
			}},
		})
		assertNoMutatingHTTPRequests(t, srv, 0)
	})

	t.Run("blacklist_404_skips_best_effort", func(t *testing.T) {
		srv := startNAS(t)
		srv.InjectStatus("/proxy/drive/api/v1/blacklist", http.StatusNotFound)
		defer srv.ClearFaults()

		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: providerFactories(),
			CheckDestroy:             createsOnly(srv, "projects"),
			Steps: []resource.TestStep{{
				Config: providerConfig(srv) + hclDrive("projects"),
				Check:  createsOnly(srv, "projects"),
			}},
		})
	})
}
