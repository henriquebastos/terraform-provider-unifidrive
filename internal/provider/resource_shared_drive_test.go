package provider

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

	// Blocker #1 & #5: Known name is validated against live blacklist even when
	// storage_pool_id is unknown at plan time, and the raw proposed name is
	// omitted from the rejection diagnostic.
	t.Run("unknown_pool_still_rejects_blacklisted_name_without_echoing_name", func(t *testing.T) {
		ctx := context.Background()
		const sensitiveName = "sensitive_marker_name_77"
		srv := startNAS(t, testnas.WithBlacklist([]string{sensitiveName}))
		ps := configuredProtoServer(t, srv)
		typ := protoSharedDriveType(t, ps)

		objT := mustType[tftypes.Object](t, typ)
		nullPrior := mustDynamicValue(t, typ, tftypes.NewValue(typ, nil))
		cfgVal := tftypes.NewValue(typ, map[string]tftypes.Value{
			"id":                       tftypes.NewValue(tftypes.String, nil),
			"name":                     tftypes.NewValue(tftypes.String, sensitiveName),
			"allow_rename":             tftypes.NewValue(tftypes.Bool, nil),
			"type":                     tftypes.NewValue(tftypes.String, nil),
			"status":                   tftypes.NewValue(tftypes.String, nil),
			"nfs_isolated":             tftypes.NewValue(tftypes.Bool, nil),
			"quota":                    tftypes.NewValue(tftypes.Number, nil),
			"observed_quota_bytes":     tftypes.NewValue(tftypes.Number, nil),
			"observed_quota_unlimited": tftypes.NewValue(tftypes.Bool, nil),
			"observed_quota_known":     tftypes.NewValue(tftypes.Bool, nil),
			"observed_quota_gb":        tftypes.NewValue(tftypes.Number, nil),
			"usage_bytes":              tftypes.NewValue(tftypes.Number, nil),
			"samba_recycle_enabled":    tftypes.NewValue(tftypes.Bool, nil),
			"security":                 tftypes.NewValue(tftypes.String, nil),
			"encryption_status":        tftypes.NewValue(tftypes.String, nil),
			"snapshot_enabled":         tftypes.NewValue(tftypes.Bool, nil),
			"remote_backup_enabled":    tftypes.NewValue(tftypes.Bool, nil),
			"storage_pool_id":          tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
			"quota_policy":             tftypes.NewValue(objT.AttributeTypes["quota_policy"], nil),
			"recycle_bin":              tftypes.NewValue(objT.AttributeTypes["recycle_bin"], nil),
			"encryption":               tftypes.NewValue(objT.AttributeTypes["encryption"], nil),
			"initial_access":           tftypes.NewValue(objT.AttributeTypes["initial_access"], nil),
		})
		proposedVal := tftypes.NewValue(typ, map[string]tftypes.Value{
			"id":                       tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
			"name":                     tftypes.NewValue(tftypes.String, sensitiveName),
			"allow_rename":             tftypes.NewValue(tftypes.Bool, false),
			"type":                     tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
			"status":                   tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
			"nfs_isolated":             tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
			"quota":                    tftypes.NewValue(tftypes.Number, tftypes.UnknownValue),
			"observed_quota_bytes":     tftypes.NewValue(tftypes.Number, tftypes.UnknownValue),
			"observed_quota_unlimited": tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
			"observed_quota_known":     tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
			"observed_quota_gb":        tftypes.NewValue(tftypes.Number, tftypes.UnknownValue),
			"usage_bytes":              tftypes.NewValue(tftypes.Number, tftypes.UnknownValue),
			"samba_recycle_enabled":    tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
			"security":                 tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
			"encryption_status":        tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
			"snapshot_enabled":         tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
			"remote_backup_enabled":    tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
			"storage_pool_id":          tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
			"quota_policy":             tftypes.NewValue(objT.AttributeTypes["quota_policy"], nil),
			"recycle_bin":              tftypes.NewValue(objT.AttributeTypes["recycle_bin"], nil),
			"encryption":               tftypes.NewValue(objT.AttributeTypes["encryption"], nil),
			"initial_access":           tftypes.NewValue(objT.AttributeTypes["initial_access"], nil),
		})

		since := len(srv.Requests())
		resp, err := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
			TypeName:         "unifidrive_shared_drive",
			PriorState:       nullPrior,
			ProposedNewState: mustDynamicValue(t, typ, proposedVal),
			Config:           mustDynamicValue(t, typ, cfgVal),
		})
		if err != nil {
			t.Fatalf("PlanResourceChange rpc err: %v", err)
		}
		if !diagHasErrorContaining(resp.Diagnostics, "Reserved shared drive name") {
			t.Fatalf("expected Reserved shared drive name diagnostic, got: %+v", resp.Diagnostics)
		}
		for _, d := range resp.Diagnostics {
			if strings.Contains(d.Summary+d.Detail, sensitiveName) {
				t.Fatalf("blacklist diagnostic echoed proposed drive name %q: %s: %s", sensitiveName, d.Summary, d.Detail)
			}
		}
		assertNoMutatingHTTPRequests(t, srv, since)
	})

	// Blocker #11: Direct protocol apply tests prove Create and rename Update
	// enforce live blacklist changes occurring after a valid plan with zero writes.
	t.Run("apply_time_blacklist_enforced_on_create_and_rename", func(t *testing.T) {
		ctx := context.Background()
		const lateReserved = "late_blacklisted_share"
		srv := startNAS(t)
		ps := configuredProtoServer(t, srv)
		typ := protoSharedDriveType(t, ps)

		// First confirm plan succeeds while name is NOT blacklisted.
		nullPrior := mustDynamicValue(t, typ, tftypes.NewValue(typ, nil))
		createPlanned := mustDynamicValue(t, typ, protoSharedDriveVal(typ, "", lateReserved, false))
		planResp, err := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
			TypeName:         "unifidrive_shared_drive",
			PriorState:       nullPrior,
			ProposedNewState: createPlanned,
			Config:           createPlanned,
		})
		if err != nil {
			t.Fatalf("PlanResourceChange(create) rpc err: %v", err)
		}
		for _, d := range planResp.Diagnostics {
			if d.Severity == tfprotov6.DiagnosticSeverityError {
				t.Fatalf("unexpected create plan error before blacklist change: %s: %s", d.Summary, d.Detail)
			}
		}

		// Now mutate NAS blacklist before ApplyResourceChange(Create).
		srv.InjectRawBody("/proxy/drive/api/v1/blacklist", http.StatusOK,
			`{"type":"single","err":null,"data":["`+lateReserved+`"]}`)
		defer srv.ClearFaults()

		since := len(srv.Requests())
		applyCreateResp, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
			TypeName:     "unifidrive_shared_drive",
			PriorState:   nullPrior,
			PlannedState: planResp.PlannedState,
			Config:       createPlanned,
		})
		if err != nil {
			t.Fatalf("ApplyResourceChange(create) rpc err: %v", err)
		}
		if !diagHasErrorContaining(applyCreateResp.Diagnostics, "Reserved shared drive name") {
			t.Fatalf("expected apply-time Reserved shared drive name error on Create, got: %+v", applyCreateResp.Diagnostics)
		}
		for _, d := range applyCreateResp.Diagnostics {
			if strings.Contains(d.Summary+d.Detail, lateReserved) {
				t.Fatalf("apply-time blacklist diagnostic echoed proposed name %q: %s: %s", lateReserved, d.Summary, d.Detail)
			}
		}
		assertNoMutatingHTTPRequests(t, srv, since)
		if len(srv.CreatedNames()) != 0 {
			t.Fatalf("expected zero creations, got %v", srv.CreatedNames())
		}

		// Now test rename Update with a valid prior digest after blacklist mutates.
		digest := liveDriveDigest(t, srv, "d-media")
		prior := mustDynamicValue(t, typ, protoSharedDriveVal(typ, "d-media", "Media", true))
		plannedRename := mustDynamicValue(t, typ, protoSharedDriveVal(typ, "d-media", lateReserved, true))
		priv := protoPrivateMap(t, map[string]any{privateKeyDriveDigest: digest})

		since = len(srv.Requests())
		applyRenameResp, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
			TypeName:       "unifidrive_shared_drive",
			PriorState:     prior,
			PlannedState:   plannedRename,
			Config:         plannedRename,
			PlannedPrivate: priv,
		})
		if err != nil {
			t.Fatalf("ApplyResourceChange(rename) rpc err: %v", err)
		}
		if !diagHasErrorContaining(applyRenameResp.Diagnostics, "Reserved shared drive name") {
			t.Fatalf("expected apply-time Reserved shared drive name error on Rename, got: %+v", applyRenameResp.Diagnostics)
		}
		for _, d := range applyRenameResp.Diagnostics {
			if strings.Contains(d.Summary+d.Detail, lateReserved) {
				t.Fatalf("apply-time rename blacklist diagnostic echoed proposed name %q: %s: %s", lateReserved, d.Summary, d.Detail)
			}
		}
		assertNoMutatingHTTPRequests(t, srv, since)
		if len(srv.Renames()) != 0 {
			t.Fatalf("expected zero renames, got %v", srv.Renames())
		}
	})
}
