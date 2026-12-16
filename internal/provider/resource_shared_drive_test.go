package provider

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	fwresource "github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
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
				Config:   providerConfig(srv) + hclDrive("Media"),
				PlanOnly: true,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("unifidrive_shared_drive.media", "id", "d-media"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.media", "type", "shared"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.media", "nfs_isolated", "false"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.media", "observed_quota_known", "false"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.media", "snapshot_enabled", "false"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.media", "remote_backup_enabled", "true"),
				),
			},
		},
	})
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

// Fail-closed Read: a vanished drive stays in state and fails with recovery
// guidance instead of silently proposing an empty recreate.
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
				ExpectError: regexp.MustCompile(`Shared drive not found on NAS[\s\S]*removed[\s\S]*state rm[\s\S]*import`),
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
	srv := startNAS(t)
	c, err := client.New(client.Config{
		URL:      srv.URL(),
		Username: testnas.DefaultUsername,
		Password: testnas.DefaultPassword,
		CAPEM:    srv.CAPEM(),
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	r := &sharedDriveResource{c: c}
	var schemaResp fwresource.SchemaResponse
	r.Schema(ctx, fwresource.SchemaRequest{}, &schemaResp)
	objType := schemaResp.Schema.Type().TerraformType(ctx)

	mkState := func(name string, allowRename bool) tftypes.Value {
		return tftypes.NewValue(objType, map[string]tftypes.Value{
			"id":                       tftypes.NewValue(tftypes.String, "d-media"),
			"name":                     tftypes.NewValue(tftypes.String, name),
			"allow_rename":             tftypes.NewValue(tftypes.Bool, allowRename),
			"type":                     tftypes.NewValue(tftypes.String, "shared"),
			"status":                   tftypes.NewValue(tftypes.String, "active"),
			"nfs_isolated":             tftypes.NewValue(tftypes.Bool, false),
			"quota":                    tftypes.NewValue(tftypes.Number, 0),
			"observed_quota_bytes":     tftypes.NewValue(tftypes.Number, nil),
			"observed_quota_unlimited": tftypes.NewValue(tftypes.Bool, nil),
			"observed_quota_known":     tftypes.NewValue(tftypes.Bool, false),
			"encryption_status":        tftypes.NewValue(tftypes.String, "unencrypted"),
			"snapshot_enabled":         tftypes.NewValue(tftypes.Bool, false),
			"remote_backup_enabled":    tftypes.NewValue(tftypes.Bool, true),
			"storage_pool_id":          tftypes.NewValue(tftypes.String, "pool-1"),
		})
	}

	runModifyPlan := func() fwresource.ModifyPlanResponse {
		req := fwresource.ModifyPlanRequest{
			State: tfsdk.State{Schema: schemaResp.Schema, Raw: mkState("Media", true)},
			Plan:  tfsdk.Plan{Schema: schemaResp.Schema, Raw: mkState("Media_new", true)},
		}
		var resp fwresource.ModifyPlanResponse
		resp.Plan = req.Plan
		r.ModifyPlan(ctx, req, &resp)
		return resp
	}

	// Live ReadNFS succeeds: warning lists affected client 192.0.2.10 (rw), paths, and SMB/Time Machine.
	resp := runModifyPlan()
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", resp.Diagnostics)
	}
	var warnDetail string
	for _, d := range resp.Diagnostics {
		if d.Severity() == diag.SeverityWarning && d.Summary() == "Renaming a shared drive" {
			warnDetail = d.Detail()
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

	resp2 := runModifyPlan()
	if resp2.Diagnostics.HasError() {
		t.Fatalf("expected best-effort warning on ReadNFS failure, got error: %v", resp2.Diagnostics)
	}
	var warnDetail2 string
	for _, d := range resp2.Diagnostics {
		if d.Severity() == diag.SeverityWarning && d.Summary() == "Renaming a shared drive" {
			warnDetail2 = d.Detail()
		}
	}
	if !strings.Contains(warnDetail2, "unable to inspect live NFS exports") {
		t.Errorf("expected fallback NFS warning detail, got:\n%s", warnDetail2)
	}
}
