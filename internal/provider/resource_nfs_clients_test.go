package provider

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

// The initial state of the fake NAS, written in HCL: importing it must give
// an empty plan.
const hclInitialState = `
resource "unifidrive_nfs_clients" "all" {
  clients = [
    { client = "192.0.2.10", async = true, shares = { "d-media" = "rw", "d-backups" = "ro" } },
    { client = "192.0.2.20", shares = { "d-backups" = "rw" } },
  ]
}
`

func patchCountIs(srv *testnas.Server, want int) resource.TestCheckFunc {
	return func(*terraform.State) error {
		if n := len(srv.Patches()); n != want {
			return fmt.Errorf("%d PATCH sent, %d expected", n, want)
		}
		return nil
	}
}

func TestNFSImportThenEmptyPlanWithoutWrite(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		// The final destroy of the test must send nothing to the NAS.
		CheckDestroy: patchCountIs(srv, 0),
		Steps: []resource.TestStep{
			{
				Config:             providerConfig(srv) + hclInitialState,
				ResourceName:       "unifidrive_nfs_clients.all",
				ImportState:        true,
				ImportStateId:      "nfs",
				ImportStatePersist: true,
			},
			{
				// Empty plan expected: PlanOnly fails on any difference.
				Config:   providerConfig(srv) + hclInitialState,
				PlanOnly: true,
			},
		},
	})
	if len(srv.Patches()) != 0 {
		t.Fatalf("import or plan wrote: %d PATCH", len(srv.Patches()))
	}
}

func TestNFSPlanRejectsForgottenClient(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{{
			Config: providerConfig(srv) + `
resource "unifidrive_nfs_clients" "all" {
  clients = [{ client = "192.0.2.20", shares = { "d-backups" = "rw" } }]
}
`,
			PlanOnly:    true,
			ExpectError: regexp.MustCompile(`NFS plan rejected[\s\S]*192\.0\.2\.10[\s\S]*would\s+lose\s+its\s+access`),
		}},
	})
	if len(srv.Patches()) != 0 {
		t.Fatalf("PATCH sent despite the rejection: %d", len(srv.Patches()))
	}
}

func TestNFSAllowClientRemoval(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	hclRemoveOne := providerConfig(srv) + `
resource "unifidrive_nfs_clients" "all" {
  allow_client_removal = ["192.0.2.10"]
  clients = [
    { client = "192.0.2.20", shares = { "d-backups" = "rw" } },
  ]
}
`
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		CheckDestroy:             patchCountIs(srv, 1),
		Steps: []resource.TestStep{
			{
				// Still fails if an unlisted client (192.0.2.20) is omitted.
				Config: providerConfig(srv) + `
resource "unifidrive_nfs_clients" "all" {
  allow_client_removal = ["192.0.2.10"]
  clients              = []
}
`,
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`NFS plan rejected[\s\S]*192\.0\.2\.20[\s\S]*would\s+lose\s+its\s+access`),
			},
			{
				Config: hclRemoveOne,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("unifidrive_nfs_clients.all", "clients.#", "1"),
					resource.TestCheckResourceAttr("unifidrive_nfs_clients.all", "allow_client_removal.#", "1"),
					patchCountIs(srv, 1),
					func(*terraform.State) error {
						live := srv.NFS()
						if len(live.Connections) != 1 || live.Connections[0].Client != "192.0.2.20" {
							return fmt.Errorf("unexpected live NFS connections: %+v", live.Connections)
						}
						return nil
					},
				),
			},
			{
				// Empty plan afterwards: allow_client_removal must not drift on Read.
				Config:   hclRemoveOne,
				PlanOnly: true,
			},
		},
	})
}

// Blocker #12: Exercises a real Update (import -> update permissions & async -> empty plan).
func TestNFSImportThenRealUpdate(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	hclUpdated := providerConfig(srv) + `
resource "unifidrive_nfs_clients" "all" {
  clients = [
    { client = "192.0.2.10", async = false, shares = { "d-media" = "ro", "d-backups" = "ro" } },
    { client = "192.0.2.20", async = true, shares = { "d-backups" = "ro", "d-isolated" = "rw" } },
  ]
}
`
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		CheckDestroy:             patchCountIs(srv, 1),
		Steps: []resource.TestStep{
			{
				Config:             providerConfig(srv) + hclInitialState,
				ResourceName:       "unifidrive_nfs_clients.all",
				ImportState:        true,
				ImportStateId:      "nfs",
				ImportStatePersist: true,
			},
			{
				// Real Update (not Create): exercises Update + NFSDigest precondition + isolation copy.
				Config: hclUpdated,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckTypeSetElemNestedAttrs("unifidrive_nfs_clients.all", "clients.*", map[string]string{
						"client": "192.0.2.10", "async": "false", "shares.d-media": "ro", "shares.d-backups": "ro",
					}),
					resource.TestCheckTypeSetElemNestedAttrs("unifidrive_nfs_clients.all", "clients.*", map[string]string{
						"client": "192.0.2.20", "async": "true", "shares.d-backups": "ro", "shares.d-isolated": "rw",
					}),
					patchCountIs(srv, 1),
				),
			},
			{Config: hclUpdated, PlanOnly: true},
		},
	})
}

func TestNFSUpdateCopiesIsolationAndDeleteWithoutWrite(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	hcl := providerConfig(srv) + `
resource "unifidrive_nfs_clients" "all" {
  clients = [
    { client = "192.0.2.10", async = true, shares = { "d-media" = "rw", "d-isolated" = "rw" } },
    { client = "192.0.2.20", shares = { "d-backups" = "ro" } },
  ]
}
`
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		// A single PATCH (the apply); the destroy adds none.
		CheckDestroy: patchCountIs(srv, 1),
		Steps: []resource.TestStep{
			{
				Config: hcl,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("unifidrive_nfs_clients.all", "id", "nfs"),
					resource.TestCheckResourceAttr("unifidrive_nfs_clients.all", "clients.#", "2"),
					resource.TestCheckTypeSetElemNestedAttrs("unifidrive_nfs_clients.all", "clients.*", map[string]string{
						"client": "192.0.2.20", "async": "false", "shares.d-backups": "ro",
					}),
					resource.TestCheckTypeSetElemNestedAttrs("unifidrive_nfs_clients.all", "clients.*", map[string]string{
						"client": "192.0.2.10", "shares.d-isolated": "rw", "shares.d-media": "rw",
					}),
					func(*terraform.State) error {
						raw := srv.RawPatches()
						if len(raw) != 1 {
							return fmt.Errorf("expected 1 PATCH, got %d", len(raw))
						}
						p := raw[0]
						// d-isolated is already isolated: noRootSquash copied as true; never elsewhere.
						if !strings.Contains(p, `{"id":"d-isolated","permission":"rw","noRootSquash":true}`) {
							return fmt.Errorf("isolation of d-isolated not copied: %s", p)
						}
						if strings.Count(p, `"noRootSquash":true`) != 1 {
							return fmt.Errorf("noRootSquash=true outside d-isolated: %s", p)
						}
						for _, forbidden := range []string{"name", "status", "errorCodes", "domainName", "nfsIsolated"} {
							if strings.Contains(p, `"`+forbidden+`"`) {
								return fmt.Errorf("%s sent: %s", forbidden, p)
							}
						}
						return nil
					},
				),
			},
			{Config: hcl, PlanOnly: true},
		},
	})
}

func TestNFSPersonalDriveAndBadPermissionRejected(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			{
				Config: providerConfig(srv) + `
resource "unifidrive_nfs_clients" "all" {
  clients = [
    { client = "192.0.2.10", async = true, shares = { "d-media" = "rw", "d-backups" = "ro", "d-personal" = "rw" } },
    { client = "192.0.2.20", shares = { "d-backups" = "rw" } },
  ]
}
`,
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`NFS plan rejected[\s\S]*drive\s+d-personal\s+unknown`),
			},
			{
				Config: providerConfig(srv) + `
resource "unifidrive_nfs_clients" "all" {
  clients = [
    { client = "192.0.2.10", async = true, shares = { "d-media" = "rx", "d-backups" = "ro" } },
    { client = "192.0.2.20", shares = { "d-backups" = "rw" } },
  ]
}
`,
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`value must be one of:.*rw.*ro`),
			},
		},
	})
	if len(srv.Patches()) != 0 {
		t.Fatalf("PATCH sent despite the rejection: %d", len(srv.Patches()))
	}
}

func TestNFSInvalidClientRejected(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{{
			Config: providerConfig(srv) + `
resource "unifidrive_nfs_clients" "all" {
  clients = [{ client = "192.0.2.10 192.0.2.20", shares = { "d-media" = "rw" } }]
}
`,
			PlanOnly:    true,
			ExpectError: regexp.MustCompile(`Invalid client`),
		}},
	})
	if len(srv.Patches()) != 0 {
		t.Fatalf("PATCH sent despite the rejection: %d", len(srv.Patches()))
	}
}

func TestNFSImportInvalidID(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{{
			Config:        providerConfig(srv) + hclInitialState,
			ResourceName:  "unifidrive_nfs_clients.all",
			ImportState:   true,
			ImportStateId: "other",
			ExpectError:   regexp.MustCompile(`terraform import <address> nfs`),
		}},
	})
}

// Regression: a share key that references a unifidrive_shared_drive created
// in the same apply is unknown at plan time; the provider must plan cleanly
// and write once at apply with the real drive ID.
func TestNFSShareKeyUnknownAtPlan(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	hcl := providerConfig(srv) + `
resource "unifidrive_shared_drive" "new" {
  name            = "projects"
  storage_pool_id = "pool-1"
}
resource "unifidrive_nfs_clients" "all" {
  clients = [
    { client = "192.0.2.10", async = true, shares = { "d-media" = "rw", "d-backups" = "ro" } },
    { client = "192.0.2.20", shares = { "d-backups" = "rw", (unifidrive_shared_drive.new.id) = "ro" } },
  ]
}
`
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		CheckDestroy:             patchCountIs(srv, 1),
		Steps: []resource.TestStep{
			{
				Config: hcl,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckTypeSetElemNestedAttrs("unifidrive_nfs_clients.all", "clients.*", map[string]string{
						"client": "192.0.2.20", "shares.d-backups": "rw", "shares.d-new-1": "ro",
					}),
					func(*terraform.State) error {
						if strings.Join(srv.CreatedNames(), ",") != "projects" {
							return fmt.Errorf("creations: %v", srv.CreatedNames())
						}
						raw := srv.RawPatches()
						if len(raw) != 1 || !strings.Contains(raw[0], `{"id":"d-new-1","permission":"ro","noRootSquash":false}`) {
							return fmt.Errorf("expected a PATCH with d-new-1 as ro: %v", raw)
						}
						if !strings.Contains(raw[0], `"client":"192.0.2.10"`) {
							return fmt.Errorf("client 192.0.2.10 missing from the PATCH: %s", raw[0])
						}
						return nil
					},
				),
			},
			{Config: hcl, PlanOnly: true},
		},
	})
}

// Even when a share key is unknown at plan time (referencing a new drive),
// ModifyPlan catches a forgotten NAS client at plan time before any drive is
// created or any NFS PATCH is sent.
func TestNFSUnknownKeyForgottenClientRejectedAtPlan(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{{
			Config: providerConfig(srv) + `
resource "unifidrive_shared_drive" "new" {
  name            = "projects"
  storage_pool_id = "pool-1"
}
resource "unifidrive_nfs_clients" "all" {
  clients = [{ client = "192.0.2.20", shares = { "d-backups" = "rw", (unifidrive_shared_drive.new.id) = "ro" } }]
}
`,
			PlanOnly:    true,
			ExpectError: regexp.MustCompile(`NFS plan rejected[\s\S]*192\.0\.2\.10[\s\S]*would\s+lose\s+its\s+access`),
		}},
	})
	if len(srv.CreatedNames()) != 0 {
		t.Fatalf("drive created despite plan rejection: %v", srv.CreatedNames())
	}
	if len(srv.Patches()) != 0 {
		t.Fatalf("NFS PATCH sent despite the forgotten client: %d", len(srv.Patches()))
	}
}

// Blocker #3: declaredClients rejects unknown async instead of silently converting to false.
func TestDeclaredClientsRejectsUnknownAsync(t *testing.T) {
	t.Parallel()
	_, diags := declaredClients(context.Background(), nfsClientsResourceModel{
		Clients: []declaredClientModel{{
			Client: types.StringValue("192.0.2.10"),
			Async:  types.BoolUnknown(),
			Shares: types.MapNull(types.StringType),
		}},
	})
	if !diags.HasError() {
		t.Fatal("expected error for unknown async")
	}
}

// ModifyPlan emits explicit warnings when an existing NFS client loses a share export.
func TestNFSRemovedExportWarning(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv := startNAS(t)
	ps := configuredProtoServer(t, srv)
	typ := protoNFSClientsType(t, ps)
	objT := mustType[tftypes.Object](t, typ)
	setT := mustType[tftypes.Set](t, objT.AttributeTypes["clients"])
	elemT := mustType[tftypes.Object](t, setT.ElementType)
	allowSetT := mustType[tftypes.Set](t, objT.AttributeTypes["allow_client_removal"])
	nullAllow := tftypes.NewValue(allowSetT, nil)

	priorVal := protoNFSClientsVal(typ, protoKnownNFSClientsSet(t, typ, "rw"), nullAllow)
	// Drop d-backups from 192.0.2.10.
	proposedSet := tftypes.NewValue(setT, []tftypes.Value{
		tftypes.NewValue(elemT, map[string]tftypes.Value{
			"client": tftypes.NewValue(tftypes.String, "192.0.2.10"),
			"async":  tftypes.NewValue(tftypes.Bool, true),
			"shares": tftypes.NewValue(tftypes.Map{ElementType: tftypes.String}, map[string]tftypes.Value{
				"d-media": tftypes.NewValue(tftypes.String, "rw"),
			}),
		}),
		tftypes.NewValue(elemT, map[string]tftypes.Value{
			"client": tftypes.NewValue(tftypes.String, "192.0.2.20"),
			"async":  tftypes.NewValue(tftypes.Bool, false),
			"shares": tftypes.NewValue(tftypes.Map{ElementType: tftypes.String}, map[string]tftypes.Value{
				"d-backups": tftypes.NewValue(tftypes.String, "rw"),
			}),
		}),
	})
	proposedVal := protoNFSClientsVal(typ, proposedSet, nullAllow)

	resp, err := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName:         "unifidrive_nfs_clients",
		PriorState:       mustDynamicValue(t, typ, priorVal),
		ProposedNewState: mustDynamicValue(t, typ, proposedVal),
		Config:           mustDynamicValue(t, typ, proposedVal),
		PriorPrivate:     protoPrivateMap(t, map[string]any{privateKeyNFSDigest: liveNFSDigest(t, srv)}),
	})
	if err != nil {
		t.Fatalf("PlanResourceChange rpc err: %v", err)
	}
	found := false
	for _, d := range resp.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			t.Fatalf("unexpected error: %s: %s", d.Summary, d.Detail)
		}
		if d.Severity == tfprotov6.DiagnosticSeverityWarning &&
			d.Summary == "NFS share export will be removed" &&
			strings.Contains(d.Detail, "192.0.2.10") &&
			strings.Contains(d.Detail, "d-backups") &&
			strings.Contains(d.Detail, "ro") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected RemovedExports warning for 192.0.2.10 / d-backups, got: %+v", resp.Diagnostics)
	}
}
