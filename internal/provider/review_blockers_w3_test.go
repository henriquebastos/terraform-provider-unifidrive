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

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

// Blocker 4: require_exclusivity_proof = true MUST reject proposed groups whose
// membership is unknown during ModifyPlan (both Create and Update) with zero writes.
func TestAccessPolicyExclusivityProofChecksProposedGroups(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	srv.SetDrives(append(srv.Drives(), testnas.Drive{
		ID:                  "d-clean",
		Name:                "clean_share",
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
	// Group exists in /user_groups WITHOUT membership arrays (unknown membership).
	srv.InjectRawBody("/proxy/users/api/v2/user_groups", http.StatusOK,
		`{"code":1,"codeS":"SUCCESS","msg":"success","data":[{"unique_id":"g-opaque","name":"Opaque"}]}`)

	since := len(srv.Requests())
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			// Create proposing g-opaque MUST fail at ModifyPlan before any mutation.
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive_access_policy" "clean" {
  shared_drive_id           = "d-clean"
  require_exclusivity_proof = true
  members                   = []
  groups = [
    { group_id = "g-opaque", role = "viewer" },
  ]
}
`,
				ExpectError: regexp.MustCompile(`Exclusivity proof failed[\s\S]*group:g-opaque:membership_unresolvable`),
			},
		},
	})
	assertNoMutatingHTTPRequests(t, srv, since)

	// Now create clean empty policy, then attempt Update adding g-opaque -> MUST fail at plan!
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive_access_policy" "clean" {
  shared_drive_id           = "d-clean"
  require_exclusivity_proof = true
  members                   = []
  groups                    = []
}
`,
			},
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive_access_policy" "clean" {
  shared_drive_id           = "d-clean"
  require_exclusivity_proof = true
  members                   = []
  groups = [
    { group_id = "g-opaque", role = "viewer" },
  ]
}
`,
				ExpectError: regexp.MustCompile(`Exclusivity proof failed[\s\S]*group:g-opaque:membership_unresolvable`),
			},
		},
	})
	if len(srv.GroupMutations()) != 0 {
		t.Fatalf("expected 0 group mutations when proposed group fails exclusivity proof, got %d", len(srv.GroupMutations()))
	}
}

// Blocker 5: First-time Create on access_policy and access_grant MUST fail
// closed (requiring import) when differing grants already exist on the NAS.
func TestFirstCreateGuardsPreventSilentOverwrite(t *testing.T) {
	t.Parallel()
	const aliceID = "66666666-6666-4666-8666-666666666666"
	srv := startNAS(t)
	srv.MutateDrive("d-media", func(d *testnas.Drive) {
		d.Members = []testnas.DriveMember{{ID: aliceID, Role: "owner"}}
	})

	since := len(srv.Requests())
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			// access_policy Create with empty members would silently revoke alice -> blocked!
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive_access_policy" "media" {
  shared_drive_id = "d-media"
  members         = []
  groups          = []
}
`,
				ExpectError: regexp.MustCompile(`Existing access policy differs on NAS[\s\S]*tofu import`),
			},
			// access_grant Create trying to downgrade alice owner -> viewer -> blocked!
			{
				Config: providerConfig(srv) + fmt.Sprintf(`
resource "unifidrive_shared_drive_access_grant" "alice" {
  shared_drive_id = "d-media"
  principal_type  = "user"
  principal_id    = %q
  role            = "viewer"
}
`, aliceID),
				ExpectError: regexp.MustCompile(`Existing access grant differs on NAS[\s\S]*tofu import`),
			},
		},
	})
	assertNoMutatingHTTPRequests(t, srv, since)
}

// Blocker 6: access_grant Destroy MUST require a valid prior AccessGrantDigest
// whenever the parent drive exists, while still detaching cleanly on ErrDriveNotFound.
func TestAccessGrantDestroyRequiresPrivateDigestWhenParentExists(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const aliceID = "66666666-6666-4666-8666-666666666666"
	srv := startNAS(t)
	srv.MutateDrive("d-media", func(d *testnas.Drive) {
		d.Members = []testnas.DriveMember{{ID: aliceID, Role: "editor"}}
	})

	ps := configuredProtoServer(t, srv)
	schemaResp, err := ps.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatalf("GetProviderSchema: %v", err)
	}
	grantType := schemaResp.ResourceSchemas["unifidrive_shared_drive_access_grant"].ValueType()
	priorVal := tftypes.NewValue(grantType, map[string]tftypes.Value{
		"id":              tftypes.NewValue(tftypes.String, "d-media:user:"+aliceID),
		"shared_drive_id": tftypes.NewValue(tftypes.String, "d-media"),
		"principal_type":  tftypes.NewValue(tftypes.String, "user"),
		"principal_id":    tftypes.NewValue(tftypes.String, aliceID),
		"role":            tftypes.NewValue(tftypes.String, "editor"),
	})
	nullVal := tftypes.NewValue(grantType, nil)

	// 1. PlanResourceChange (Destroy) with missing private digest fails closed!
	since := len(srv.Requests())
	planResp, err := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName:         "unifidrive_shared_drive_access_grant",
		PriorState:       mustDynamicValue(t, grantType, priorVal),
		ProposedNewState: mustDynamicValue(t, grantType, nullVal),
		Config:           mustDynamicValue(t, grantType, nullVal),
		PriorPrivate:     nil,
	})
	if err != nil {
		t.Fatalf("PlanResourceChange: %v", err)
	}
	if !diagHasErrorContaining(planResp.Diagnostics, "Missing update precondition digest") {
		t.Fatalf("expected Missing update precondition digest on destroy plan without private digest, got %+v", planResp.Diagnostics)
	}
	assertNoMutatingHTTPRequests(t, srv, since)

	// 2. ApplyResourceChange (Delete) directly without private digest fails closed while parent exists!
	since = len(srv.Requests())
	applyResp, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName:       "unifidrive_shared_drive_access_grant",
		PriorState:     mustDynamicValue(t, grantType, priorVal),
		PlannedState:   mustDynamicValue(t, grantType, nullVal),
		Config:         mustDynamicValue(t, grantType, nullVal),
		PlannedPrivate: nil,
	})
	if err != nil {
		t.Fatalf("ApplyResourceChange: %v", err)
	}
	if !diagHasErrorContaining(applyResp.Diagnostics, "Missing update precondition digest") {
		t.Fatalf("expected Missing update precondition digest on Delete without private digest while parent exists, got %+v", applyResp.Diagnostics)
	}
	assertNoMutatingHTTPRequests(t, srv, since)

	// 3. Once parent drive vanishes, Delete detaches cleanly with warning even without private digest!
	if !srv.DropDrive("d-media") {
		t.Fatal("failed to drop d-media")
	}
	applyGoneResp, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName:       "unifidrive_shared_drive_access_grant",
		PriorState:     mustDynamicValue(t, grantType, priorVal),
		PlannedState:   mustDynamicValue(t, grantType, nullVal),
		Config:         mustDynamicValue(t, grantType, nullVal),
		PlannedPrivate: nil,
	})
	if err != nil {
		t.Fatalf("ApplyResourceChange vanished parent: %v", err)
	}
	for _, d := range applyGoneResp.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			t.Fatalf("expected warning-only detach when parent vanished, got error: %+v", d)
		}
	}
}

// Blocker 7: Whitespace-padded principal and drive IDs MUST be rejected before
// any NAS mutation across shared_drive initial_access, access_policy,
// access_grant, and snapshot_policy.
func TestWhitespacePaddedIDsRejectedBeforeMutation(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	since := len(srv.Requests())

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive" "ws" {
  name = "ws_share"
  initial_access = {
    members = [{ user_id = " alice ", role = "editor" }]
  }
}
`,
				ExpectError: regexp.MustCompile(`Whitespace-padded user_id`),
			},
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive_access_policy" "ws" {
  shared_drive_id = "d-media"
  members         = []
  groups          = [{ group_id = " g-1 ", role = "viewer" }]
}
`,
				ExpectError: regexp.MustCompile(`Whitespace-padded group_id`),
			},
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive_access_grant" "ws" {
  shared_drive_id = "d-media"
  principal_type  = "user"
  principal_id    = " alice "
  role            = "viewer"
}
`,
				ExpectError: regexp.MustCompile(`Whitespace-padded principal_id`),
			},
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive_snapshot_policy" "ws" {
  shared_drive_id  = " d-media "
  schedule_enabled = false
  max_snapshots    = 7
}
`,
				ExpectError: regexp.MustCompile(`Whitespace-padded shared_drive_id`),
			},
		},
	})
	assertNoMutatingHTTPRequests(t, srv, since)
}

// Blocker 8: Server-originated identity PII on /proxy/users/api/... and
// identity-bearing Drive routes MUST be suppressed on access data sources and
// access policy/grant resources.
func TestAccessAnalysisSuppressesIdentityPIIInDiagnostics(t *testing.T) {
	t.Parallel()
	const leakedPII = "Jane Confidential DisplayName"
	srv := startNAS(t)
	srv.InjectRawBody("/proxy/users/api/v2/users", http.StatusInternalServerError,
		`{"message":"internal error for `+leakedPII+`"}`)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			{
				Config: providerConfig(srv) + `
data "unifidrive_shared_drive_access" "media" {
  shared_drive_id = "d-media"
}
`,
				ExpectError: regexp.MustCompile(`UniFi Drive NAS unavailable`),
			},
		},
	})

	// Also assert directly via protocol RPC that the diagnostic text contains ZERO leaked PII!
	ctx := context.Background()
	ps := configuredProtoServer(t, srv)
	schemaResp, err := ps.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatalf("GetProviderSchema: %v", err)
	}
	dsType := schemaResp.DataSourceSchemas["unifidrive_shared_drive_access"].ValueType()
	objT := mustType[tftypes.Object](t, dsType)
	cfgMap := make(map[string]tftypes.Value, len(objT.AttributeTypes))
	for k, at := range objT.AttributeTypes {
		cfgMap[k] = tftypes.NewValue(at, nil)
	}
	cfgMap["shared_drive_id"] = tftypes.NewValue(tftypes.String, "d-media")

	readResp, err := ps.ReadDataSource(ctx, &tfprotov6.ReadDataSourceRequest{
		TypeName: "unifidrive_shared_drive_access",
		Config:   mustDynamicValue(t, dsType, tftypes.NewValue(dsType, cfgMap)),
	})
	if err != nil {
		t.Fatalf("ReadDataSource: %v", err)
	}
	if len(readResp.Diagnostics) == 0 {
		t.Fatal("expected error diagnostic from failed /proxy/users/api/v2/users")
	}
	for _, d := range readResp.Diagnostics {
		if strings.Contains(d.Summary, leakedPII) || strings.Contains(d.Detail, leakedPII) {
			t.Fatalf("diagnostic leaked identity PII %q: summary=%q detail=%q", leakedPII, d.Summary, d.Detail)
		}
	}
}

// Blocker 9: Wholly unknown optional nested objects on unifidrive_shared_drive
// MUST NOT cause Plugin Framework Value Conversion Errors during ValidateConfig
// or PlanResourceChange.
func TestSharedDriveUnknownOptionalNestedObjectsHandledCleanly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv := startNAS(t)
	ps := configuredProtoServer(t, srv)
	typ := protoSharedDriveType(t, ps)
	objT := mustType[tftypes.Object](t, typ)

	mkVal := func(name string, isConfig bool, unknownNested bool) tftypes.Value {
		nestedVal := func(k string) tftypes.Value {
			if unknownNested {
				return tftypes.NewValue(objT.AttributeTypes[k], tftypes.UnknownValue)
			}
			return tftypes.NewValue(objT.AttributeTypes[k], nil)
		}
		ro := func(t tftypes.Type) tftypes.Value {
			if isConfig {
				return tftypes.NewValue(t, nil)
			}
			return tftypes.NewValue(t, tftypes.UnknownValue)
		}
		allowRename := tftypes.NewValue(tftypes.Bool, false)
		if isConfig {
			allowRename = tftypes.NewValue(tftypes.Bool, nil)
		}
		return tftypes.NewValue(typ, map[string]tftypes.Value{
			"id":                       ro(tftypes.String),
			"name":                     tftypes.NewValue(tftypes.String, name),
			"allow_rename":             allowRename,
			"type":                     ro(tftypes.String),
			"status":                   ro(tftypes.String),
			"nfs_isolated":             ro(tftypes.Bool),
			"quota":                    ro(tftypes.Number),
			"observed_quota_bytes":     ro(tftypes.Number),
			"observed_quota_unlimited": ro(tftypes.Bool),
			"observed_quota_known":     ro(tftypes.Bool),
			"observed_quota_gb":        ro(tftypes.Number),
			"usage_bytes":              ro(tftypes.Number),
			"samba_recycle_enabled":    ro(tftypes.Bool),
			"security":                 ro(tftypes.String),
			"encryption_status":        ro(tftypes.String),
			"snapshot_enabled":         ro(tftypes.Bool),
			"remote_backup_enabled":    ro(tftypes.Bool),
			"storage_pool_id":          tftypes.NewValue(tftypes.String, "pool-1"),
			"quota_policy":             nestedVal("quota_policy"),
			"recycle_bin":              nestedVal("recycle_bin"),
			"encryption":               nestedVal("encryption"),
			"initial_access":           nestedVal("initial_access"),
		})
	}

	cfgObj := mkVal("dynamic_share", true, true)
	proposedObj := mkVal("dynamic_share", false, true)
	valResp, err := ps.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
		TypeName: "unifidrive_shared_drive",
		Config:   mustDynamicValue(t, typ, cfgObj),
	})
	if err != nil {
		t.Fatalf("ValidateResourceConfig: %v", err)
	}
	for _, d := range valResp.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			t.Fatalf("unexpected ValidateResourceConfig error for unknown nested objects: %+v", d)
		}
	}

	planResp, err := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName:         "unifidrive_shared_drive",
		PriorState:       mustDynamicValue(t, typ, tftypes.NewValue(typ, nil)),
		ProposedNewState: mustDynamicValue(t, typ, proposedObj),
		Config:           mustDynamicValue(t, typ, cfgObj),
	})
	if err != nil {
		t.Fatalf("PlanResourceChange: %v", err)
	}
	for _, d := range planResp.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			t.Fatalf("unexpected PlanResourceChange error for unknown nested objects: %+v", d)
		}
	}
}

// Blocker 10: Legacy /v1/drives-only refresh & rename compatibility when
// /v1/shared returns confirmed 404/405 for unmanaged configs, while failing
// closed for managed v4.6.4 blocks or non-404/405 errors.
func TestSharedDriveLegacyMissingSharedRouteFallbackAndFailClosed(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	srv.InjectStatus("/proxy/drive/api/v1/shared", http.StatusNotFound)

	// 1. Unmanaged legacy shared_drive refreshes and plans cleanly when /v1/shared is 404!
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
				Config:   providerConfig(srv) + hclDrive("Media"),
				PlanOnly: true,
			},
			// 2. Adding a managed v4.6.4 block (quota_policy) fails closed when /v1/shared is 404!
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive" "media" {
  name = "Media"
  quota_policy = {
    limit_gb = 100
  }
}
`,
				ExpectError: regexp.MustCompile(`endpoint or resource not found`),
			},
		},
	})

	// 3. HTTP 500 on /v1/shared MUST fail closed even for unmanaged legacy shared_drive!
	srv.ClearFaults()
	srv.InjectStatus("/proxy/drive/api/v1/shared", http.StatusInternalServerError)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			{
				Config:        providerConfig(srv) + hclDrive("Media"),
				ResourceName:  "unifidrive_shared_drive.media",
				ImportState:   true,
				ImportStateId: "d-media",
				ExpectError:   regexp.MustCompile(`UniFi Drive NAS unavailable`),
			},
		},
	})
}

// Blocker 11: data.unifidrive_drives rejects contradictory /drives vs /shared
// inventories with KindContractDrift.
func TestDrivesDataSourceRejectsContradictorySharedInventory(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	srv.InjectMethodRawBody(http.MethodGet, "/proxy/drive/api/v1/shared", http.StatusOK,
		`{"type":"collection","err":null,"total":1,"offset":0,"data":[{"id":"d-media","name":"WrongName","status":"active","quota":0,"usage":0,"nfsIsolated":false,"storagePoolId":"pool-1","security":"none","encryptionStatus":"unencrypted","members":[],"groups":[]}]}`)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{{
			Config:      providerConfig(srv) + `data "unifidrive_drives" "all" {}`,
			ExpectError: regexp.MustCompile(`contract drift`),
		}},
	})
}

// Blocker 12 & 13:
//   - Blocker 12: Importing a drive without an enabled snapshot policy (settingId=null, maxCount=0) MUST fail closed.
//   - Blocker 13: Applying a paused snapshot policy (schedule_enabled=false) when firmware retains a prior schedule
//     window MUST NOT cause a Terraform plan-vs-apply consistency error.
func TestSnapshotPolicyAbsentImportRejectedAndPausedScheduleConsistent(t *testing.T) {
	t.Parallel()
	// Blocker 12: d-media has no snapshot policy enabled (settingId=null, maxCount=0).
	srv := startNAS(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive_snapshot_policy" "media" {
  shared_drive_id  = "d-media"
  schedule_enabled = false
  max_snapshots    = 7
}
`,
				ResourceName:  "unifidrive_shared_drive_snapshot_policy.media",
				ImportState:   true,
				ImportStateId: "d-media",
				ExpectError:   regexp.MustCompile(`Snapshot policy not enabled on shared drive`),
			},
		},
	})

	// Blocker 5 residual + Blocker 13:
	//   - Existing paused policy with differing inactive schedule ("1,3,5") MUST be rejected on Create without import.
	//   - After import, applying schedule_enabled=false when firmware retains the prior inactive schedule window
	//     ("1,3,5" / "03:00"-"05:00" / interval 60) MUST NOT cause a Terraform plan-vs-apply consistency error.
	srv2 := startNAS(t)
	srv2.InjectMethodRawBody(http.MethodGet, "/proxy/drive/api/v1/systems/snapshot", http.StatusOK,
		`{"type":"single","err":null,"data":{"personal":[],"shared":[{"settingId":"snap-paused","totalCount":0,"lockedCount":0,"maxCount":7,"schedule":{"enable":false,"weekdays":"1,3,5","monthdays":"","firstRunTime":"03:00","lastRunTime":"05:00","interval":60},"sharedDrive":{"id":"d-media","name":"Media","status":"active"}}]}}`)

	since := len(srv2.Requests())
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			// 1. Fresh Create with default schedule ("*") over existing paused policy ("1,3,5") fails closed!
			{
				Config: providerConfig(srv2) + `
resource "unifidrive_shared_drive_snapshot_policy" "media" {
  shared_drive_id  = "d-media"
  schedule_enabled = false
  max_snapshots    = 7
}
`,
				ExpectError: regexp.MustCompile(`Existing snapshot policy differs on NAS[\s\S]*tofu import`),
			},
			// 2. Import the existing paused policy first.
			{
				Config: providerConfig(srv2) + `
resource "unifidrive_shared_drive_snapshot_policy" "media" {
  shared_drive_id  = "d-media"
  schedule_enabled = false
  max_snapshots    = 7
}
`,
				ResourceName:       "unifidrive_shared_drive_snapshot_policy.media",
				ImportState:        true,
				ImportStateId:      "d-media",
				ImportStatePersist: true,
			},
			// 3. Apply paused policy with default schedule fields while firmware keeps returning "1,3,5".
			{
				Config: providerConfig(srv2) + `
resource "unifidrive_shared_drive_snapshot_policy" "media" {
  shared_drive_id  = "d-media"
  schedule_enabled = false
  max_snapshots    = 7
}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("unifidrive_shared_drive_snapshot_policy.media", "schedule_enabled", "false"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_snapshot_policy.media", "max_snapshots", "7"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_snapshot_policy.media", "weekdays", "*"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_snapshot_policy.media", "first_run_time", "00:00"),
				),
			},
			// 4. Subsequent plan MUST be empty (zero drift, zero plan-vs-apply mismatch)!
			{
				Config: providerConfig(srv2) + `
resource "unifidrive_shared_drive_snapshot_policy" "media" {
  shared_drive_id  = "d-media"
  schedule_enabled = false
  max_snapshots    = 7
}
`,
				PlanOnly: true,
			},
		},
	})
	if len(srv2.SnapshotSettingUpdates()) == 0 {
		t.Fatalf("expected snapshot PUT after import, got 0 (requests since=%d total=%d)", since, len(srv2.Requests()))
	}
}

// Stage 3C Surgical Fix #1 & #3:
//   - Fix #1: If post-apply checkExclusivityProof fails in Create after NAS grants were mutated,
//     the provider MUST still persist state and private digest so live grants remain tracked.
//   - Fix #3: Plan-time exclusivity check MUST inspect every known group_id even when another
//     element/role or members set contains unknown values.
func TestAccessPolicySurgicalFixesStatePersistenceAndPartialUnknownGroups(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const aliceID = "66666666-6666-4666-8666-666666666666"

	// Part A (Fix #3): Partial unknown group/member during PlanResourceChange still catches known unresolvable group.
	t.Run("partial_unknown_groups_still_checked_at_plan_time", func(t *testing.T) {
		srv := startNAS(t)
		srv.SetDrives(append(srv.Drives(), testnas.Drive{
			ID:                  "d-clean",
			Name:                "clean_share",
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
		srv.InjectRawBody("/proxy/users/api/v2/user_groups", http.StatusOK,
			`{"code":1,"codeS":"SUCCESS","msg":"success","data":[{"unique_id":"g-opaque","name":"Opaque"}]}`)

		ps := configuredProtoServer(t, srv)
		schemaResp, err := ps.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
		if err != nil {
			t.Fatalf("GetProviderSchema: %v", err)
		}
		polType := schemaResp.ResourceSchemas["unifidrive_shared_drive_access_policy"].ValueType()
		objT := mustType[tftypes.Object](t, polType)
		memberElemType := mustType[tftypes.Set](t, objT.AttributeTypes["members"]).ElementType
		groupElemType := mustType[tftypes.Set](t, objT.AttributeTypes["groups"]).ElementType

		proposedVal := tftypes.NewValue(polType, map[string]tftypes.Value{
			"id":                        tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
			"shared_drive_id":           tftypes.NewValue(tftypes.String, "d-clean"),
			"require_exclusivity_proof": tftypes.NewValue(tftypes.Bool, true),
			"members": tftypes.NewValue(objT.AttributeTypes["members"], []tftypes.Value{
				tftypes.NewValue(memberElemType, map[string]tftypes.Value{
					"user_id": tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
					"role":    tftypes.NewValue(tftypes.String, "viewer"),
				}),
			}),
			"groups": tftypes.NewValue(objT.AttributeTypes["groups"], []tftypes.Value{
				tftypes.NewValue(groupElemType, map[string]tftypes.Value{
					"group_id": tftypes.NewValue(tftypes.String, "g-opaque"),
					"role":     tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
				}),
				tftypes.NewValue(groupElemType, map[string]tftypes.Value{
					"group_id": tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
					"role":     tftypes.NewValue(tftypes.String, "viewer"),
				}),
			}),
			"implicit_admin_ids":     tftypes.NewValue(objT.AttributeTypes["implicit_admin_ids"], tftypes.UnknownValue),
			"nfs_export_clients":     tftypes.NewValue(objT.AttributeTypes["nfs_export_clients"], tftypes.UnknownValue),
			"public_link_count":      tftypes.NewValue(tftypes.Number, tftypes.UnknownValue),
			"smb_enabled":            tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
			"time_machine_enabled":   tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
			"exclusivity_verifiable": tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
			"unverifiable_channels":  tftypes.NewValue(objT.AttributeTypes["unverifiable_channels"], tftypes.UnknownValue),
		})

		since := len(srv.Requests())
		planResp, err := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
			TypeName:         "unifidrive_shared_drive_access_policy",
			PriorState:       mustDynamicValue(t, polType, tftypes.NewValue(polType, nil)),
			ProposedNewState: mustDynamicValue(t, polType, proposedVal),
			Config:           mustDynamicValue(t, polType, proposedVal),
		})
		if err != nil {
			t.Fatalf("PlanResourceChange: %v", err)
		}
		if !diagHasErrorContaining(planResp.Diagnostics, "group:g-opaque:membership_unresolvable") {
			t.Fatalf("expected plan-time exclusivity failure for known g-opaque despite unknown siblings, got %+v", planResp.Diagnostics)
		}
		assertNoMutatingHTTPRequests(t, srv, since)
	})

	// Part B (Fix #1): Post-create exclusivity failure MUST still persist state and private digest!
	t.Run("post_create_exclusivity_failure_preserves_state_and_private", func(t *testing.T) {
		srv := startNAS(t)
		srv.SetDrives(append(srv.Drives(), testnas.Drive{
			ID:                  "d-clean",
			Name:                "clean_share",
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
		// Flip /v1/groups to 403 AFTER the first read (pre-check passes, post-apply check fails).
		var groupReads int
		srv.SetHook(func(method, reqPath string) (int, string, bool) {
			if method == http.MethodGet && reqPath == "/proxy/drive/api/v1/groups" {
				groupReads++
				if groupReads >= 2 {
					return http.StatusForbidden, `{"err":{"code":"forbidden"}}`, true
				}
			}
			return 0, "", false
		})

		ps := configuredProtoServer(t, srv)
		schemaResp, err := ps.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
		if err != nil {
			t.Fatalf("GetProviderSchema: %v", err)
		}
		polType := schemaResp.ResourceSchemas["unifidrive_shared_drive_access_policy"].ValueType()
		objT := mustType[tftypes.Object](t, polType)
		memberElemType := mustType[tftypes.Set](t, objT.AttributeTypes["members"]).ElementType

		plannedVal := tftypes.NewValue(polType, map[string]tftypes.Value{
			"id":                        tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
			"shared_drive_id":           tftypes.NewValue(tftypes.String, "d-clean"),
			"require_exclusivity_proof": tftypes.NewValue(tftypes.Bool, true),
			"members": tftypes.NewValue(objT.AttributeTypes["members"], []tftypes.Value{
				tftypes.NewValue(memberElemType, map[string]tftypes.Value{
					"user_id": tftypes.NewValue(tftypes.String, aliceID),
					"role":    tftypes.NewValue(tftypes.String, "editor"),
				}),
			}),
			"groups":                 tftypes.NewValue(objT.AttributeTypes["groups"], []tftypes.Value{}),
			"implicit_admin_ids":     tftypes.NewValue(objT.AttributeTypes["implicit_admin_ids"], tftypes.UnknownValue),
			"nfs_export_clients":     tftypes.NewValue(objT.AttributeTypes["nfs_export_clients"], tftypes.UnknownValue),
			"public_link_count":      tftypes.NewValue(tftypes.Number, tftypes.UnknownValue),
			"smb_enabled":            tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
			"time_machine_enabled":   tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
			"exclusivity_verifiable": tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
			"unverifiable_channels":  tftypes.NewValue(objT.AttributeTypes["unverifiable_channels"], tftypes.UnknownValue),
		})

		applyResp, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
			TypeName:     "unifidrive_shared_drive_access_policy",
			PriorState:   mustDynamicValue(t, polType, tftypes.NewValue(polType, nil)),
			PlannedState: mustDynamicValue(t, polType, plannedVal),
			Config:       mustDynamicValue(t, polType, plannedVal),
		})
		if err != nil {
			t.Fatalf("ApplyResourceChange: %v", err)
		}
		if !diagHasErrorContaining(applyResp.Diagnostics, "Exclusivity proof failed") {
			t.Fatalf("expected post-apply Exclusivity proof failed error, got %+v", applyResp.Diagnostics)
		}
		if applyResp.NewState == nil || len(applyResp.NewState.MsgPack) == 0 {
			t.Fatal("expected NewState to be persisted after NAS mutation even when post-apply exclusivity check failed")
		}
		gotState, err := applyResp.NewState.Unmarshal(polType)
		if err != nil {
			t.Fatalf("unmarshal NewState: %v", err)
		}
		if gotState.IsNull() {
			t.Fatal("expected non-null persisted NewState so live NAS grants remain tracked")
		}
		if len(applyResp.Private) == 0 {
			t.Fatal("expected private access_policy_digest to be persisted alongside NewState")
		}
	})
}
