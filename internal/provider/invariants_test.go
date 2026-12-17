package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func protoResourceType(t *testing.T, ps tfprotov6.ProviderServer, typeName string) tftypes.Type {
	t.Helper()
	resp, err := ps.GetProviderSchema(context.Background(), &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatalf("GetProviderSchema: %v", err)
	}
	rs, ok := resp.ResourceSchemas[typeName]
	if !ok {
		t.Fatalf("missing resource schema %q", typeName)
	}
	return rs.Block.ValueType()
}

func assertNullNewState(t *testing.T, typ tftypes.Type, newState *tfprotov6.DynamicValue) {
	t.Helper()
	if newState == nil {
		t.Fatal("expected non-nil encoded null NewState after detach-only Delete, got nil")
	}
	decoded, err := newState.Unmarshal(typ)
	if err != nil {
		t.Fatalf("unmarshal NewState: %v", err)
	}
	if !decoded.IsNull() {
		t.Fatalf("expected null NewState after detach-only Delete, got %s", decoded.String())
	}
}

// TestInvariantsNonDestructiveDeleteDetachOnly verifies that destroying any of
// the 4 detach-only resources removes state (null NewState) without issuing a
// single mutating HTTP request to the NAS.
func TestInvariantsNonDestructiveDeleteDetachOnly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("shared_drive", func(t *testing.T) {
		t.Parallel()
		srv := startNAS(t)
		ps := configuredProtoServer(t, srv)
		typ := protoResourceType(t, ps, "unifidrive_shared_drive")

		prior := mustDynamicValue(t, typ, protoSharedDriveVal(typ, "d-media", "Media", false))
		plannedNull := mustDynamicValue(t, typ, tftypes.NewValue(typ, nil))

		start := len(srv.Requests())
		resp, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
			TypeName:     "unifidrive_shared_drive",
			PriorState:   prior,
			PlannedState: plannedNull,
			Config:       plannedNull,
		})
		if err != nil {
			t.Fatalf("ApplyResourceChange RPC error: %v", err)
		}
		if diagHasErrorContaining(resp.Diagnostics, "") {
			t.Fatalf("unexpected delete diagnostics: %+v", resp.Diagnostics)
		}
		assertNullNewState(t, typ, resp.NewState)
		assertNoMutatingHTTPRequests(t, srv, start)
	})

	t.Run("nfs_clients", func(t *testing.T) {
		t.Parallel()
		srv := startNAS(t)
		ps := configuredProtoServer(t, srv)
		typ := protoResourceType(t, ps, "unifidrive_nfs_clients")

		priorVal := protoNFSClientsVal(
			typ,
			protoKnownNFSClientsSet(t, typ, "ro"),
			tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, nil),
		)
		prior := mustDynamicValue(t, typ, priorVal)
		plannedNull := mustDynamicValue(t, typ, tftypes.NewValue(typ, nil))

		start := len(srv.Requests())
		resp, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
			TypeName:     "unifidrive_nfs_clients",
			PriorState:   prior,
			PlannedState: plannedNull,
			Config:       plannedNull,
		})
		if err != nil {
			t.Fatalf("ApplyResourceChange RPC error: %v", err)
		}
		if diagHasErrorContaining(resp.Diagnostics, "") {
			t.Fatalf("unexpected delete diagnostics: %+v", resp.Diagnostics)
		}
		assertNullNewState(t, typ, resp.NewState)
		assertNoMutatingHTTPRequests(t, srv, start)
	})

	t.Run("access_policy", func(t *testing.T) {
		t.Parallel()
		srv := startNAS(t)
		ps := configuredProtoServer(t, srv)
		typ := protoResourceType(t, ps, "unifidrive_shared_drive_access_policy")
		objT := mustType[tftypes.Object](t, typ)

		priorVal := tftypes.NewValue(typ, map[string]tftypes.Value{
			"id":                        tftypes.NewValue(tftypes.String, "d-media"),
			"shared_drive_id":           tftypes.NewValue(tftypes.String, "d-media"),
			"members":                   tftypes.NewValue(objT.AttributeTypes["members"], []tftypes.Value{}),
			"groups":                    tftypes.NewValue(objT.AttributeTypes["groups"], []tftypes.Value{}),
			"require_exclusivity_proof": tftypes.NewValue(tftypes.Bool, false),
			"implicit_admin_ids":        tftypes.NewValue(objT.AttributeTypes["implicit_admin_ids"], []tftypes.Value{}),
			"nfs_export_clients":        tftypes.NewValue(objT.AttributeTypes["nfs_export_clients"], []tftypes.Value{}),
			"public_link_count":         tftypes.NewValue(tftypes.Number, 0),
			"smb_enabled":               tftypes.NewValue(tftypes.Bool, true),
			"time_machine_enabled":      tftypes.NewValue(tftypes.Bool, false),
			"exclusivity_verifiable":    tftypes.NewValue(tftypes.Bool, true),
			"unverifiable_channels":     tftypes.NewValue(objT.AttributeTypes["unverifiable_channels"], []tftypes.Value{}),
		})
		prior := mustDynamicValue(t, typ, priorVal)
		plannedNull := mustDynamicValue(t, typ, tftypes.NewValue(typ, nil))

		start := len(srv.Requests())
		resp, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
			TypeName:     "unifidrive_shared_drive_access_policy",
			PriorState:   prior,
			PlannedState: plannedNull,
			Config:       plannedNull,
		})
		if err != nil {
			t.Fatalf("ApplyResourceChange RPC error: %v", err)
		}
		if diagHasErrorContaining(resp.Diagnostics, "") {
			t.Fatalf("unexpected delete diagnostics: %+v", resp.Diagnostics)
		}
		assertNullNewState(t, typ, resp.NewState)
		assertNoMutatingHTTPRequests(t, srv, start)
	})

	t.Run("snapshot_policy", func(t *testing.T) {
		t.Parallel()
		srv := startNAS(t)
		ps := configuredProtoServer(t, srv)
		typ := protoResourceType(t, ps, "unifidrive_shared_drive_snapshot_policy")

		priorVal := tftypes.NewValue(typ, map[string]tftypes.Value{
			"id":                             tftypes.NewValue(tftypes.String, "d-media"),
			"shared_drive_id":                tftypes.NewValue(tftypes.String, "d-media"),
			"schedule_enabled":               tftypes.NewValue(tftypes.Bool, true),
			"max_snapshots":                  tftypes.NewValue(tftypes.Number, 16),
			"weekdays":                       tftypes.NewValue(tftypes.String, "*"),
			"monthdays":                      tftypes.NewValue(tftypes.String, ""),
			"first_run_time":                 tftypes.NewValue(tftypes.String, "00:00"),
			"last_run_time":                  tftypes.NewValue(tftypes.String, "23:59"),
			"interval_minutes":               tftypes.NewValue(tftypes.Number, 0),
			"allow_prune_existing_snapshots": tftypes.NewValue(tftypes.Bool, false),
			"existing_snapshot_count":        tftypes.NewValue(tftypes.Number, 0),
			"locked_snapshot_count":          tftypes.NewValue(tftypes.Number, 0),
			"latest_snapshot_at":             tftypes.NewValue(tftypes.String, nil),
			"independent_backup":             tftypes.NewValue(tftypes.Bool, false),
		})
		prior := mustDynamicValue(t, typ, priorVal)
		plannedNull := mustDynamicValue(t, typ, tftypes.NewValue(typ, nil))

		start := len(srv.Requests())
		resp, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
			TypeName:     "unifidrive_shared_drive_snapshot_policy",
			PriorState:   prior,
			PlannedState: plannedNull,
			Config:       plannedNull,
		})
		if err != nil {
			t.Fatalf("ApplyResourceChange RPC error: %v", err)
		}
		if diagHasErrorContaining(resp.Diagnostics, "") {
			t.Fatalf("unexpected delete diagnostics: %+v", resp.Diagnostics)
		}
		assertNullNewState(t, typ, resp.NewState)
		assertNoMutatingHTTPRequests(t, srv, start)
	})
}

// TestInvariantsFailClosedVanishedDriveReadPreservesState verifies Read emits
// the vanished-drive recovery diagnostic and retains the tracked drive identity
// in state (never removing the resource).
func TestInvariantsFailClosedVanishedDriveReadPreservesState(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	srv := startNAS(t)
	ps := configuredProtoServer(t, srv)
	typ := protoResourceType(t, ps, "unifidrive_shared_drive")

	prior := mustDynamicValue(t, typ, protoSharedDriveVal(typ, "d-vanished", "GhostShare", false))
	resp, err := ps.ReadResource(ctx, &tfprotov6.ReadResourceRequest{
		TypeName:     "unifidrive_shared_drive",
		CurrentState: prior,
	})
	if err != nil {
		t.Fatalf("ReadResource RPC error: %v", err)
	}
	foundExpectedDiag := false
	for _, d := range resp.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityError &&
			d.Summary == "Shared drive not found on NAS" &&
			strings.Contains(d.Detail, `"GhostShare"`) &&
			strings.Contains(d.Detail, `"d-vanished"`) &&
			strings.Contains(d.Detail, "keeps the resource in state and fails closed") {
			foundExpectedDiag = true
			break
		}
	}
	if !foundExpectedDiag {
		t.Fatalf("expected vanished-drive recovery diagnostic, got: %+v", resp.Diagnostics)
	}
	if resp.NewState == nil {
		t.Fatal("expected state to remain present on vanished-drive Read")
	}
	decoded, err := resp.NewState.Unmarshal(typ)
	if err != nil {
		t.Fatalf("unmarshal NewState: %v", err)
	}
	if decoded.IsNull() {
		t.Fatal("vanished-drive Read must NEVER remove the resource from state")
	}
	var attrs map[string]tftypes.Value
	if err := decoded.As(&attrs); err != nil {
		t.Fatalf("decoded.As: %v", err)
	}
	if !attrs["id"].Equal(tftypes.NewValue(tftypes.String, "d-vanished")) {
		t.Fatalf("retained id = %s, want \"d-vanished\"", attrs["id"])
	}
	if !attrs["name"].Equal(tftypes.NewValue(tftypes.String, "GhostShare")) {
		t.Fatalf("retained name = %s, want \"GhostShare\"", attrs["name"])
	}
}

// TestInvariantsSnapshotIndependentBackupAlwaysFalse verifies that snapshot
// policy planning always sets independent_backup to a known boolean false
// (never null, unknown, or true).
func TestInvariantsSnapshotIndependentBackupAlwaysFalse(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	srv := startNAS(t, testnas.WithDrives(testnas.DefaultDrives()))
	ps := configuredProtoServer(t, srv)
	typ := protoResourceType(t, ps, "unifidrive_shared_drive_snapshot_policy")

	cfgVal := tftypes.NewValue(typ, map[string]tftypes.Value{
		"id":                             tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"shared_drive_id":                tftypes.NewValue(tftypes.String, "d-media"),
		"schedule_enabled":               tftypes.NewValue(tftypes.Bool, true),
		"max_snapshots":                  tftypes.NewValue(tftypes.Number, 16),
		"weekdays":                       tftypes.NewValue(tftypes.String, "*"),
		"monthdays":                      tftypes.NewValue(tftypes.String, ""),
		"first_run_time":                 tftypes.NewValue(tftypes.String, "00:00"),
		"last_run_time":                  tftypes.NewValue(tftypes.String, "23:59"),
		"interval_minutes":               tftypes.NewValue(tftypes.Number, 0),
		"allow_prune_existing_snapshots": tftypes.NewValue(tftypes.Bool, false),
		"existing_snapshot_count":        tftypes.NewValue(tftypes.Number, tftypes.UnknownValue),
		"locked_snapshot_count":          tftypes.NewValue(tftypes.Number, tftypes.UnknownValue),
		"latest_snapshot_at":             tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"independent_backup":             tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
	})
	nullVal := mustDynamicValue(t, typ, tftypes.NewValue(typ, nil))
	proposed := mustDynamicValue(t, typ, cfgVal)

	resp, err := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
		TypeName:         "unifidrive_shared_drive_snapshot_policy",
		PriorState:       nullVal,
		ProposedNewState: proposed,
		Config:           proposed,
	})
	if err != nil {
		t.Fatalf("PlanResourceChange RPC error: %v", err)
	}
	if diagHasErrorContaining(resp.Diagnostics, "") {
		t.Fatalf("unexpected plan error: %+v", resp.Diagnostics)
	}
	planned, err := resp.PlannedState.Unmarshal(typ)
	if err != nil {
		t.Fatalf("unmarshal PlannedState: %v", err)
	}
	var attrs map[string]tftypes.Value
	if err := planned.As(&attrs); err != nil {
		t.Fatalf("planned.As: %v", err)
	}
	wantFalse := tftypes.NewValue(tftypes.Bool, false)
	if !attrs["independent_backup"].Equal(wantFalse) {
		t.Fatalf("independent_backup = %s, want %s", attrs["independent_backup"], wantFalse)
	}
}
