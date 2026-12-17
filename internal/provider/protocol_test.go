package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func configuredProtoServer(t *testing.T, srv *testnas.Server) tfprotov6.ProviderServer {
	t.Helper()
	ctx := context.Background()
	ps, err := providerserver.NewProtocol6WithError(newWithDeps("test", providerDeps{getenv: mapEnv(nil)})())()
	if err != nil {
		t.Fatalf("new protocol6 server: %v", err)
	}
	schemaResp, err := ps.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatalf("get provider schema: %v", err)
	}
	cfgVal := tftypes.NewValue(schemaResp.Provider.Block.ValueType(), map[string]tftypes.Value{
		"url":                  tftypes.NewValue(tftypes.String, srv.URL()),
		"username":             tftypes.NewValue(tftypes.String, testnas.DefaultUsername),
		"password":             tftypes.NewValue(tftypes.String, testnas.DefaultPassword),
		"api_key":              tftypes.NewValue(tftypes.String, nil),
		"ca_cert_file":         tftypes.NewValue(tftypes.String, nil),
		"ca_cert_pem":          tftypes.NewValue(tftypes.String, string(srv.CAPEM())),
		"insecure_skip_verify": tftypes.NewValue(tftypes.Bool, nil),
		"timeout_seconds":      tftypes.NewValue(tftypes.Number, nil),
	})
	dv, err := tfprotov6.NewDynamicValue(schemaResp.Provider.Block.ValueType(), cfgVal)
	if err != nil {
		t.Fatalf("encode provider config: %v", err)
	}
	resp, err := ps.ConfigureProvider(ctx, &tfprotov6.ConfigureProviderRequest{Config: &dv})
	if err != nil {
		t.Fatalf("configure provider rpc: %v", err)
	}
	for _, d := range resp.Diagnostics {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			t.Fatalf("configure provider error: %s: %s", d.Summary, d.Detail)
		}
	}
	return ps
}

func protoPrivateMap(t *testing.T, kv map[string]any) []byte {
	t.Helper()
	if kv == nil {
		return nil
	}
	raw := make(map[string][]byte, len(kv))
	for k, v := range kv {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal private value for %q: %v", k, err)
		}
		raw[k] = b
	}
	out, err := json.Marshal(raw)
	if err != nil {
		t.Fatalf("marshal private map: %v", err)
	}
	return out
}

func protoSharedDriveType(t *testing.T, ps tfprotov6.ProviderServer) tftypes.Type {
	t.Helper()
	resp, err := ps.GetProviderSchema(context.Background(), &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatalf("get schema: %v", err)
	}
	return resp.ResourceSchemas["unifidrive_shared_drive"].Block.ValueType()
}

func protoNFSClientsType(t *testing.T, ps tfprotov6.ProviderServer) tftypes.Type {
	t.Helper()
	resp, err := ps.GetProviderSchema(context.Background(), &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatalf("get schema: %v", err)
	}
	return resp.ResourceSchemas["unifidrive_nfs_clients"].Block.ValueType()
}

func mustDynamicValue(t *testing.T, typ tftypes.Type, val tftypes.Value) *tfprotov6.DynamicValue {
	t.Helper()
	dv, err := tfprotov6.NewDynamicValue(typ, val)
	if err != nil {
		t.Fatalf("NewDynamicValue: %v", err)
	}
	return &dv
}

func assertNoMutatingHTTPRequests(t *testing.T, srv *testnas.Server, since int) {
	t.Helper()
	reqs := srv.Requests()
	for _, r := range reqs[since:] {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			continue
		}
		if r.Method == http.MethodPost && r.Path == "/api/auth/login" {
			continue
		}
		t.Fatalf("unexpected mutating NAS HTTP request: %s %s", r.Method, r.Path)
	}
}

func diagHasErrorContaining(diags []*tfprotov6.Diagnostic, substr string) bool {
	for _, d := range diags {
		if d.Severity == tfprotov6.DiagnosticSeverityError &&
			(strings.Contains(d.Summary, substr) || strings.Contains(d.Detail, substr)) {
			return true
		}
	}
	return false
}

func mustType[T any](t *testing.T, v any) T {
	t.Helper()
	got, ok := v.(T)
	if !ok {
		var zero T
		t.Fatalf("unexpected type %T, want %T", v, zero)
	}
	return got
}

func protoSharedDriveVal(typ tftypes.Type, id, name string, allowRename bool) tftypes.Value {
	objT, ok := typ.(tftypes.Object)
	if !ok {
		panic("protoSharedDriveVal: expected tftypes.Object")
	}
	return tftypes.NewValue(typ, map[string]tftypes.Value{
		"id":                       tftypes.NewValue(tftypes.String, id),
		"name":                     tftypes.NewValue(tftypes.String, name),
		"allow_rename":             tftypes.NewValue(tftypes.Bool, allowRename),
		"type":                     tftypes.NewValue(tftypes.String, "shared"),
		"status":                   tftypes.NewValue(tftypes.String, "active"),
		"nfs_isolated":             tftypes.NewValue(tftypes.Bool, false),
		"quota":                    tftypes.NewValue(tftypes.Number, 0),
		"observed_quota_bytes":     tftypes.NewValue(tftypes.Number, nil),
		"observed_quota_unlimited": tftypes.NewValue(tftypes.Bool, nil),
		"observed_quota_known":     tftypes.NewValue(tftypes.Bool, false),
		"observed_quota_gb":        tftypes.NewValue(tftypes.Number, nil),
		"usage_bytes":              tftypes.NewValue(tftypes.Number, 0),
		"samba_recycle_enabled":    tftypes.NewValue(tftypes.Bool, nil),
		"security":                 tftypes.NewValue(tftypes.String, "none"),
		"encryption_status":        tftypes.NewValue(tftypes.String, "unencrypted"),
		"snapshot_enabled":         tftypes.NewValue(tftypes.Bool, false),
		"remote_backup_enabled":    tftypes.NewValue(tftypes.Bool, true),
		"storage_pool_id":          tftypes.NewValue(tftypes.String, "pool-1"),
		"quota_policy":             tftypes.NewValue(objT.AttributeTypes["quota_policy"], nil),
		"recycle_bin":              tftypes.NewValue(objT.AttributeTypes["recycle_bin"], nil),
		"encryption":               tftypes.NewValue(objT.AttributeTypes["encryption"], nil),
		"initial_access":           tftypes.NewValue(objT.AttributeTypes["initial_access"], nil),
	})
}

func protoNFSClientsVal(typ tftypes.Type, clientsVal tftypes.Value, allowRemovalVal tftypes.Value) tftypes.Value {
	return tftypes.NewValue(typ, map[string]tftypes.Value{
		"id":                   tftypes.NewValue(tftypes.String, nfsResourceID),
		"clients":              clientsVal,
		"allow_client_removal": allowRemovalVal,
	})
}

func protoKnownNFSClientsSet(t *testing.T, nfsType tftypes.Type, c20Perm string) tftypes.Value {
	t.Helper()
	objT := mustType[tftypes.Object](t, nfsType)
	setT := mustType[tftypes.Set](t, objT.AttributeTypes["clients"])
	elemT := mustType[tftypes.Object](t, setT.ElementType)
	return tftypes.NewValue(setT, []tftypes.Value{
		tftypes.NewValue(elemT, map[string]tftypes.Value{
			"client": tftypes.NewValue(tftypes.String, "192.0.2.10"),
			"async":  tftypes.NewValue(tftypes.Bool, true),
			"shares": tftypes.NewValue(tftypes.Map{ElementType: tftypes.String}, map[string]tftypes.Value{
				"d-media":   tftypes.NewValue(tftypes.String, "rw"),
				"d-backups": tftypes.NewValue(tftypes.String, "ro"),
			}),
		}),
		tftypes.NewValue(elemT, map[string]tftypes.Value{
			"client": tftypes.NewValue(tftypes.String, "192.0.2.20"),
			"async":  tftypes.NewValue(tftypes.Bool, false),
			"shares": tftypes.NewValue(tftypes.Map{ElementType: tftypes.String}, map[string]tftypes.Value{
				"d-backups": tftypes.NewValue(tftypes.String, c20Perm),
			}),
		}),
	})
}

func liveDriveDigest(t *testing.T, srv *testnas.Server, id string) string {
	t.Helper()
	c, err := client.New(client.Config{
		URL:      srv.URL(),
		Username: testnas.DefaultUsername,
		Password: testnas.DefaultPassword,
		CAPEM:    srv.CAPEM(),
	})
	if err != nil {
		t.Fatal(err)
	}
	d, err := c.DriveByID(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return client.DriveDigest(d)
}

func liveNFSDigest(t *testing.T, srv *testnas.Server) string {
	t.Helper()
	c, err := client.New(client.Config{
		URL:      srv.URL(),
		Username: testnas.DefaultUsername,
		Password: testnas.DefaultPassword,
		CAPEM:    srv.CAPEM(),
	})
	if err != nil {
		t.Fatal(err)
	}
	n, err := c.ReadNFS(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return client.NFSDigest(n)
}

// Blocker #1 & #12: Direct protocol-level Update tests proving:
// 1. Missing, empty, null, or malformed PlannedPrivate digests fail closed before any NAS mutation.
// 2. Valid PlannedPrivate digest + external NAS mutation aborts inside Update itself (bypassing ModifyPlan) with zero NAS writes.
func TestProtocolDirectUpdateDigestAndTOCTOU(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	badPrivates := []struct {
		name string
		priv []byte
		want string
	}{
		{"nil_private", nil, "Missing update precondition digest"},
		{"empty_object", protoPrivateMap(t, map[string]any{}), "Missing update precondition digest"},
		{"null_value", protoPrivateMap(t, map[string]any{privateKeyDriveDigest: nil, privateKeyNFSDigest: nil}), "Invalid update precondition digest"},
		{"empty_string", protoPrivateMap(t, map[string]any{privateKeyDriveDigest: "", privateKeyNFSDigest: ""}), "Invalid update precondition digest"},
		{"malformed_digest", protoPrivateMap(t, map[string]any{privateKeyDriveDigest: "sha256:not-64-hex", privateKeyNFSDigest: "md5:1234"}), "Invalid update precondition digest"},
	}

	t.Run("shared_drive_rename_rejects_bad_digest", func(t *testing.T) {
		srv := startNAS(t)
		ps := configuredProtoServer(t, srv)
		typ := protoSharedDriveType(t, ps)
		prior := mustDynamicValue(t, typ, protoSharedDriveVal(typ, "d-media", "Media", true))
		planned := mustDynamicValue(t, typ, protoSharedDriveVal(typ, "d-media", "Media_renamed", true))

		for _, tc := range badPrivates {
			t.Run(tc.name, func(t *testing.T) {
				since := len(srv.Requests())
				resp, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
					TypeName:       "unifidrive_shared_drive",
					PriorState:     prior,
					PlannedState:   planned,
					Config:         planned,
					PlannedPrivate: tc.priv,
				})
				if err != nil {
					t.Fatalf("rpc err: %v", err)
				}
				if !diagHasErrorContaining(resp.Diagnostics, tc.want) {
					t.Fatalf("expected %q diagnostic, got: %+v", tc.want, resp.Diagnostics)
				}
				assertNoMutatingHTTPRequests(t, srv, since)
			})
		}
	})

	t.Run("shared_drive_non_rename_rejects_bad_digest", func(t *testing.T) {
		srv := startNAS(t)
		ps := configuredProtoServer(t, srv)
		typ := protoSharedDriveType(t, ps)
		prior := mustDynamicValue(t, typ, protoSharedDriveVal(typ, "d-media", "Media", true))
		planned := mustDynamicValue(t, typ, protoSharedDriveVal(typ, "d-media", "Media", false))

		for _, tc := range badPrivates {
			t.Run(tc.name, func(t *testing.T) {
				since := len(srv.Requests())
				resp, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
					TypeName:       "unifidrive_shared_drive",
					PriorState:     prior,
					PlannedState:   planned,
					Config:         planned,
					PlannedPrivate: tc.priv,
				})
				if err != nil {
					t.Fatalf("rpc err: %v", err)
				}
				if !diagHasErrorContaining(resp.Diagnostics, tc.want) {
					t.Fatalf("expected %q diagnostic, got: %+v", tc.want, resp.Diagnostics)
				}
				assertNoMutatingHTTPRequests(t, srv, since)
			})
		}
	})

	t.Run("shared_drive_update_direct_toctou_rename_and_non_rename", func(t *testing.T) {
		srv := startNAS(t)
		ps := configuredProtoServer(t, srv)
		typ := protoSharedDriveType(t, ps)
		initialDigest := liveDriveDigest(t, srv, "d-media")

		// Mutate NAS directly; call ApplyResourceChange directly (bypassing ModifyPlan).
		if !srv.MutateDrive("d-media", func(d *testnas.Drive) { d.Quota = 777 }) {
			t.Fatal("failed to mutate d-media")
		}
		priv := protoPrivateMap(t, map[string]any{privateKeyDriveDigest: initialDigest})

		// Rename Update aborts in Update -> RenameSharedDriveWithOptions.
		since := len(srv.Requests())
		prior := mustDynamicValue(t, typ, protoSharedDriveVal(typ, "d-media", "Media", true))
		plannedRename := mustDynamicValue(t, typ, protoSharedDriveVal(typ, "d-media", "Media_renamed", true))
		resp, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
			TypeName:       "unifidrive_shared_drive",
			PriorState:     prior,
			PlannedState:   plannedRename,
			Config:         plannedRename,
			PlannedPrivate: priv,
		})
		if err != nil {
			t.Fatalf("rpc err: %v", err)
		}
		if !diagHasErrorContaining(resp.Diagnostics, "precondition failed") {
			t.Fatalf("expected precondition failed diagnostic on direct rename Update, got: %+v", resp.Diagnostics)
		}
		assertNoMutatingHTTPRequests(t, srv, since)

		// Non-rename Update (allow_rename true -> false) also aborts on TOCTOU drift.
		since = len(srv.Requests())
		plannedToggle := mustDynamicValue(t, typ, protoSharedDriveVal(typ, "d-media", "Media", false))
		resp2, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
			TypeName:       "unifidrive_shared_drive",
			PriorState:     prior,
			PlannedState:   plannedToggle,
			Config:         plannedToggle,
			PlannedPrivate: priv,
		})
		if err != nil {
			t.Fatalf("rpc err: %v", err)
		}
		if !diagHasErrorContaining(resp2.Diagnostics, "precondition failed") {
			t.Fatalf("expected precondition failed diagnostic on direct non-rename Update, got: %+v", resp2.Diagnostics)
		}
		assertNoMutatingHTTPRequests(t, srv, since)
	})

	t.Run("nfs_clients_rejects_bad_digest_and_direct_toctou", func(t *testing.T) {
		srv := startNAS(t)
		ps := configuredProtoServer(t, srv)
		typ := protoNFSClientsType(t, ps)
		nullAllow := tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, nil)
		prior := mustDynamicValue(t, typ, protoNFSClientsVal(typ, protoKnownNFSClientsSet(t, typ, "rw"), nullAllow))
		planned := mustDynamicValue(t, typ, protoNFSClientsVal(typ, protoKnownNFSClientsSet(t, typ, "ro"), nullAllow))

		for _, tc := range badPrivates {
			t.Run(tc.name, func(t *testing.T) {
				since := len(srv.Requests())
				resp, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
					TypeName:       "unifidrive_nfs_clients",
					PriorState:     prior,
					PlannedState:   planned,
					Config:         planned,
					PlannedPrivate: tc.priv,
				})
				if err != nil {
					t.Fatalf("rpc err: %v", err)
				}
				if !diagHasErrorContaining(resp.Diagnostics, tc.want) {
					t.Fatalf("expected %q diagnostic, got: %+v", tc.want, resp.Diagnostics)
				}
				assertNoMutatingHTTPRequests(t, srv, since)
			})
		}

		// Valid digest + external NAS mutation -> direct Update aborts with precondition failed and zero PATCHes.
		initialDigest := liveNFSDigest(t, srv)
		srv.MutateNFS(func(n *testnas.NFSSettings) { n.Connections[1].Async = true })

		since := len(srv.Requests())
		resp, err := ps.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
			TypeName:       "unifidrive_nfs_clients",
			PriorState:     prior,
			PlannedState:   planned,
			Config:         planned,
			PlannedPrivate: protoPrivateMap(t, map[string]any{privateKeyNFSDigest: initialDigest}),
		})
		if err != nil {
			t.Fatalf("rpc err: %v", err)
		}
		if !diagHasErrorContaining(resp.Diagnostics, "precondition failed") {
			t.Fatalf("expected precondition failed diagnostic on direct NFS Update, got: %+v", resp.Diagnostics)
		}
		assertNoMutatingHTTPRequests(t, srv, since)
	})
}

// Blocker #3: Unknown NFS inputs (unknown clients set, unknown element object,
// unknown client name, unknown async, unknown allow_client_removal) never
// bypass Update digest establishment/verification and never crash with Value Conversion Error.
func TestProtocolNFSUnknownInputsPreserveDigestAndAvoidConversionError(t *testing.T) {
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
	priorDV := mustDynamicValue(t, typ, priorVal)
	initialDigest := liveNFSDigest(t, srv)
	validPriv := protoPrivateMap(t, map[string]any{privateKeyNFSDigest: initialDigest})

	cases := []struct {
		name         string
		clientsVal   tftypes.Value
		allowVal     tftypes.Value
		skipProtoVal bool
		expectErr    string
		expectSaved  bool
	}{
		{
			name:        "unknown_clients_set",
			clientsVal:  tftypes.NewValue(setT, tftypes.UnknownValue),
			allowVal:    nullAllow,
			expectSaved: true,
		},
		{
			name: "unknown_client_object_inside_known_set",
			clientsVal: tftypes.NewValue(setT, []tftypes.Value{
				tftypes.NewValue(elemT, tftypes.UnknownValue),
			}),
			allowVal:     nullAllow,
			skipProtoVal: true, // Framework schema validator flags required nested attrs on synthetic unknown object; still assert no Value Conversion Error and test PlanResourceChange.
			expectSaved:  true,
		},
		{
			name: "unknown_client_name_inside_element",
			clientsVal: tftypes.NewValue(setT, []tftypes.Value{
				tftypes.NewValue(elemT, map[string]tftypes.Value{
					"client": tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
					"async":  tftypes.NewValue(tftypes.Bool, false),
					"shares": tftypes.NewValue(tftypes.Map{ElementType: tftypes.String}, map[string]tftypes.Value{"d-backups": tftypes.NewValue(tftypes.String, "rw")}),
				}),
			}),
			allowVal:    nullAllow,
			expectSaved: true,
		},
		{
			name:        "unknown_allow_client_removal",
			clientsVal:  protoKnownNFSClientsSet(t, typ, "ro"),
			allowVal:    tftypes.NewValue(allowSetT, tftypes.UnknownValue),
			expectSaved: true,
		},
		{
			name: "unknown_async_still_catches_forgotten_client",
			clientsVal: tftypes.NewValue(setT, []tftypes.Value{
				tftypes.NewValue(elemT, map[string]tftypes.Value{
					"client": tftypes.NewValue(tftypes.String, "192.0.2.20"),
					"async":  tftypes.NewValue(tftypes.Bool, tftypes.UnknownValue),
					"shares": tftypes.NewValue(tftypes.Map{ElementType: tftypes.String}, map[string]tftypes.Value{"d-backups": tftypes.NewValue(tftypes.String, "rw")}),
				}),
			}),
			allowVal:  nullAllow,
			expectErr: "192.0.2.10",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			configVal := tftypes.NewValue(typ, map[string]tftypes.Value{
				"id":                   tftypes.NewValue(tftypes.String, nil),
				"clients":              tc.clientsVal,
				"allow_client_removal": tc.allowVal,
			})
			configDV := mustDynamicValue(t, typ, configVal)
			proposedVal := protoNFSClientsVal(typ, tc.clientsVal, tc.allowVal)
			proposedDV := mustDynamicValue(t, typ, proposedVal)

			// ValidateResourceConfig must also never fail with Value Conversion Error.
			valResp, err := ps.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{
				TypeName: "unifidrive_nfs_clients",
				Config:   configDV,
			})
			if err != nil {
				t.Fatalf("ValidateResourceConfig rpc err: %v", err)
			}
			for _, d := range valResp.Diagnostics {
				if d.Summary == "Value Conversion Error" {
					t.Fatalf("ValidateResourceConfig hit Value Conversion Error: %s: %s", d.Summary, d.Detail)
				}
				if !tc.skipProtoVal && d.Severity == tfprotov6.DiagnosticSeverityError {
					t.Fatalf("unexpected ValidateResourceConfig error: %s: %s", d.Summary, d.Detail)
				}
			}

			// PlanResourceChange with valid prior digest.
			planResp, err := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
				TypeName:         "unifidrive_nfs_clients",
				PriorState:       priorDV,
				ProposedNewState: proposedDV,
				Config:           configDV,
				PriorPrivate:     validPriv,
			})
			if err != nil {
				t.Fatalf("PlanResourceChange rpc err: %v", err)
			}
			if tc.expectErr != "" {
				if !diagHasErrorContaining(planResp.Diagnostics, tc.expectErr) {
					t.Fatalf("expected error containing %q, got: %+v", tc.expectErr, planResp.Diagnostics)
				}
				return
			}
			for _, d := range planResp.Diagnostics {
				if d.Severity == tfprotov6.DiagnosticSeverityError {
					t.Fatalf("unexpected PlanResourceChange error: %s: %s", d.Summary, d.Detail)
				}
			}
			if tc.expectSaved {
				var rawPriv map[string][]byte
				var gotDigest string
				if err := json.Unmarshal(planResp.PlannedPrivate, &rawPriv); err != nil ||
					json.Unmarshal(rawPriv[privateKeyNFSDigest], &gotDigest) != nil ||
					gotDigest != initialDigest {
					t.Fatalf("expected PlannedPrivate to retain digest %q, got %s", initialDigest, string(planResp.PlannedPrivate))
				}
			}

			// Missing prior digest MUST still fail closed even when inputs are unknown.
			noPrivResp, err := ps.PlanResourceChange(ctx, &tfprotov6.PlanResourceChangeRequest{
				TypeName:         "unifidrive_nfs_clients",
				PriorState:       priorDV,
				ProposedNewState: proposedDV,
				Config:           configDV,
				PriorPrivate:     nil,
			})
			if err != nil {
				t.Fatalf("PlanResourceChange(nil priv) rpc err: %v", err)
			}
			if !diagHasErrorContaining(noPrivResp.Diagnostics, "Missing update precondition digest") {
				t.Fatalf("expected missing digest error even with unknown inputs, got: %+v", noPrivResp.Diagnostics)
			}
		})
	}
}

// Blocker #6: If the NAS echoes the configured password verbatim in an error
// response, diagnostics must scrub it completely.
func TestProtocolConfiguredSecretScrubbedFromNASErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv := startNAS(t)
	ps := configuredProtoServer(t, srv)

	// Inject a 500 error whose message echoes testnas.DefaultPassword verbatim.
	srv.InjectRawBody("/drives", http.StatusInternalServerError,
		`{"err":{"code":"ECHO","msg":"internal error near `+testnas.DefaultPassword+`"}}`)
	defer srv.ClearFaults()

	schemaResp, err := ps.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	dsType := schemaResp.DataSourceSchemas["unifidrive_drives"].Block.ValueType()
	dsObjT := mustType[tftypes.Object](t, dsType)
	cfgVal := tftypes.NewValue(dsType, map[string]tftypes.Value{
		"drives": tftypes.NewValue(dsObjT.AttributeTypes["drives"], nil),
	})
	resp, err := ps.ReadDataSource(ctx, &tfprotov6.ReadDataSourceRequest{
		TypeName: "unifidrive_drives",
		Config:   mustDynamicValue(t, dsType, cfgVal),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Diagnostics) == 0 {
		t.Fatal("expected error diagnostic from 500 response")
	}
	for _, d := range resp.Diagnostics {
		if strings.Contains(d.Summary+d.Detail, testnas.DefaultPassword) {
			t.Fatalf("diagnostic leaked configured password:\nsummary=%s\ndetail=%s", d.Summary, d.Detail)
		}
	}
}
