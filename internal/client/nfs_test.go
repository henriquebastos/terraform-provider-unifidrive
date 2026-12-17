package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func newTestDrives() []Drive {
	return []Drive{
		{ID: "d-backups", Name: "backups", Type: "shared", NFSIsolated: ptr(false)},
		{ID: "d-media", Name: "Media", Type: "shared", NFSIsolated: ptr(false)},
		{ID: "d-isolated", Name: "Isolated", Type: "shared", NFSIsolated: ptr(true)},
	}
}

func newTestCurrent() NFSSettings {
	return NFSSettings{Connections: []NFSConnection{
		{Client: "192.0.2.20", SharedDrives: []NFSSharedDrive{{ID: "d-backups", Permission: "rw"}}},
		{Client: "192.0.2.10", SharedDrives: []NFSSharedDrive{{ID: "d-media", Permission: "rw"}}},
	}}
}

func TestPlanRejectsUndeclaredClient(t *testing.T) {
	t.Parallel()
	_, err := PlanNFS(newTestCurrent(), newTestDrives(), []DeclaredClient{
		{Client: "192.0.2.20", SharedDrives: map[string]string{"d-backups": "rw"}},
	})
	var e *NFSPlanError
	if !errors.As(err, &e) || !strings.Contains(err.Error(), "192.0.2.10") {
		t.Fatalf("expected a rejection for the forgotten client, got %v", err)
	}
}

func TestPlanRejectsUnknownDriveAndBadPermission(t *testing.T) {
	t.Parallel()
	_, err := PlanNFS(newTestCurrent(), newTestDrives(), []DeclaredClient{
		{Client: "192.0.2.20", SharedDrives: map[string]string{"d-missing": "rw"}},
		{Client: "192.0.2.10", SharedDrives: map[string]string{"d-media": "write"}},
	})
	if err == nil || !strings.Contains(err.Error(), "d-missing") || !strings.Contains(err.Error(), `"write"`) {
		t.Fatalf("expected a rejection, got %v", err)
	}
}

func TestPlanRejectsDuplicateAndEmptyClient(t *testing.T) {
	t.Parallel()
	_, err := PlanNFS(newTestCurrent(), newTestDrives(), []DeclaredClient{
		{Client: "192.0.2.20", SharedDrives: map[string]string{"d-backups": "rw"}},
		{Client: " 192.0.2.20 ", SharedDrives: map[string]string{"d-backups": "ro"}},
		{Client: "192.0.2.10", SharedDrives: map[string]string{"d-media": "rw"}},
		{Client: "  "},
	})
	if err == nil || !strings.Contains(err.Error(), "declared twice") || !strings.Contains(err.Error(), "empty client") {
		t.Fatalf("expected a rejection for the duplicate and the empty client, got %v", err)
	}
}

func TestPlanCopiesIsolationWithoutEverCreatingIt(t *testing.T) {
	t.Parallel()
	plan, err := PlanNFS(newTestCurrent(), newTestDrives(), []DeclaredClient{
		{Client: "192.0.2.20", SharedDrives: map[string]string{"d-backups": "rw", "d-isolated": "ro"}},
		{Client: "192.0.2.10", SharedDrives: map[string]string{"d-media": "rw"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range plan.Connections {
		for _, p := range c.SharedDrives {
			if p.NoRootSquash != (p.ID == "d-isolated") {
				t.Fatalf("wrong noRootSquash for %s: %+v", p.ID, p)
			}
		}
	}
}

func TestIsolationLockBlocksForgedList(t *testing.T) {
	t.Parallel()
	forged := NFSSettings{Connections: []NFSConnection{
		{Client: "192.0.2.20", SharedDrives: []NFSSharedDrive{{ID: "d-backups", Permission: "rw", NoRootSquash: true}}},
	}}
	err := CheckNoIsolation(NFSSettings{}, newTestDrives(), forged)
	if err == nil || !strings.Contains(err.Error(), "PERMANENTLY") {
		t.Fatalf("expected a rejection, got %v", err)
	}
}

func TestApplyNFSRejectsForgottenClientWithoutSending(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	_, err := c.ApplyNFS(context.Background(), []DeclaredClient{
		{Client: "192.0.2.20", SharedDrives: map[string]string{"d-backups": "rw"}},
	})
	if err == nil || !strings.Contains(err.Error(), "192.0.2.10") {
		t.Fatalf("expected a rejection, got %v", err)
	}
	if len(srv.Patches()) != 0 {
		t.Fatal("the PATCH was sent despite the forgotten client")
	}
}

func TestPatchAllowListOnly(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	payload, err := c.ApplyNFS(context.Background(), []DeclaredClient{
		{Client: "192.0.2.20", SharedDrives: map[string]string{"d-backups": "ro"}},
		{Client: "192.0.2.10", SharedDrives: map[string]string{"d-media": "rw", "d-isolated": "rw"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// testnas strict allow-list already checked every key sent.
	b, _ := json.Marshal(payload)
	for _, forbidden := range []string{"name", "status", "errorCodes", "encryptionStatus", "nfsIsolated", "domainName"} {
		if strings.Contains(string(b), `"`+forbidden+`"`) {
			t.Fatalf("%s sent: %s", forbidden, b)
		}
	}
	if len(srv.Patches()) != 1 {
		t.Fatalf("expected 1 PATCH, got %d", len(srv.Patches()))
	}
}

func TestNFSReadWithoutNoRootSquashCopiesIsolation(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	payload, err := c.ApplyNFS(context.Background(), []DeclaredClient{
		{Client: "192.0.2.20", SharedDrives: map[string]string{"d-backups": "rw"}},
		{Client: "192.0.2.10", SharedDrives: map[string]string{"d-media": "rw", "d-isolated": "rw"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, conn := range payload.Connections {
		for _, p := range conn.SharedDrives {
			if p.NoRootSquash != (p.ID == "d-isolated") {
				t.Fatalf("wrong noRootSquash for %s: %v", p.ID, p.NoRootSquash)
			}
		}
	}
}

func TestPersonalOrStatelessDriveRejected(t *testing.T) {
	t.Parallel()
	ds := []Drive{{ID: "d-personal", Type: "personal"}, {ID: "d-x", Type: "shared"}}
	_, err := PlanNFS(NFSSettings{}, ds, []DeclaredClient{
		{Client: "198.51.100.1", SharedDrives: map[string]string{"d-personal": "rw", "d-x": "ro"}},
	})
	if err == nil || !strings.Contains(err.Error(), "d-personal") || !strings.Contains(err.Error(), "d-x") {
		t.Fatalf("expected a rejection for both drives, got %v", err)
	}
}

func TestReadDrivesRealFormat(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ds, err := c.ListDrives(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ds) != 5 || ds[4].NFSIsolated == nil || !*ds[4].NFSIsolated || ds[0].NFSIsolated != nil {
		t.Fatalf("read /drives: %+v", ds)
	}
}

func TestFailedReadNoPatch(t *testing.T) {
	t.Parallel()
	failed := []string{"", "{}", `{"code":"X","message":"boom"}`, `{"err":null,"type":"single"}`, `{"err":null,"type":"single","data":null}`, `{"err":null,"type":"single","data":{}}`}
	for _, body := range failed {
		for _, target := range []string{"nfs", "drives"} {
			srv := testnas.New(t)
			if target == "nfs" {
				srv.InjectMethodRawBody(http.MethodGet, "/proxy/drive/api/v1/services/nfs/advanced-settings", http.StatusOK, body)
			} else {
				srv.InjectMethodRawBody(http.MethodGet, "/proxy/drive/api/v1/drives", http.StatusOK, body)
			}
			c := newTestClient(t, srv, testnas.DefaultPassword)
			_, err := c.ApplyNFS(context.Background(), []DeclaredClient{
				{Client: "192.0.2.20", SharedDrives: map[string]string{"d-backups": "rw"}},
			})
			if err == nil {
				t.Fatalf("%s, body %q: expected an error", target, body)
			}
			if len(srv.Patches()) != 0 {
				t.Fatalf("%s, body %q: PATCH sent", target, body)
			}
			for _, req := range srv.Requests() {
				if req.Method == http.MethodPatch {
					t.Fatalf("%s, body %q: unexpected PATCH request recorded: %+v", target, body, req)
				}
			}
		}
	}
}

func TestTrulyEmptyNFSListAccepted(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	srv.InjectRawBody("/proxy/drive/api/v1/services/nfs/advanced-settings", http.StatusOK, `{"err":null,"type":"single","data":{"connections":[]}}`)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	n, err := c.ReadNFS(context.Background())
	if err != nil || n.Connections == nil || len(n.Connections) != 0 {
		t.Fatalf("an empty [] list must be accepted: %+v, %v", n, err)
	}
}

func TestPlanNFSWithOptionsAllowRemoveClientsAndRemovedExports(t *testing.T) {
	t.Parallel()
	current := NFSSettings{Connections: []NFSConnection{
		{
			Client: "192.0.2.20",
			SharedDrives: []NFSSharedDrive{
				{ID: "d-backups", Permission: "rw"},
				{ID: "d-media", Permission: "ro"},
			},
		},
		{
			Client:       "192.0.2.10",
			SharedDrives: []NFSSharedDrive{{ID: "d-media", Permission: "rw"}},
		},
		{
			Client:       "192.0.2.30",
			SharedDrives: []NFSSharedDrive{{ID: "d-backups", Permission: "ro"}},
		},
	}}

	// Allowing removal of 192.0.2.10 (with whitespace) still rejects unlisted 192.0.2.30.
	_, err := PlanNFSWithOptions(current, newTestDrives(), []DeclaredClient{
		{Client: "192.0.2.20", SharedDrives: map[string]string{"d-backups": "rw"}},
	}, NFSApplyOptions{AllowRemoveClients: []string{" 192.0.2.10 "}})
	var planErr *NFSPlanError
	if !errors.As(err, &planErr) || !strings.Contains(err.Error(), "192.0.2.30") || strings.Contains(err.Error(), "192.0.2.10") {
		t.Fatalf("expected rejection only for 192.0.2.30, got %v", err)
	}

	// Allowing removal of both 192.0.2.10 and 192.0.2.30 succeeds and reports
	// RemovedExports only for remaining client 192.0.2.20 (which dropped d-media).
	res, err := PlanNFSWithOptions(current, newTestDrives(), []DeclaredClient{
		{Client: "192.0.2.20", SharedDrives: map[string]string{"d-backups": "rw"}},
	}, NFSApplyOptions{AllowRemoveClients: []string{"192.0.2.10", "192.0.2.30"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Payload.Connections) != 1 || res.Payload.Connections[0].Client != "192.0.2.20" {
		t.Fatalf("unexpected payload: %+v", res.Payload)
	}
	if len(res.RemovedExports) != 1 {
		t.Fatalf("expected 1 RemovedExport, got %+v", res.RemovedExports)
	}
	re := res.RemovedExports[0]
	if re.Client != "192.0.2.20" || re.DriveID != "d-media" || re.DriveName != "Media" || re.Permission != "ro" {
		t.Fatalf("unexpected RemovedExport: %+v", re)
	}
}

func TestCheckForgottenClients(t *testing.T) {
	t.Parallel()
	if err := CheckForgottenClients(newTestCurrent(), []string{" 192.0.2.20 ", "192.0.2.10"}); err != nil {
		t.Fatalf("expected all clients covered, got %v", err)
	}
	err := CheckForgottenClients(newTestCurrent(), []string{"192.0.2.20"})
	var planErr *NFSPlanError
	if !errors.As(err, &planErr) || !strings.Contains(err.Error(), "192.0.2.10") {
		t.Fatalf("expected forgotten client error for 192.0.2.10, got %v", err)
	}
	if err := CheckForgottenClientsWithAllowed(newTestCurrent(), []string{"192.0.2.20"}, []string{" 192.0.2.10 "}); err != nil {
		t.Fatalf("expected allowed removal to pass, got %v", err)
	}
}

func TestApplyNFSWithOptionsPreconditionAndAllowRemove(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()

	current, err := c.ReadNFS(ctx)
	if err != nil {
		t.Fatal(err)
	}
	digest := NFSDigest(current)

	// External NFS mutation on NAS triggers KindPreconditionFailed with zero PATCHes.
	srv.MutateNFS(func(n *testnas.NFSSettings) {
		n.Connections[0].Async = true
	})
	_, err = c.ApplyNFSWithOptions(ctx, []DeclaredClient{
		{Client: "192.0.2.20", SharedDrives: map[string]string{"d-backups": "rw"}},
	}, NFSApplyOptions{
		AllowRemoveClients: []string{"192.0.2.10"},
		ExpectedDigest:     digest,
	})
	if !IsKind(err, KindPreconditionFailed) {
		t.Fatalf("expected KindPreconditionFailed after external NFS mutation, got %v", err)
	}
	if len(srv.Patches()) != 0 {
		t.Fatal("PATCH sent despite stale ExpectedDigest")
	}

	// Fresh digest + AllowRemoveClients succeeds.
	current, err = c.ReadNFS(ctx)
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.ApplyNFSWithOptions(ctx, []DeclaredClient{
		{Client: "192.0.2.20", SharedDrives: map[string]string{"d-backups": "ro"}},
	}, NFSApplyOptions{
		AllowRemoveClients: []string{"192.0.2.10"},
		ExpectedDigest:     NFSDigest(current),
	})
	if err != nil {
		t.Fatalf("expected ApplyNFSWithOptions to succeed, got %v", err)
	}
	if len(res.Payload.Connections) != 1 || len(srv.Patches()) != 1 {
		t.Fatalf("unexpected apply result: %+v, patches=%d", res, len(srv.Patches()))
	}
}

func TestConcurrentApplyNFSRaceSafe(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()

	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			perm := PermissionRW
			if idx%2 == 1 {
				perm = PermissionRO
			}
			_, err := c.ApplyNFSWithOptions(ctx, []DeclaredClient{
				{Client: "192.0.2.20", SharedDrives: map[string]string{"d-backups": perm}},
				{Client: "192.0.2.10", SharedDrives: map[string]string{"d-media": "rw", "d-isolated": "rw"}},
			}, NFSApplyOptions{})
			if err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestReadNFSInventoryValidation(t *testing.T) {
	t.Parallel()
	invalidBodies := []struct {
		name string
		body string
	}{
		{"empty_client", `{"err":null,"type":"single","data":{"connections":[{"client":" ","async":false,"sharedDrives":[]}]}}`},
		{"duplicate_client", `{"err":null,"type":"single","data":{"connections":[{"client":"192.0.2.10","sharedDrives":[]},{"client":" 192.0.2.10 ","sharedDrives":[]}]}}`},
		{"null_shared_drives", `{"err":null,"type":"single","data":{"connections":[{"client":"192.0.2.10","sharedDrives":null}]}}`},
		{"missing_shared_drives", `{"err":null,"type":"single","data":{"connections":[{"client":"192.0.2.10"}]}}`},
		{"empty_share_id", `{"err":null,"type":"single","data":{"connections":[{"client":"192.0.2.10","sharedDrives":[{"id":"","permission":"rw"}]}]}}`},
		{"bad_share_perm", `{"err":null,"type":"single","data":{"connections":[{"client":"192.0.2.10","sharedDrives":[{"id":"d-media","permission":"admin"}]}]}}`},
	}
	for _, tc := range invalidBodies {
		t.Run(tc.name, func(t *testing.T) {
			srv := testnas.New(t)
			srv.InjectRawBody("/proxy/drive/api/v1/services/nfs/advanced-settings", http.StatusOK, tc.body)
			c := newTestClient(t, srv, testnas.DefaultPassword)
			if _, err := c.ReadNFS(context.Background()); !IsKind(err, KindContractDrift) {
				t.Fatalf("%s: expected KindContractDrift, got %v", tc.name, err)
			}
		})
	}

	// Explicitly empty sharedDrives [] on a client is valid and preserved.
	srvOK := testnas.New(t)
	srvOK.InjectRawBody("/proxy/drive/api/v1/services/nfs/advanced-settings", http.StatusOK,
		`{"err":null,"type":"single","data":{"connections":[{"client":"192.0.2.10","async":false,"sharedDrives":[]}]}}`)
	cOK := newTestClient(t, srvOK, testnas.DefaultPassword)
	got, err := cOK.ReadNFS(context.Background())
	if err != nil || len(got.Connections) != 1 || got.Connections[0].SharedDrives == nil || len(got.Connections[0].SharedDrives) != 0 {
		t.Fatalf("expected explicitly empty sharedDrives [] to be accepted, got %+v, %v", got, err)
	}
}
