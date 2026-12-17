package testnas_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func doAuthedJSON(t *testing.T, c *http.Client, method, url, csrf string, body any) (int, string) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal %s %s: %v", method, url, err)
	}
	req, err := http.NewRequest(method, url, bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatalf("read body: %v", err)
	}
	nextCSRF := csrf
	if updated := resp.Header.Get("X-Updated-CSRF-Token"); updated != "" {
		nextCSRF = updated
	}
	return resp.StatusCode, nextCSRF
}

// TestInvariantsUsedDriveIDsMonotonicityAndDeactivateBeforeDelete verifies
// that testnas enforces Drive 4.6.4's deactivate-before-delete rule and never
// reuses a previously allocated drive ID after deletion.
func TestInvariantsUsedDriveIDsMonotonicityAndDeactivateBeforeDelete(t *testing.T) {
	t.Parallel()

	srv := testnas.New(t)
	c := newTLSClient(t, srv.CAPEM())
	status, csrf := loginSession(t, c, srv.URL(), testnas.DefaultUsername, testnas.DefaultPassword)
	if status != http.StatusOK || csrf == "" {
		t.Fatalf("login failed: status=%d csrf=%q", status, csrf)
	}

	// Create first drive.
	var code int
	code, csrf = doAuthedJSON(t, c, http.MethodPost, srv.URL()+"/proxy/drive/api/v1/shared", csrf, map[string]any{
		"name":          "InvShareA",
		"storagePoolId": "pool-1",
		"quota":         -1,
	})
	if code != http.StatusOK {
		t.Fatalf("create first drive status = %d, want 200", code)
	}

	var firstID string
	for _, d := range srv.Drives() {
		if d.Name == "InvShareA" {
			firstID = d.ID
			break
		}
	}
	if firstID == "" {
		t.Fatal("expected created drive InvShareA")
	}

	// Deleting while active MUST fail with 500 and leave the drive intact.
	delURL := srv.URL() + "/proxy/drive/api/v1/systems/storage/shared/batch-operation"
	code, csrf = doAuthedJSON(t, c, http.MethodPost, delURL, csrf, map[string]any{
		"action": "delete",
		"names":  []string{"InvShareA"},
	})
	if code != http.StatusInternalServerError {
		t.Fatalf("delete active drive status = %d, want 500", code)
	}
	stillPresent := false
	for _, d := range srv.Drives() {
		if d.ID == firstID {
			stillPresent = true
		}
	}
	if !stillPresent {
		t.Fatal("active drive was deleted without deactivation")
	}

	// Deactivate, then delete.
	code, csrf = doAuthedJSON(t, c, http.MethodPost, delURL, csrf, map[string]any{
		"action": "deactivate",
		"names":  []string{"InvShareA"},
	})
	if code != http.StatusOK {
		t.Fatalf("deactivate status = %d, want 200", code)
	}
	code, csrf = doAuthedJSON(t, c, http.MethodPost, delURL, csrf, map[string]any{
		"action": "delete",
		"names":  []string{"InvShareA"},
	})
	if code != http.StatusOK {
		t.Fatalf("delete deactivated drive status = %d, want 200", code)
	}

	// Create a second drive and confirm its ID is strictly distinct (monotonic).
	code, _ = doAuthedJSON(t, c, http.MethodPost, srv.URL()+"/proxy/drive/api/v1/shared", csrf, map[string]any{
		"name":          "InvShareA",
		"storagePoolId": "pool-1",
		"quota":         -1,
	})
	if code != http.StatusOK {
		t.Fatalf("create second drive status = %d, want 200", code)
	}
	var secondID string
	for _, d := range srv.Drives() {
		if d.Name == "InvShareA" {
			secondID = d.ID
			break
		}
	}
	if secondID == "" || secondID == firstID {
		t.Fatalf("usedDriveIDs monotonicity violated: firstID=%q secondID=%q", firstID, secondID)
	}
}

// TestInvariantsNFSIsolationIrreversibilityLock verifies testnas rejects any
// PATCH /services/nfs/advanced-settings attempting to set noRootSquash=true on
// a non-isolated drive, records a violation, and leaves NFS state unchanged.
func TestInvariantsNFSIsolationIrreversibilityLock(t *testing.T) {
	t.Parallel()

	srv := testnas.New(t, testnas.WithStrictValidation(false))
	c := newTLSClient(t, srv.CAPEM())
	status, csrf := loginSession(t, c, srv.URL(), testnas.DefaultUsername, testnas.DefaultPassword)
	if status != http.StatusOK || csrf == "" {
		t.Fatalf("login failed: status=%d csrf=%q", status, csrf)
	}

	before := srv.NFS()
	// d-media is non-isolated in DefaultDrives(); setting noRootSquash=true must fail.
	code, _ := doAuthedJSON(t, c, http.MethodPatch, srv.URL()+"/proxy/drive/api/v1/services/nfs/advanced-settings", csrf, map[string]any{
		"connections": []map[string]any{
			{
				"client": "192.0.2.10",
				"async":  true,
				"sharedDrives": []map[string]any{
					{"id": "d-media", "permission": "rw", "noRootSquash": true},
				},
			},
		},
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on noRootSquash=true for non-isolated drive, got %d", code)
	}
	if len(srv.Violations()) == 0 {
		t.Fatal("expected protocol violation to be recorded for isolation lock breach")
	}
	if len(srv.Patches()) != 0 {
		t.Fatalf("expected 0 accepted patches, got %d", len(srv.Patches()))
	}
	if len(srv.NFS().Connections) != len(before.Connections) {
		t.Fatal("NFS state changed despite isolation rejection")
	}
}
