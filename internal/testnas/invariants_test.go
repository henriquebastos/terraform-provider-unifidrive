package testnas_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func doAuthedJSON(t *testing.T, c *http.Client, method, url, csrf string, body any) (int, string, []byte) {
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
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	nextCSRF := csrf
	if updated := resp.Header.Get("X-Updated-CSRF-Token"); updated != "" {
		nextCSRF = updated
	}
	return resp.StatusCode, nextCSRF, respBody
}

// TestInvariantsUsedDriveIDsMonotonicityAndDeactivateBeforeDelete verifies
// that testnas enforces Drive 4.6.4's deactivate-before-delete rule and that
// usedDriveIDs prevents reusing a seeded-then-deleted ID ("d-new-1") even on
// the very first allocation when nextDriveSeq starts at 0.
func TestInvariantsUsedDriveIDsMonotonicityAndDeactivateBeforeDelete(t *testing.T) {
	t.Parallel()

	seeded := append(testnas.DefaultDrives(), testnas.Drive{
		ID:            "d-new-1",
		Name:          "SeededFirst",
		Type:          "shared",
		Status:        "active",
		StoragePoolID: "pool-1",
		Quota:         -1,
		NFSIsolated:   testnas.BoolPtr(false),
	})
	srv := testnas.New(t, testnas.WithDrives(seeded))
	c := newTLSClient(t, srv.CAPEM())
	status, csrf := loginSession(t, c, srv.URL(), testnas.DefaultUsername, testnas.DefaultPassword)
	if status != http.StatusOK || csrf == "" {
		t.Fatalf("login failed: status=%d csrf=%q", status, csrf)
	}

	// Deleting while active MUST fail with 500 ErrInternal and leave the drive intact.
	delURL := srv.URL() + "/proxy/drive/api/v1/systems/storage/shared/batch-operation"
	code, csrf, body := doAuthedJSON(t, c, http.MethodPost, delURL, csrf, map[string]any{
		"action": "delete",
		"names":  []string{"SeededFirst"},
	})
	if code != http.StatusInternalServerError || !strings.Contains(string(body), "not deactivated") {
		t.Fatalf("delete active drive: status=%d body=%s, want 500 with 'not deactivated'", code, body)
	}
	stillPresent := false
	for _, d := range srv.Drives() {
		if d.ID == "d-new-1" {
			stillPresent = true
		}
	}
	if !stillPresent {
		t.Fatal("active drive d-new-1 was deleted without deactivation")
	}

	// Deactivate, then delete the seeded d-new-1 drive.
	code, csrf, _ = doAuthedJSON(t, c, http.MethodPost, delURL, csrf, map[string]any{
		"action": "deactivate",
		"names":  []string{"SeededFirst"},
	})
	if code != http.StatusOK {
		t.Fatalf("deactivate status = %d, want 200", code)
	}
	code, csrf, _ = doAuthedJSON(t, c, http.MethodPost, delURL, csrf, map[string]any{
		"action": "delete",
		"names":  []string{"SeededFirst"},
	})
	if code != http.StatusOK {
		t.Fatalf("delete deactivated drive status = %d, want 200", code)
	}

	// First allocation starts with nextDriveSeq=0 -> candidate "d-new-1",
	// which MUST be skipped because usedDriveIDs recorded it on seed.
	code, _, body = doAuthedJSON(t, c, http.MethodPost, srv.URL()+"/proxy/drive/api/v1/shared", csrf, map[string]any{
		"name":          "SeededFirst",
		"storagePoolId": "pool-1",
		"quota":         -1,
	})
	if code != http.StatusOK {
		t.Fatalf("create drive status = %d body=%s, want 200", code, body)
	}
	var allocatedID string
	for _, d := range srv.Drives() {
		if d.Name == "SeededFirst" {
			allocatedID = d.ID
			break
		}
	}
	if allocatedID != "d-new-2" {
		t.Fatalf("usedDriveIDs monotonicity violated: allocatedID=%q, want \"d-new-2\" (must skip deleted \"d-new-1\")", allocatedID)
	}
}

// TestInvariantsNFSIsolationIrreversibilityLock verifies testnas rejects any
// PATCH /services/nfs/advanced-settings attempting to set noRootSquash=true on
// a non-isolated drive with HTTP 400 ErrIsolation, records a violation, and
// leaves the entire NFS state unchanged.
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
	code, _, body := doAuthedJSON(t, c, http.MethodPatch, srv.URL()+"/proxy/drive/api/v1/services/nfs/advanced-settings", csrf, map[string]any{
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
		t.Fatalf("expected 400 on noRootSquash=true for non-isolated drive, got %d (body=%s)", code, body)
	}
	var env struct {
		Err *struct {
			Code string `json:"code"`
			Msg  string `json:"msg"`
		} `json:"err"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("decode error envelope %s: %v", body, err)
	}
	if env.Err == nil || env.Err.Code != "ErrIsolation" {
		t.Fatalf("expected err.code=ErrIsolation, got body=%s", body)
	}
	if len(srv.Violations()) == 0 {
		t.Fatal("expected protocol violation to be recorded for isolation lock breach")
	}
	if len(srv.Patches()) != 0 {
		t.Fatalf("expected 0 accepted patches, got %d", len(srv.Patches()))
	}
	if after := srv.NFS(); !reflect.DeepEqual(after, before) {
		t.Fatalf("NFS state changed despite isolation rejection:\n got: %+v\nwant: %+v", after, before)
	}
}
