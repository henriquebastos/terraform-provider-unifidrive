package client

import (
	"context"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func TestGetServicesSummaryGoldenFixturesAndFailClosed(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	srv.InjectRawBody("/proxy/drive/api/v1/services/smb/settings", http.StatusOK, loadSessionFixture(t, filepath.Join("extra", "v1_services_smb_settings.json")))
	srv.InjectRawBody("/proxy/drive/api/v1/services/smb/advanced-settings", http.StatusOK, loadSessionFixture(t, filepath.Join("fixtures", "v1_services_smb_advanced_settings.json")))
	srv.InjectRawBody("/proxy/drive/api/v1/services/time-machine/settings", http.StatusOK, loadSessionFixture(t, filepath.Join("extra", "v1_services_time_machine_settings.json")))
	srv.InjectRawBody("/proxy/drive/api/v1/services/nfs/settings", http.StatusOK, loadSessionFixture(t, filepath.Join("extra", "v1_services_nfs_settings.json")))
	srv.InjectRawBody("/proxy/drive/api/v1/file-sharing/info", http.StatusOK, loadSessionFixture(t, filepath.Join("extra", "v1_file_sharing_info.json")))
	srv.InjectRawBody("/proxy/drive/api/v1/file-sharing/settings", http.StatusOK, loadSessionFixture(t, filepath.Join("extra", "v1_file_sharing_settings.json")))
	srv.InjectRawBody("/proxy/drive/api/v1/file-sharing/links", http.StatusOK, loadSessionFixture(t, filepath.Join("extra", "v1_file_sharing_links.json")))
	srv.InjectRawBody("/proxy/drive/api/v2/acl/settings", http.StatusOK, loadSessionFixture(t, filepath.Join("extra", "v2_acl_settings.json")))

	c := newTestClient(t, srv, testnas.DefaultPassword)
	ctx := context.Background()

	sum, err := c.GetServicesSummary(ctx)
	if err != nil {
		t.Fatalf("GetServicesSummary: %v", err)
	}
	if !sum.SMB.Enabled || !sum.SMB.PersonalDriveRecycleEnabled || sum.SMB.PersonalDriveRecycleStatus != "optimal" {
		t.Fatalf("unexpected SMB settings: %+v", sum.SMB)
	}
	if !sum.TimeMachine.Enabled {
		t.Fatalf("expected TimeMachine enabled, got %+v", sum.TimeMachine)
	}
	if sum.NFS.Enabled {
		t.Fatalf("expected NFS service disabled in fixture, got %+v", sum.NFS)
	}
	if !sum.FileSharing.InfoEnabled || !sum.FileSharing.Enabled || sum.FileSharing.NonAdminPersonalDriveGuestUploads || !sum.FileSharing.LinksReadable || len(sum.FileSharing.Links) != 0 {
		t.Fatalf("unexpected FileSharing settings: %+v", sum.FileSharing)
	}
	if sum.ACL.Enabled || sum.ACL.DefaultOn {
		t.Fatalf("unexpected ACL settings: %+v", sum.ACL)
	}

	// API key mode fails cleanly with KindAuthModeUnsupported.
	apiClient, err := New(Config{URL: srv.URL(), APIKey: testnas.DefaultAPIKey, CAPEM: srv.CAPEM()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := apiClient.GetServicesSummary(ctx); !IsKind(err, KindAuthModeUnsupported) {
		t.Fatalf("expected KindAuthModeUnsupported under api_key, got %v", err)
	}

	// Contract drift: missing required boolean fields fail closed.
	driftCases := []struct {
		name string
		path string
		body string
	}{
		{"smb_missing_enable", "/proxy/drive/api/v1/services/smb/settings", `{"type":"single","err":null,"data":{}}`},
		{"smb_adv_missing_recycle", "/proxy/drive/api/v1/services/smb/advanced-settings", `{"type":"single","err":null,"data":{}}`},
		{"tm_missing_enable", "/proxy/drive/api/v1/services/time-machine/settings", `{"type":"single","err":null,"data":{}}`},
		{"nfs_missing_enable", "/proxy/drive/api/v1/services/nfs/settings", `{"type":"single","err":null,"data":{}}`},
		{"fs_info_missing_enabled", "/proxy/drive/api/v1/file-sharing/info", `{}`},
		{"fs_settings_missing_guest", "/proxy/drive/api/v1/file-sharing/settings", `{"enabled":true}`},
		{"fs_links_null", "/proxy/drive/api/v1/file-sharing/links", `{"type":"collection","err":null,"total":1,"offset":0,"data":[null]}`},
		{"acl_missing_defaultOn", "/proxy/drive/api/v2/acl/settings", `{"enable":false}`},
	}
	for _, tc := range driftCases {
		t.Run(tc.name, func(t *testing.T) {
			s := testnas.New(t)
			s.InjectRawBody(tc.path, http.StatusOK, tc.body)
			cl := newTestClient(t, s, testnas.DefaultPassword)
			if _, err := cl.GetServicesSummary(ctx); !IsKind(err, KindContractDrift) {
				t.Fatalf("%s: expected KindContractDrift, got %v", tc.name, err)
			}
		})
	}
}
