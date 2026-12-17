package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

// TestCharacterizationDigestVectors locks the exact SHA-256 hex digests produced
// at baseline commit 5aead31 for all 5 TOCTOU digest functions. Any future
// refactoring or extraction (e.g., into internal/drivecore) MUST produce
// byte-for-byte identical hashes so existing Terraform/OpenTofu private state
// digests remain valid without spurious precondition failures.
func TestCharacterizationDigestVectors(t *testing.T) {
	t.Parallel()
	driveFull := Drive{
		ID:                  "drive-001",
		Name:                "Media",
		Type:                "shared",
		Status:              "active",
		StoragePoolID:       "pool-1",
		Quota:               100_000_000_000,
		Usage:               42_000,
		NFSIsolated:         ptr(false),
		EncryptionStatus:    "",
		Protections:         Protections{EncryptionStatus: "unencrypted", SnapshotEnabled: ptr(true)},
		SambaRecycleEnabled: ptr(true),
		Security:            "",
		DataSync:            "standard",
		RecordSize:          "128K",
		CompressionLevel:    "lz4",
		Deduplication:       "off",
		Members:             []DriveMember{{ID: "u-1", Role: RoleAdmin}},
		Groups:              []DriveGroup{{ID: "g-1", Role: RoleViewer}},
		Snapshot:            &DriveSnapshotSummary{MaxCount: 16, TotalCount: 3},
	}
	driveMinimal := Drive{
		ID:     "drive-002",
		Name:   "Archive",
		Type:   "shared",
		Status: "active",
		Quota:  -1,
	}
	driveEncrypted := Drive{
		ID:                  "drive-003",
		Name:                "Vault",
		Type:                "shared",
		Status:              "active",
		StoragePoolID:       "pool-2",
		Quota:               500_000_000_000,
		NFSIsolated:         ptr(true),
		EncryptionStatus:    "encrypted",
		SambaRecycleEnabled: ptr(false),
		Security:            SecurityEncryption,
	}

	snapActive := SnapshotPolicy{
		Enabled:      true,
		MaxSnapshots: 32,
		Schedule: SnapshotSchedule{
			Enable:       true,
			Weekdays:     "1,3,5",
			Monthdays:    "",
			FirstRunTime: "01:00",
			LastRunTime:  "23:00",
			Interval:     60,
		},
	}
	snapInactiveA := SnapshotPolicy{
		Enabled:      true,
		MaxSnapshots: 16,
		Schedule: SnapshotSchedule{
			Enable:       false,
			Weekdays:     "*",
			Monthdays:    "",
			FirstRunTime: "00:00",
			LastRunTime:  "23:59",
			Interval:     0,
		},
	}
	snapInactiveB := SnapshotPolicy{
		Enabled:      true,
		MaxSnapshots: 16,
		Schedule: SnapshotSchedule{
			Enable:       false,
			Weekdays:     "0,6",
			Monthdays:    "1",
			FirstRunTime: "03:00",
			LastRunTime:  "04:00",
			Interval:     30,
		},
	}

	nfsMulti := NFSSettings{
		Connections: []NFSConnection{
			{
				Client: " 192.0.2.20 ",
				Async:  false,
				SharedDrives: []NFSSharedDrive{
					{ID: "d-2", Permission: "ro", NoRootSquash: true, Name: "IgnoredName", Status: "active"},
					{ID: "d-1", Permission: "rw", NoRootSquash: false},
				},
			},
			{
				Client: "192.0.2.10",
				Async:  true,
				SharedDrives: []NFSSharedDrive{
					{ID: "d-3", Permission: "rw", NoRootSquash: false},
				},
			},
		},
	}

	cases := []struct {
		name string
		got  string
		want string
	}{
		{
			name: "DriveDigest/full",
			got:  DriveDigest(driveFull),
			want: "sha256:5cf8b34039ac91fcc85c8852dd77a91bdfe8c7579c5fefbe4d70841f9ef4dad5",
		},
		{
			name: "DriveDigest/minimal_nil_ptrs",
			got:  DriveDigest(driveMinimal),
			want: "sha256:f86bdefefed1411ea0d49ca452c2b7b724d22858c527ac06e9ed18865ae7de28",
		},
		{
			name: "DriveDigest/encrypted",
			got:  DriveDigest(driveEncrypted),
			want: "sha256:0d878e5c7b0fe8816e2ccd4975185c8efdb4578b838854cbb687458c7322233b",
		},
		{
			name: "AccessPolicyDigest/populated",
			got: AccessPolicyDigest("drive-001",
				[]DriveMember{{ID: "u-2", Role: RoleViewer}, {ID: "u-1", Role: RoleEditor}},
				[]DriveGroup{{ID: "g-2", Role: RoleViewer}, {ID: "g-1", Role: RoleAdmin}},
			),
			want: "sha256:e4c96e47e60084c25e1196fabf221c1686fa2946cc5ed740125eb1795fb2cfce",
		},
		{
			name: "AccessPolicyDigest/empty",
			got:  AccessPolicyDigest("drive-001", nil, nil),
			want: "sha256:131683229cc82e5d4066fe4b423316190b36bd3964be0cbef6f095d5746b6a52",
		},
		{
			name: "AccessGrantDigest/present_user",
			got:  AccessGrantDigest("drive-001", PrincipalTypeUser, "u-1", true, RoleEditor),
			want: "sha256:fe04415f61d9b80dc24b5170b2c2809093c239214836138426c8f404475a7b3e",
		},
		{
			name: "AccessGrantDigest/present_group",
			got:  AccessGrantDigest("drive-001", PrincipalTypeGroup, "g-1", true, RoleAdmin),
			want: "sha256:034dd3c8587ecd4f970a644b8623a4ad1cb9b56a1b5f02737e68d027147befa9",
		},
		{
			name: "AccessGrantDigest/absent_canonicalizes_role",
			got:  AccessGrantDigest("drive-001", PrincipalTypeUser, "u-1", false, RoleEditor),
			want: "sha256:a2f3fe8a712e1ccb4404996677338223f0960476abe8cf778cd03c95ac627653",
		},
		{
			name: "SnapshotPolicyDigest/active",
			got:  SnapshotPolicyDigest("drive-001", snapActive),
			want: "sha256:eea2f7400cced598f4431edb633905f3ac12cf178e303cbe297f82d0449e0a2d",
		},
		{
			name: "SnapshotPolicyDigest/inactive_a",
			got:  SnapshotPolicyDigest("drive-001", snapInactiveA),
			want: "sha256:9a4ea7aa2f96cc722c1b4ae49a52d2eedb3cabe9d7d159d4f8f86da3268647ee",
		},
		{
			name: "SnapshotPolicyDigest/inactive_b",
			got:  SnapshotPolicyDigest("drive-001", snapInactiveB),
			want: "sha256:6ae313a61cdb131075158e58bc6cba5c65cccc8116601a526292041175a95899",
		},
		{
			name: "NFSDigest/multi_connection",
			got:  NFSDigest(nfsMulti),
			want: "sha256:47fe9fff4d5dec5c4bd0a94c540fa348c8b52fd4bbd0dbc0025b1c18c80e0804",
		},
		{
			name: "NFSDigest/empty",
			got:  NFSDigest(NFSSettings{}),
			want: "sha256:bbdcd6b32401259c4e60d24b74c477a9c76d1010ba6fc707d1656ac59ea114a7",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("%s:\n got: %q\nwant: %q", tc.name, tc.got, tc.want)
			}
		})
	}
}

// TestCharacterizationIsMissingRouteError locks the exact 5aead31 behavior of
// IsMissingRouteError across direct Error values and live HTTP responses,
// including the documented nuance at client.go:653 where a complete malformed
// (non-JSON) HTTP 404/405 body is classified by HTTP status and therefore
// returns true, while truncated, oversized, 500, 501, and wrong-path responses
// return false.
func TestCharacterizationIsMissingRouteError(t *testing.T) {
	t.Parallel()
	allowed := []string{"/storage", apiV2Prefix + "/storage"}

	directCases := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "nil_error",
			err:  nil,
			want: false,
		},
		{
			name: "valid_404_not_found_relative_path",
			err:  &Error{Kind: KindNotFound, Status: http.StatusNotFound, Path: "/storage"},
			want: true,
		},
		{
			name: "valid_404_not_found_prefixed_path",
			err:  &Error{Kind: KindNotFound, Status: http.StatusNotFound, Path: apiV2Prefix + "/storage"},
			want: true,
		},
		{
			name: "valid_405_unsupported",
			err:  &Error{Kind: KindUnsupported, Status: http.StatusMethodNotAllowed, Path: "/storage"},
			want: true,
		},
		{
			name: "404_wrong_path_login",
			err:  &Error{Kind: KindNotFound, Status: http.StatusNotFound, Path: "/api/auth/login"},
			want: false,
		},
		{
			name: "404_unavailable_mid_body_read",
			err:  &Error{Kind: KindUnavailable, Status: http.StatusNotFound, Path: "/storage"},
			want: false,
		},
		{
			name: "404_contract_drift_oversized",
			err:  &Error{Kind: KindContractDrift, Status: http.StatusNotFound, Code: "response_too_large", Path: "/storage"},
			want: false,
		},
		{
			name: "405_contract_drift",
			err:  &Error{Kind: KindContractDrift, Status: http.StatusMethodNotAllowed, Path: "/storage"},
			want: false,
		},
		{
			name: "500_unavailable",
			err:  &Error{Kind: KindUnavailable, Status: http.StatusInternalServerError, Path: "/storage"},
			want: false,
		},
		{
			name: "501_not_implemented",
			err:  &Error{Kind: KindUnsupported, Status: http.StatusNotImplemented, Path: "/storage"},
			want: false,
		},
	}

	for _, tc := range directCases {
		t.Run("direct/"+tc.name, func(t *testing.T) {
			if got := IsMissingRouteError(tc.err, allowed...); got != tc.want {
				t.Fatalf("IsMissingRouteError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}

	// Live HTTP roundtrip checks locking how doPrefixWithHeaders classifies
	// malformed 404/405 vs truncated vs oversized vs 500 vs wrong-path responses.
	httpCases := []struct {
		name         string
		handler      http.HandlerFunc
		wantMissing  bool
		wantKind     ErrorKind
		wantStatus   int
		allowedPaths []string
	}{
		{
			name: "complete_malformed_404_triggers_missing_route",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte("<html>404 Not Found</html>"))
			},
			wantMissing:  true,
			wantKind:     KindNotFound,
			wantStatus:   http.StatusNotFound,
			allowedPaths: allowed,
		},
		{
			name: "complete_malformed_405_triggers_missing_route",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusMethodNotAllowed)
				_, _ = w.Write([]byte("{broken-json"))
			},
			wantMissing:  true,
			wantKind:     KindUnsupported,
			wantStatus:   http.StatusMethodNotAllowed,
			allowedPaths: allowed,
		},
		{
			name: "truncated_404_body_does_not_trigger_missing_route",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Length", "1024")
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte("short"))
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				if hj, ok := w.(http.Hijacker); ok {
					conn, _, err := hj.Hijack()
					if err == nil {
						_ = conn.Close()
					}
				}
			},
			wantMissing:  false,
			wantKind:     KindUnavailable,
			wantStatus:   http.StatusNotFound,
			allowedPaths: allowed,
		},
		{
			name: "oversized_404_body_does_not_trigger_missing_route",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNotFound)
				chunk := strings.Repeat("x", 1024*1024)
				for i := 0; i < 33; i++ {
					_, _ = w.Write([]byte(chunk))
				}
			},
			wantMissing:  false,
			wantKind:     KindContractDrift,
			wantStatus:   http.StatusNotFound,
			allowedPaths: allowed,
		},
		{
			name: "http_500_does_not_trigger_missing_route",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"err":{"code":"internal","message":"boom"}}`))
			},
			wantMissing:  false,
			wantKind:     KindUnavailable,
			wantStatus:   http.StatusInternalServerError,
			allowedPaths: allowed,
		},
		{
			name: "http_404_wrong_allowed_path_does_not_trigger",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"err":{"code":"not_found","message":"missing"}}`))
			},
			wantMissing:  false,
			wantKind:     KindNotFound,
			wantStatus:   http.StatusNotFound,
			allowedPaths: []string{"/shared", apiV1Prefix + "/shared"},
		},
	}

	for _, tc := range httpCases {
		t.Run("http/"+tc.name, func(t *testing.T) {
			ts := httptest.NewTLSServer(tc.handler)
			defer ts.Close()

			c, err := New(Config{
				URL:                ts.URL,
				APIKey:             testnas.DefaultAPIKey,
				InsecureSkipVerify: true,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			var out map[string]any
			callErr := c.callV2(context.Background(), http.MethodGet, "/storage", nil, &out)
			if callErr == nil {
				t.Fatal("expected error from server")
			}
			if !IsKind(callErr, tc.wantKind) {
				t.Fatalf("got error %v, want kind %q", callErr, tc.wantKind)
			}
			var ce *Error
			if !errors.As(callErr, &ce) || ce.Status != tc.wantStatus {
				t.Fatalf("got status %v, want %d", ce, tc.wantStatus)
			}
			if got := IsMissingRouteError(callErr, tc.allowedPaths...); got != tc.wantMissing {
				t.Fatalf("IsMissingRouteError(%v) = %v, want %v", callErr, got, tc.wantMissing)
			}
		})
	}
}

// TestCharacterizationSnapshotConvergenceVsDigest locks the intentional semantic
// difference between post-PUT convergence (which ignores inactive schedule
// fields when Schedule.Enable is false) and SnapshotPolicyDigest (which always
// hashes the full schedule).
func TestCharacterizationSnapshotConvergenceVsDigest(t *testing.T) {
	t.Parallel()
	desiredDisabled := SnapshotPolicy{
		Enabled:      true,
		MaxSnapshots: 16,
		Schedule: SnapshotSchedule{
			Enable:       false,
			Weekdays:     "*",
			Monthdays:    "",
			FirstRunTime: "00:00",
			LastRunTime:  "23:59",
			Interval:     0,
		},
	}
	actualDisabledDiffWindow := SnapshotPolicy{
		Enabled:      true,
		MaxSnapshots: 16,
		Schedule: SnapshotSchedule{
			Enable:       false,
			Weekdays:     "1,2,3",
			Monthdays:    "15",
			FirstRunTime: "03:00",
			LastRunTime:  "05:00",
			Interval:     60,
		},
	}

	if !snapshotPolicyConverged(actualDisabledDiffWindow, desiredDisabled) {
		t.Fatal("expected snapshotPolicyConverged to ignore inactive schedule fields when Schedule.Enable=false")
	}
	if SnapshotPolicyDigest("drive-001", actualDisabledDiffWindow) == SnapshotPolicyDigest("drive-001", desiredDisabled) {
		t.Fatal("expected SnapshotPolicyDigest to hash full schedule even when Schedule.Enable=false")
	}

	desiredEnabled := desiredDisabled
	desiredEnabled.Schedule.Enable = true
	actualEnabledDiffWindow := actualDisabledDiffWindow
	actualEnabledDiffWindow.Schedule.Enable = true
	if snapshotPolicyConverged(actualEnabledDiffWindow, desiredEnabled) {
		t.Fatal("expected snapshotPolicyConverged to require exact schedule match when Schedule.Enable=true")
	}
	if !snapshotPolicyConverged(desiredEnabled, desiredEnabled) {
		t.Fatal("expected identical enabled schedule to converge")
	}

	actualNotEnabled := desiredDisabled
	actualNotEnabled.Enabled = false
	if snapshotPolicyConverged(actualNotEnabled, desiredDisabled) {
		t.Fatal("expected actual.Enabled=false never to converge")
	}
}

// TestCharacterizationProbeCapabilities locks every domain status and exact
// Note string returned by ProbeCapabilities under both AuthModeAPIKey and
// AuthModeSession.
func TestCharacterizationProbeCapabilities(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	defer srv.Close()

	wantCommon := map[string]DomainCapability{
		"system_info": {
			Status:     CapabilityObservable,
			ReasonCode: CapabilityReasonV2SystemInfo,
			Note:       "Verified via GET /proxy/drive/api/v2/systems/device-info (and GET /api/system).",
		},
		"storage_pools": {
			Status:     CapabilityObservable,
			ReasonCode: CapabilityReasonV2StoragePools,
			Note:       "Verified via GET /proxy/drive/api/v2/storage.",
		},
		"identities": {
			Status:     CapabilityObservable,
			ReasonCode: CapabilityReasonV2Identities,
			Note:       "Verified via GET /proxy/users/api/v2/users and /proxy/users/api/v2/user_groups.",
		},
		"blacklist": {
			Status:     CapabilityObservable,
			ReasonCode: CapabilityReasonV1Blacklist,
			Note:       "Verified via GET /proxy/drive/api/v1/blacklist under both API key and session auth.",
		},
	}

	wantAPIKey := map[string]DomainCapability{
		"drives": {
			Status:     CapabilityRequiresSessionAuth,
			ReasonCode: CapabilityReasonDrivesRequiresSession,
			Note:       "Drive v1/v2 drives routes require a local MFA-less session account (API key returns HTTP 500).",
		},
		"shared_drives": {
			Status:     CapabilityRequiresSessionAuth,
			ReasonCode: CapabilityReasonSharedRequiresSession,
			Note:       "Shared drive create/read/update/rename routes require a local MFA-less session account.",
		},
		"nfs": {
			Status:     CapabilityRequiresSessionAuth,
			ReasonCode: CapabilityReasonNFSRequiresSession,
			Note:       "NFS advanced settings routes require a local MFA-less session account (API key returns HTTP 403 invalid auth user ID).",
		},
		"smb": {
			Status:     CapabilityRequiresSessionAuth,
			ReasonCode: CapabilityReasonSMBRequiresSession,
			Note:       "Global SMB, Time Machine, file-sharing, and Advanced ACL observation routes require a local MFA-less session account (API key returns HTTP 403 invalid auth user ID).",
		},
		"snapshots": {
			Status:     CapabilityRequiresSessionAuth,
			ReasonCode: CapabilityReasonSnapshotsRequiresSession,
			Note:       "Snapshot policy routes require a local MFA-less session account (API key returns HTTP 403 invalid auth user ID).",
		},
		"access_control": {
			Status:     CapabilityRequiresSessionAuth,
			ReasonCode: CapabilityReasonAccessRequiresSession,
			Note:       "Drive ACL/member management routes require a local MFA-less session account (API key returns HTTP 403 invalid auth user ID).",
		},
	}

	wantSession := map[string]DomainCapability{
		"drives": {
			Status:     CapabilityObservable,
			ReasonCode: CapabilityReasonDrivesSession,
			Note:       "Verified via GET /proxy/drive/api/v1/drives and GET /proxy/drive/api/v1/shared under local session auth.",
		},
		"shared_drives": {
			Status:     CapabilityManageable,
			ReasonCode: CapabilityReasonSharedDrivesSession,
			Note:       "Create, read, quota, recycle bin, creation-only encryption/initial access, and guarded rename supported via Drive v1 routes; delete is intentionally detach-only.",
		},
		"nfs": {
			Status:     CapabilityManageable,
			ReasonCode: CapabilityReasonNFSSession,
			Note:       "Read and guarded PATCH supported via /proxy/drive/api/v1/services/nfs/advanced-settings.",
		},
		"smb": {
			Status:     CapabilityObservable,
			ReasonCode: CapabilityReasonSMBSession,
			Note:       "Global SMB, Time Machine, NFS, file-sharing, and Advanced ACL settings are observable via Drive 4.6.4 session endpoints; per-share recycle bin is managed via shared drive routes.",
		},
		"snapshots": {
			Status:     CapabilityManageable,
			ReasonCode: CapabilityReasonSnapshotsSession,
			Note:       "Shared drive snapshot policies are manageable via PUT /proxy/drive/api/v1/snapshot-settings/shared/:name; destructive DELETE is intentionally never called.",
		},
		"access_control": {
			Status:     CapabilityManageable,
			ReasonCode: CapabilityReasonAccessControlSession,
			Note:       "Shared drive RBAC member/group policies and surgical grants are manageable via Drive v2 session routes and effective access is observable via Drive session routes.",
		},
	}

	merge := func(a, b map[string]DomainCapability) map[string]DomainCapability {
		out := make(map[string]DomainCapability, len(a)+len(b))
		for k, v := range a {
			out[k] = v
		}
		for k, v := range b {
			out[k] = v
		}
		return out
	}

	cases := []struct {
		name        string
		cfg         Config
		wantMode    AuthMode
		wantDomains map[string]DomainCapability
	}{
		{
			name: "api_key",
			cfg: Config{
				URL:    srv.URL(),
				APIKey: testnas.DefaultAPIKey,
				CAPEM:  srv.CAPEM(),
			},
			wantMode:    AuthModeAPIKey,
			wantDomains: merge(wantCommon, wantAPIKey),
		},
		{
			name: "session",
			cfg: Config{
				URL:      srv.URL(),
				Username: testnas.DefaultUsername,
				Password: testnas.DefaultPassword,
				CAPEM:    srv.CAPEM(),
			},
			wantMode:    AuthModeSession,
			wantDomains: merge(wantCommon, wantSession),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(tc.cfg)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			caps, err := c.ProbeCapabilities(context.Background())
			if err != nil {
				t.Fatalf("ProbeCapabilities: %v", err)
			}
			if caps.AuthMode != tc.wantMode {
				t.Fatalf("AuthMode = %q, want %q", caps.AuthMode, tc.wantMode)
			}
			if len(caps.Domains) != len(tc.wantDomains) {
				t.Fatalf("len(Domains) = %d, want %d", len(caps.Domains), len(tc.wantDomains))
			}
			for domain, want := range tc.wantDomains {
				got, ok := caps.Domains[domain]
				if !ok {
					t.Fatalf("missing domain %q", domain)
				}
				if got != want {
					t.Fatalf("domain %q:\n got: %+v\nwant: %+v", domain, got, want)
				}
			}
		})
	}
}
