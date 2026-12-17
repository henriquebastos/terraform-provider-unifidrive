package provider

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

const (
	envAccAllowDisposableWrites = "UNIFIDRIVE_ACC_ALLOW_DISPOSABLE_WRITES"
	disposableSharePrefix       = "tfacc_"
)

func hardwareAccReadOnlyV2SkipReason(getenv func(string) string) string {
	if getenv("TF_ACC") != "1" {
		return "hardware acceptance test: set TF_ACC=1 to run against a real NAS"
	}
	if getenv(envURL) == "" {
		return "hardware acceptance test: " + envURL + " is not set"
	}
	if getenv(envAPIKey) == "" {
		return "hardware acceptance test: " + envAPIKey + " is not set"
	}
	return ""
}

func hardwareAccDisposableV1SkipReason(getenv func(string) string) string {
	if getenv("TF_ACC") != "1" {
		return "disposable hardware acceptance test: set TF_ACC=1 to run against a real NAS"
	}
	if getenv(envAccAllowDisposableWrites) != "1" {
		return "disposable hardware acceptance test: set " + envAccAllowDisposableWrites + "=1 to authorize disposable tfacc_* share writes"
	}
	if getenv(envURL) == "" {
		return "disposable hardware acceptance test: " + envURL + " is not set"
	}
	if getenv(envAPIKey) != "" {
		return "disposable hardware acceptance test: skipped when " + envAPIKey + " is set (session credentials required)"
	}
	if getenv(envUsername) == "" || getenv(envPassword) == "" {
		return "disposable hardware acceptance test: " + envUsername + " and " + envPassword + " must be set"
	}
	return ""
}

// selectOperationalPoolID returns the first pool reported as operational by
// client.StoragePool.IsOperational (including Drive 4.6.4's "fullyOperational").
func selectOperationalPoolID(pools []client.StoragePool) (string, error) {
	for _, p := range pools {
		if p.IsOperational() && strings.TrimSpace(p.ID) != "" {
			return p.ID, nil
		}
	}
	return "", fmt.Errorf("no operational storage pool found across %d pool(s)", len(pools))
}

// checkPreFlightShareNameAvailable fails closed if any pre-existing drive on
// the NAS already occupies shareName (case-insensitively).
func checkPreFlightShareNameAvailable(preDrives []client.Drive, shareName string) error {
	if !strings.HasPrefix(shareName, disposableSharePrefix) {
		return fmt.Errorf("disposable share name %q must start with %q", shareName, disposableSharePrefix)
	}
	for _, d := range preDrives {
		if strings.EqualFold(d.Name, shareName) {
			return fmt.Errorf("pre-flight name collision: drive %q (%s) already uses generated disposable name %q", d.Name, d.ID, shareName)
		}
	}
	return nil
}

// selectDisposableCleanupTarget verifies strict ownership before deleting a
// disposable test share:
//   - NEVER deletes any drive whose ID existed in preFlightIDs.
//   - NEVER guesses or falls back to deleting by name when capturedID is empty.
//   - Requires BOTH capturedID (non-empty, not in preFlightIDs) AND exact
//     generated shareName match on the live shared drive, with no other drive
//     sharing the name.
//   - Fails safely with an error if ownership is uncertain (e.g. replacement
//     drive or failed creation leaving an untracked drive).
func selectDisposableCleanupTarget(
	preFlightIDs map[string]bool,
	capturedID, expectedShareName string,
	liveDrives []client.Drive,
) (targetID string, shouldDelete bool, err error) {
	if !strings.HasPrefix(expectedShareName, disposableSharePrefix) {
		return "", false, fmt.Errorf("refusing cleanup: share name %q does not have required prefix %q", expectedShareName, disposableSharePrefix)
	}

	if capturedID == "" {
		// Creation did not record a verified ID. Never guess by name; fail
		// safely if a non-preflight drive with the name appeared.
		for _, d := range liveDrives {
			if !preFlightIDs[d.ID] && strings.EqualFold(d.Name, expectedShareName) {
				return "", false, fmt.Errorf("cleanup ownership uncertain: drive %q (%s) exists without a captured Terraform state ID; refusing automatic delete", d.Name, d.ID)
			}
		}
		return "", false, nil
	}

	if preFlightIDs[capturedID] {
		return "", false, fmt.Errorf("refusing cleanup: captured drive ID %q existed prior to test run", capturedID)
	}

	var matched *client.Drive
	for i := range liveDrives {
		d := &liveDrives[i]
		if d.ID == capturedID {
			matched = d
			continue
		}
		if strings.EqualFold(d.Name, expectedShareName) {
			return "", false, fmt.Errorf("refusing cleanup: another drive (%s, name %q) holds disposable name %q (captured ID %q)", d.ID, d.Name, expectedShareName, capturedID)
		}
	}
	if matched == nil {
		return "", false, nil
	}
	if matched.Type != "shared" {
		return "", false, fmt.Errorf("refusing cleanup: captured drive %q has non-shared type %q", capturedID, matched.Type)
	}
	if matched.Name != expectedShareName {
		return "", false, fmt.Errorf("refusing cleanup: captured drive %q has name %q instead of expected disposable name %q", capturedID, matched.Name, expectedShareName)
	}
	return matched.ID, true, nil
}

// TestAccHardwareReadOnlyV2 runs read-only v2 data sources against a real UNAS
// Pro using API key authentication. It performs zero writes and is skipped
// unless TF_ACC=1, UNIFIDRIVE_URL, and UNIFIDRIVE_API_KEY are set.
func TestAccHardwareReadOnlyV2(t *testing.T) {
	if reason := hardwareAccReadOnlyV2SkipReason(os.Getenv); reason != "" {
		t.Skip(reason)
	}

	atLeastOne := func(val string) error {
		n, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("expected integer count, got %q: %w", val, err)
		}
		if n < 1 {
			return fmt.Errorf("expected count >= 1, got %d", n)
		}
		return nil
	}
	nonEmpty := func(val string) error {
		if val == "" {
			return fmt.Errorf("expected non-empty string")
		}
		return nil
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: realEnvProviderFactories(),
		Steps: []resource.TestStep{{
			Config: `
provider "unifidrive" {}

data "unifidrive_system" "this" {}
data "unifidrive_storage_pools" "all" {}
data "unifidrive_identities" "all" {}
`,
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttrWith("data.unifidrive_system.this", "model", nonEmpty),
				resource.TestCheckResourceAttrWith("data.unifidrive_system.this", "unifi_os_version", nonEmpty),
				resource.TestCheckResourceAttrWith("data.unifidrive_system.this", "drive_version", nonEmpty),
				resource.TestCheckResourceAttr("data.unifidrive_system.this", "auth_mode", "api_key"),
				resource.TestCheckResourceAttrWith("data.unifidrive_storage_pools.all", "pools.#", atLeastOne),
				resource.TestCheckResourceAttrWith("data.unifidrive_storage_pools.all", "pools.0.active_raid_level", nonEmpty),
				resource.TestCheckResourceAttrWith("data.unifidrive_storage_pools.all", "disks.#", atLeastOne),
				resource.TestCheckResourceAttrWith("data.unifidrive_identities.all", "users.#", atLeastOne),
			),
		}},
	})
}

// TestAccHardwareDisposableV1 exercises disposable share creation, quota &
// recycle bin updates, paused snapshot policy, empty authoritative access
// policy, and global/per-share access data sources against a real UNAS Pro via
// OpenTofu.
//
// Strictly gated on TF_ACC=1 AND UNIFIDRIVE_ACC_ALLOW_DISPOSABLE_WRITES=1 AND
// local session credentials (UNIFIDRIVE_URL, UNIFIDRIVE_USERNAME,
// UNIFIDRIVE_PASSWORD, with UNIFIDRIVE_API_KEY unset).
//
// Safety guarantees:
//   - Only creates a single disposable share named `tfacc_<8-hex>`.
//   - Rejects any pre-flight name collision and excludes every pre-flight drive
//     ID from deletion.
//   - Requires BOTH captured non-empty non-preflight `createdDriveID` AND exact
//     generated `shareName` match before calling DeleteDisposableSharedDrive.
//   - Never touches pre-existing shares, admin accounts, global settings,
//     pools/RAID, NFS isolation, or encryption.
//   - Asserts post-cleanup drive inventory equals pre-flight inventory.
func TestAccHardwareDisposableV1(t *testing.T) {
	if reason := hardwareAccDisposableV1SkipReason(os.Getenv); reason != "" {
		t.Skip(reason)
	}

	ctx := context.Background()
	c := newHardwareSessionClientFromEnv(t)

	preDrives, err := c.ListDrives(ctx)
	if err != nil {
		t.Fatalf("pre-flight ListDrives failed: %v", err)
	}
	preInventory := driveInventorySnapshot(preDrives)
	preFlightIDs := make(map[string]bool, len(preDrives))
	for _, d := range preDrives {
		preFlightIDs[d.ID] = true
	}

	storageInv, err := c.GetStorage(ctx)
	if err != nil {
		t.Fatalf("pre-flight GetStorage failed: %v", err)
	}
	poolID, err := selectOperationalPoolID(storageInv.Pools)
	if err != nil {
		t.Fatalf("pre-flight storage pool selection failed: %v", err)
	}

	var randBytes [4]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		t.Fatalf("generate disposable share suffix: %v", err)
	}
	shareName := disposableSharePrefix + hex.EncodeToString(randBytes[:])
	if err := checkPreFlightShareNameAvailable(preDrives, shareName); err != nil {
		t.Fatalf("pre-flight name check failed: %v", err)
	}

	var createdDriveID string

	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()

		liveDrives, listErr := c.ListDrives(cleanCtx)
		if listErr != nil {
			t.Errorf("cleanup ListDrives failed: %v", listErr)
			return
		}
		targetID, shouldDelete, selErr := selectDisposableCleanupTarget(preFlightIDs, createdDriveID, shareName, liveDrives)
		if selErr != nil {
			t.Errorf("%v", selErr)
			return
		}
		if shouldDelete {
			if delErr := c.DeleteDisposableSharedDrive(cleanCtx, targetID, disposableSharePrefix, shareName); delErr != nil {
				t.Errorf("cleanup DeleteDisposableSharedDrive(%s, %q) failed: %v", targetID, shareName, delErr)
				return
			}
		}

		postDrives, postErr := c.ListDrives(cleanCtx)
		if postErr != nil {
			t.Errorf("post-cleanup ListDrives failed: %v", postErr)
			return
		}
		postInventory := driveInventorySnapshot(postDrives)
		if !reflect.DeepEqual(preInventory, postInventory) {
			t.Errorf("post-cleanup drive inventory differs from pre-flight inventory:\npre =%v\npost=%v", preInventory, postInventory)
		}
	})

	step1Config := fmt.Sprintf(`
provider "unifidrive" {}

resource "unifidrive_shared_drive" "tfacc" {
  name            = %q
  storage_pool_id = %q
  quota_policy = {
    limit_gb = 10
  }
  recycle_bin = {
    enabled = false
  }
}
`, shareName, poolID)

	step3Config := fmt.Sprintf(`
provider "unifidrive" {}

resource "unifidrive_shared_drive" "tfacc" {
  name            = %q
  storage_pool_id = %q
  quota_policy = {
    limit_gb = 20
  }
  recycle_bin = {
    enabled = true
  }
}

resource "unifidrive_shared_drive_snapshot_policy" "tfacc" {
  shared_drive_id  = unifidrive_shared_drive.tfacc.id
  schedule_enabled = false
  max_snapshots    = 7
}

resource "unifidrive_shared_drive_access_policy" "tfacc" {
  shared_drive_id = unifidrive_shared_drive.tfacc.id
  members         = []
  groups          = []
}

data "unifidrive_smb_settings" "this" {}

data "unifidrive_shared_drive_access" "tfacc" {
  shared_drive_id = unifidrive_shared_drive.tfacc.id
  depends_on      = [unifidrive_shared_drive_access_policy.tfacc]
}
`, shareName, poolID)

	// Reuse the single authenticated session client across all OpenTofu steps
	// in this test so rapid plan/apply/refresh/destroy invocations do not trip
	// UniFi OS's /api/auth/login rate limiter (HTTP 429).
	factories := map[string]func() (tfprotov6.ProviderServer, error){
		"unifidrive": providerserver.NewProtocol6WithError(newWithDeps("test", providerDeps{
			newClient: func(client.Config) (*client.Client, error) { return c, nil },
		})()),
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{
				Config: step1Config,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("unifidrive_shared_drive.tfacc", "name", shareName),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.tfacc", "storage_pool_id", poolID),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.tfacc", "observed_quota_gb", "10"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.tfacc", "samba_recycle_enabled", "false"),
					func(s *terraform.State) error {
						rs, ok := s.RootModule().Resources["unifidrive_shared_drive.tfacc"]
						if !ok || rs.Primary.ID == "" {
							return fmt.Errorf("missing unifidrive_shared_drive.tfacc ID in state")
						}
						if preFlightIDs[rs.Primary.ID] {
							return fmt.Errorf("captured state ID %q unexpectedly matches a pre-flight drive", rs.Primary.ID)
						}
						createdDriveID = rs.Primary.ID
						return nil
					},
				),
			},
			{
				Config:   step1Config,
				PlanOnly: true,
			},
			{
				Config: step3Config,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("unifidrive_shared_drive.tfacc", "observed_quota_gb", "20"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.tfacc", "samba_recycle_enabled", "true"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_snapshot_policy.tfacc", "schedule_enabled", "false"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_snapshot_policy.tfacc", "max_snapshots", "7"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_snapshot_policy.tfacc", "independent_backup", "false"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_access_policy.tfacc", "members.#", "0"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive_access_policy.tfacc", "groups.#", "0"),
					resource.TestCheckResourceAttrSet("data.unifidrive_smb_settings.this", "smb_enabled"),
					resource.TestCheckResourceAttrSet("data.unifidrive_shared_drive_access.tfacc", "exclusivity_verifiable"),
				),
			},
		},
	})
}

func newHardwareSessionClientFromEnv(t *testing.T) *client.Client {
	t.Helper()
	cfg := client.Config{
		URL:      os.Getenv(envURL),
		Username: os.Getenv(envUsername),
		Password: os.Getenv(envPassword),
	}
	if v := os.Getenv(envInsecureSkipVerify); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			t.Fatalf("invalid %s: %v", envInsecureSkipVerify, err)
		}
		cfg.InsecureSkipVerify = b
	}
	if v := os.Getenv(envTimeoutSeconds); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			t.Fatalf("invalid %s: %v", envTimeoutSeconds, err)
		}
		cfg.Timeout = time.Duration(n) * time.Second
	}
	if caFile := os.Getenv(envCACertFile); caFile != "" {
		pemBytes, err := os.ReadFile(caFile) //nolint:gosec // G703: hardware acceptance test reads operator-supplied CA file path
		if err != nil {
			t.Fatalf("read %s: %v", envCACertFile, err)
		}
		cfg.CAPEM = pemBytes
	} else if caPEM := os.Getenv(envCACertPEM); caPEM != "" {
		cfg.CAPEM = []byte(caPEM)
	}
	c, err := client.New(cfg)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	return c
}

func driveInventorySnapshot(ds []client.Drive) []string {
	out := make([]string, 0, len(ds))
	for _, d := range ds {
		out = append(out, d.ID+":"+d.Type+":"+d.Name)
	}
	sort.Strings(out)
	return out
}

func TestHardwareAccReadOnlyV2Gate(t *testing.T) {
	mkEnv := func(kv map[string]string) func(string) string {
		return func(k string) string { return kv[k] }
	}
	cases := []struct {
		name     string
		env      map[string]string
		wantSkip bool
	}{
		{"empty_tf_acc", map[string]string{envURL: "https://nas", envAPIKey: "k"}, true},
		{"tf_acc_zero", map[string]string{"TF_ACC": "0", envURL: "https://nas", envAPIKey: "k"}, true},
		{"tf_acc_false", map[string]string{"TF_ACC": "false", envURL: "https://nas", envAPIKey: "k"}, true},
		{"tf_acc_true_rejected", map[string]string{"TF_ACC": "true", envURL: "https://nas", envAPIKey: "k"}, true},
		{"missing_url", map[string]string{"TF_ACC": "1", envAPIKey: "k"}, true},
		{"missing_api_key", map[string]string{"TF_ACC": "1", envURL: "https://nas"}, true},
		{"valid_tf_acc_1", map[string]string{"TF_ACC": "1", envURL: "https://nas", envAPIKey: "k"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reason := hardwareAccReadOnlyV2SkipReason(mkEnv(tc.env))
			if (reason != "") != tc.wantSkip {
				t.Fatalf("skip reason = %q, wantSkip=%v", reason, tc.wantSkip)
			}
		})
	}
}

func TestHardwareAccDisposableV1Gate(t *testing.T) {
	mkEnv := func(kv map[string]string) func(string) string {
		return func(k string) string { return kv[k] }
	}
	cases := []struct {
		name     string
		env      map[string]string
		wantSkip bool
	}{
		{"missing_tf_acc", map[string]string{envAccAllowDisposableWrites: "1", envURL: "https://nas", envUsername: "u", envPassword: "p"}, true},
		{"missing_allow_disposable_writes", map[string]string{"TF_ACC": "1", envURL: "https://nas", envUsername: "u", envPassword: "p"}, true},
		{"allow_disposable_writes_true_rejected", map[string]string{"TF_ACC": "1", envAccAllowDisposableWrites: "true", envURL: "https://nas", envUsername: "u", envPassword: "p"}, true},
		{"missing_url", map[string]string{"TF_ACC": "1", envAccAllowDisposableWrites: "1", envUsername: "u", envPassword: "p"}, true},
		{"api_key_set_skips", map[string]string{"TF_ACC": "1", envAccAllowDisposableWrites: "1", envURL: "https://nas", envAPIKey: "k", envUsername: "u", envPassword: "p"}, true},
		{"missing_password", map[string]string{"TF_ACC": "1", envAccAllowDisposableWrites: "1", envURL: "https://nas", envUsername: "u"}, true},
		{"valid_all_gates", map[string]string{"TF_ACC": "1", envAccAllowDisposableWrites: "1", envURL: "https://nas", envUsername: "u", envPassword: "p"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reason := hardwareAccDisposableV1SkipReason(mkEnv(tc.env))
			if (reason != "") != tc.wantSkip {
				t.Fatalf("skip reason = %q, wantSkip=%v", reason, tc.wantSkip)
			}
		})
	}
}

func TestHardwareAccDisposableSafetyGuardsAndPoolSelection(t *testing.T) {
	// Blocker 2: real Drive 4.6.4 "fullyOperational" pool status must be accepted.
	poolID, err := selectOperationalPoolID([]client.StoragePool{
		{ID: "pool-degraded", Status: "degraded"},
		{ID: "pool-real-464", Status: "fullyOperational", DataStatus: "healthy"},
	})
	if err != nil || poolID != "pool-real-464" {
		t.Fatalf("selectOperationalPoolID = (%q, %v), want (pool-real-464, nil)", poolID, err)
	}
	if _, err := selectOperationalPoolID([]client.StoragePool{{ID: "pool-bad", Status: "degraded"}}); err == nil {
		t.Fatal("expected error when no pool is operational")
	}

	// Blocker 1a: pre-flight name collision (case-insensitive) must be rejected.
	pre := []client.Drive{
		{ID: "d-pre-1", Name: "tfacc_deadbeef", Type: "shared"},
	}
	if err := checkPreFlightShareNameAvailable(pre, "tfacc_DEADBEEF"); err == nil {
		t.Fatal("expected pre-flight name collision error")
	}
	if err := checkPreFlightShareNameAvailable(pre, "tfacc_12345678"); err != nil {
		t.Fatalf("expected non-colliding disposable name to pass, got %v", err)
	}

	preIDs := map[string]bool{"d-pre-1": true}

	// Blocker 1b: failed creation (capturedID == "") must NEVER delete a pre-existing share
	// and must fail safely if an untracked non-preflight drive holds the name.
	if _, del, err := selectDisposableCleanupTarget(preIDs, "", "tfacc_deadbeef", pre); err != nil || del {
		t.Fatalf("empty capturedID with only pre-existing share: got del=%t err=%v, want del=false err=nil", del, err)
	}
	untracked := append(append([]client.Drive(nil), pre...), client.Drive{ID: "d-untracked", Name: "tfacc_12345678", Type: "shared"})
	if _, del, err := selectDisposableCleanupTarget(preIDs, "", "tfacc_12345678", untracked); err == nil || del {
		t.Fatalf("empty capturedID with untracked matching drive must fail safely without delete: got del=%t err=%v", del, err)
	}

	// Blocker 1c: pre-flight drive ID must NEVER be deleted even if captured.
	if _, del, err := selectDisposableCleanupTarget(preIDs, "d-pre-1", "tfacc_deadbeef", pre); err == nil || del {
		t.Fatalf("pre-flight drive ID must be excluded from deletion: got del=%t err=%v", del, err)
	}

	// Blocker 1d: replacement drive (different ID now holding shareName) must NOT be deleted.
	replaced := []client.Drive{
		{ID: "d-pre-1", Name: "tfacc_deadbeef", Type: "shared"},
		{ID: "d-replacement", Name: "tfacc_12345678", Type: "shared"},
	}
	if _, del, err := selectDisposableCleanupTarget(preIDs, "d-created-1", "tfacc_12345678", replaced); err == nil || del {
		t.Fatalf("replacement drive holding shareName must fail safely without deleting: got del=%t err=%v", del, err)
	}

	// Blocker 1e: valid newly created captured ID matching exact generated shareName succeeds.
	validLive := []client.Drive{
		{ID: "d-pre-1", Name: "tfacc_deadbeef", Type: "shared"},
		{ID: "d-created-1", Name: "tfacc_12345678", Type: "shared"},
	}
	gotID, del, err := selectDisposableCleanupTarget(preIDs, "d-created-1", "tfacc_12345678", validLive)
	if err != nil || !del || gotID != "d-created-1" {
		t.Fatalf("valid disposable cleanup target: got (%q, %t, %v), want (d-created-1, true, nil)", gotID, del, err)
	}
}

func TestSessionAccDrivesGate(t *testing.T) {
	mkEnv := func(kv map[string]string) func(string) string {
		return func(k string) string { return kv[k] }
	}
	cases := []struct {
		name     string
		env      map[string]string
		wantSkip bool
	}{
		{"empty_tf_acc", map[string]string{envURL: "https://nas", envUsername: "u", envPassword: "p"}, true},
		{"tf_acc_zero", map[string]string{"TF_ACC": "0", envURL: "https://nas", envUsername: "u", envPassword: "p"}, true},
		{"tf_acc_false", map[string]string{"TF_ACC": "false", envURL: "https://nas", envUsername: "u", envPassword: "p"}, true},
		{"api_key_only_skips_session_test", map[string]string{"TF_ACC": "1", envURL: "https://nas", envAPIKey: "k"}, true},
		{"mixed_api_key_and_session_skips", map[string]string{"TF_ACC": "1", envURL: "https://nas", envAPIKey: "k", envUsername: "u", envPassword: "p"}, true},
		{"missing_password_skips", map[string]string{"TF_ACC": "1", envURL: "https://nas", envUsername: "u"}, true},
		{"valid_session_creds", map[string]string{"TF_ACC": "1", envURL: "https://nas", envUsername: "u", envPassword: "p"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reason := sessionAccDrivesSkipReason(mkEnv(tc.env))
			if (reason != "") != tc.wantSkip {
				t.Fatalf("skip reason = %q, wantSkip=%v", reason, tc.wantSkip)
			}
		})
	}
}
