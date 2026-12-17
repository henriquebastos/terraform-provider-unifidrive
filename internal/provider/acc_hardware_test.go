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

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/client"
)

const envAccAllowDisposableWrites = "UNIFIDRIVE_ACC_ALLOW_DISPOSABLE_WRITES"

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
		ProtoV6ProviderFactories: providerFactories(),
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
//   - Never touches pre-existing shares, admin accounts, global settings,
//     pools/RAID, NFS isolation, or encryption.
//   - Registers t.Cleanup to delete ONLY `tfacc_<8-hex>` via
//     DeleteDisposableSharedDrive(..., "tfacc_") and asserts post-cleanup drive
//     inventory equals pre-flight inventory.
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

	storageInv, err := c.GetStorage(ctx)
	if err != nil {
		t.Fatalf("pre-flight GetStorage failed: %v", err)
	}
	var poolID string
	for _, p := range storageInv.Pools {
		switch strings.ToLower(strings.TrimSpace(p.Status)) {
		case "optimal", "active", "online", "normal", "healthy":
			poolID = p.ID
		}
		if poolID != "" {
			break
		}
	}
	if poolID == "" {
		t.Fatalf("pre-flight: no operational storage pool found in GetStorage (%d pools)", len(storageInv.Pools))
	}

	var randBytes [4]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		t.Fatalf("generate disposable share suffix: %v", err)
	}
	shareName := "tfacc_" + hex.EncodeToString(randBytes[:])
	var createdDriveID string

	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()

		targetID := createdDriveID
		if targetID == "" {
			if ds, listErr := c.ListDrives(cleanCtx); listErr == nil {
				for _, d := range ds {
					if d.Type == "shared" && d.Name == shareName {
						targetID = d.ID
						break
					}
				}
			}
		}
		if targetID != "" {
			if delErr := c.DeleteDisposableSharedDrive(cleanCtx, targetID, "tfacc_"); delErr != nil {
				// Fallback lookup by exact disposable share name in case ID changed or wasn't captured.
				if ds, listErr := c.ListDrives(cleanCtx); listErr == nil {
					for _, d := range ds {
						if d.Type == "shared" && d.Name == shareName {
							if retryErr := c.DeleteDisposableSharedDrive(cleanCtx, d.ID, "tfacc_"); retryErr != nil {
								t.Errorf("cleanup DeleteDisposableSharedDrive(%s, %q) failed: %v (initial: %v)", d.ID, shareName, retryErr, delErr)
							}
							break
						}
					}
				} else {
					t.Errorf("cleanup DeleteDisposableSharedDrive(%s, %q) failed: %v", targetID, shareName, delErr)
				}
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

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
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
		pemBytes, err := os.ReadFile(caFile)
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
