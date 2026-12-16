package provider

import (
	"fmt"
	"os"
	"strconv"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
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
