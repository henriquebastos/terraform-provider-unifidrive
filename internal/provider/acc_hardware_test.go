package provider

import (
	"fmt"
	"os"
	"strconv"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

// TestAccHardwareReadOnlyV2 runs read-only v2 data sources against a real UNAS
// Pro using API key authentication. It performs zero writes and is skipped
// unless TF_ACC=1, UNIFIDRIVE_URL, and UNIFIDRIVE_API_KEY are set.
func TestAccHardwareReadOnlyV2(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("hardware acceptance test: set TF_ACC=1 to run against a real NAS")
	}
	if os.Getenv(envURL) == "" {
		t.Skip("hardware acceptance test: " + envURL + " is not set")
	}
	if os.Getenv(envAPIKey) == "" {
		t.Skip("hardware acceptance test: " + envAPIKey + " is not set")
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
