package provider

import (
	"os"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

func sessionAccDrivesSkipReason(getenv func(string) string) string {
	if getenv("TF_ACC") != "1" {
		return "acceptance test: set TF_ACC=1 to run against a real NAS"
	}
	if getenv(envURL) == "" {
		return "acceptance test: " + envURL + " is not set"
	}
	if getenv(envAPIKey) != "" {
		return "session acceptance test: skipped when " + envAPIKey + " is set (Drive v1 requires local session credentials)"
	}
	if getenv(envUsername) == "" || getenv(envPassword) == "" {
		return "session acceptance test: " + envUsername + " and " + envPassword + " must be set"
	}
	return ""
}

// TestAccDrivesDataSource runs against a real NAS, read-only, using local
// session credentials. It is skipped unless TF_ACC=1, UNIFIDRIVE_URL,
// UNIFIDRIVE_USERNAME, and UNIFIDRIVE_PASSWORD are set (and UNIFIDRIVE_API_KEY
// is unset). It never writes to the NAS.
func TestAccDrivesDataSource(t *testing.T) {
	if reason := sessionAccDrivesSkipReason(os.Getenv); reason != "" {
		t.Skip(reason)
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: realEnvProviderFactories(),
		Steps: []resource.TestStep{{
			Config: `
provider "unifidrive" {}
data "unifidrive_drives" "all" {}
`,
			Check: resource.TestCheckResourceAttrSet("data.unifidrive_drives.all", "drives.#"),
		}},
	})
}
