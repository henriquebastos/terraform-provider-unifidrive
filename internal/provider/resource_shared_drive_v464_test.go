package provider

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func TestSharedDriveQuotaPolicyRecycleBinAndUsageGuard(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			// Step 1: Create with finite quota 50 GB and recycle bin false.
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive" "datasets" {
  name            = "datasets"
  storage_pool_id = "pool-1"
  quota_policy = {
    limit_gb = 50
  }
  recycle_bin = {
    enabled = false
  }
}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("unifidrive_shared_drive.datasets", "name", "datasets"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.datasets", "observed_quota_gb", "50"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.datasets", "observed_quota_unlimited", "false"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.datasets", "samba_recycle_enabled", "false"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.datasets", "recycle_bin.enabled", "false"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.datasets", "security", "none"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.datasets", "usage_bytes", "65536"),
				),
			},
			// Step 2: Update quota to 100 GB and enable recycle bin.
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive" "datasets" {
  name            = "datasets"
  storage_pool_id = "pool-1"
  quota_policy = {
    limit_gb = 100
  }
  recycle_bin = {
    enabled = true
  }
}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("unifidrive_shared_drive.datasets", "observed_quota_gb", "100"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.datasets", "samba_recycle_enabled", "true"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.datasets", "recycle_bin.enabled", "true"),
				),
			},
			// Step 3: Simulate 80 GB usage on NAS; attempting to lower quota to 60 GB without allow_below_usage fails!
			{
				PreConfig: func() {
					srv.MutateDrive("d-new-1", func(d *testnas.Drive) {
						d.Usage = 80 * 1_000_000_000
					})
				},
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive" "datasets" {
  name            = "datasets"
  storage_pool_id = "pool-1"
  quota_policy = {
    limit_gb = 60
  }
  recycle_bin = {
    enabled = true
  }
}
`,
				ExpectError: regexp.MustCompile(`Quota below current usage rejected`),
			},
			// Step 4: Explicitly setting allow_below_usage = true permits shrinking to 60 GB.
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive" "datasets" {
  name            = "datasets"
  storage_pool_id = "pool-1"
  quota_policy = {
    limit_gb          = 60
    allow_below_usage = true
  }
  recycle_bin = {
    enabled = true
  }
}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("unifidrive_shared_drive.datasets", "observed_quota_gb", "60"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.datasets", "quota_policy.allow_below_usage", "true"),
				),
			},
			// Step 5: Switch quota to unlimited = true.
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive" "datasets" {
  name            = "datasets"
  storage_pool_id = "pool-1"
  quota_policy = {
    unlimited = true
  }
  recycle_bin = {
    enabled = true
  }
}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr("unifidrive_shared_drive.datasets", "observed_quota_gb"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.datasets", "observed_quota_unlimited", "true"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.datasets", "quota_policy.unlimited", "true"),
				),
			},
		},
	})
}

func TestSharedDriveQuotaPolicyValidationAndUnknownUsageGuard(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive" "bad" {
  name = "bad_quota"
  quota_policy = {
    unlimited = true
    limit_gb  = 10
  }
}
`,
				ExpectError: regexp.MustCompile(`Conflicting quota_policy attributes`),
			},
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive" "bad" {
  name         = "bad_quota"
  quota_policy = {}
}
`,
				ExpectError: regexp.MustCompile(`Incomplete quota_policy`),
			},
		},
	})
}

func TestSharedDriveWriteOnlyEncryptionAndImmutableToggle(t *testing.T) {
	t.Parallel()
	const poolPwd = "super-secret-pool-password-999"
	srv := startNAS(t, testnas.WithPoolEncryptionPassword("pool-1", poolPwd))

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			// Missing pool_password_wo when creating encrypted drive fails at plan time.
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive" "vault" {
  name            = "vault"
  storage_pool_id = "pool-1"
  encryption = {
    enabled = true
  }
}
`,
				ExpectError: regexp.MustCompile(`Missing encryption pool password`),
			},
			// Providing pool_password_wo on enabled = false fails ValidateConfig.
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive" "vault" {
  name            = "vault"
  storage_pool_id = "pool-1"
  encryption = {
    enabled          = false
    pool_password_wo = "should-not-be-here"
  }
}
`,
				ExpectError: regexp.MustCompile(`Unexpected encryption pool password`),
			},
			// Create encrypted shared drive using WriteOnly pool_password_wo.
			{
				Config: providerConfig(srv) + fmt.Sprintf(`
resource "unifidrive_shared_drive" "vault" {
  name            = "vault"
  storage_pool_id = "pool-1"
  encryption = {
    enabled          = true
    pool_password_wo = %q
  }
}
`, poolPwd),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("unifidrive_shared_drive.vault", "encryption.enabled", "true"),
					resource.TestCheckNoResourceAttr("unifidrive_shared_drive.vault", "encryption.pool_password_wo"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.vault", "security", "encryption"),
					resource.TestCheckResourceAttr("unifidrive_shared_drive.vault", "encryption_status", "encrypted"),
					func(s *terraform.State) error {
						// Verify WriteOnly password NEVER leaked into state attributes.
						raw := fmt.Sprintf("%#v", s)
						if strings.Contains(raw, poolPwd) {
							return fmt.Errorf("write-only pool password leaked into Terraform state")
						}
						return nil
					},
				),
			},
			// Subsequent plan without pool_password_wo produces zero diff!
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive" "vault" {
  name            = "vault"
  storage_pool_id = "pool-1"
  encryption = {
    enabled = true
  }
}
`,
				PlanOnly: true,
			},
			// Toggling encryption.enabled true -> false after creation is rejected!
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive" "vault" {
  name            = "vault"
  storage_pool_id = "pool-1"
  encryption = {
    enabled = false
  }
}
`,
				ExpectError: regexp.MustCompile(`In-place encryption change rejected[\s\S]*permanently delete all[\s\S]*existing snapshots`),
			},
		},
	})

	if got := srv.PoolAuthRequests(); len(got) != 1 || got[0] != "pool-1" {
		t.Fatalf("expected exactly 1 pool encryption auth request for pool-1, got %v", got)
	}
}

func TestSharedDriveAtomicInitialAccessAndCreationOnlyGuard(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	const (
		aliceID    = "66666666-6666-4666-8666-666666666666"
		engGroupID = "77777777-7777-4777-8777-777777777777"
	)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			// Duplicate user_id in initial_access rejected at ValidateConfig.
			{
				Config: providerConfig(srv) + fmt.Sprintf(`
resource "unifidrive_shared_drive" "priv" {
  name            = "priv_models"
  storage_pool_id = "pool-1"
  initial_access = {
    members = [
      { user_id = %q, role = "editor" },
      { user_id = %q, role = "viewer" },
    ]
  }
}
`, aliceID, aliceID),
				ExpectError: regexp.MustCompile(`Duplicate user_id`),
			},
			// Atomic private creation with initial members & groups passed in POST /v1/shared.
			{
				Config: providerConfig(srv) + fmt.Sprintf(`
resource "unifidrive_shared_drive" "priv" {
  name            = "priv_models"
  storage_pool_id = "pool-1"
  initial_access = {
    members = [
      { user_id = %q, role = "editor" },
    ]
    groups = [
      { group_id = %q, role = "viewer" },
    ]
  }
}
`, aliceID, engGroupID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("unifidrive_shared_drive.priv", "name", "priv_models"),
					func(*terraform.State) error {
						creates := srv.Creates()
						if len(creates) != 1 {
							return fmt.Errorf("expected 1 POST /shared, got %d", len(creates))
						}
						members, _ := creates[0]["members"].([]any)
						groups, _ := creates[0]["groups"].([]any)
						if len(members) != 1 || len(groups) != 1 {
							return fmt.Errorf("expected atomic members & groups in POST /shared, got %+v", creates[0])
						}
						return nil
					},
				),
			},
			// Editing initial_access after creation is rejected cleanly with guidance.
			{
				Config: providerConfig(srv) + fmt.Sprintf(`
resource "unifidrive_shared_drive" "priv" {
  name            = "priv_models"
  storage_pool_id = "pool-1"
  initial_access = {
    members = [
      { user_id = %q, role = "admin" },
    ]
    groups = []
  }
}
`, aliceID),
				ExpectError: regexp.MustCompile(`initial_access is creation-only[\s\S]*unifidrive_shared_drive_access_policy`),
			},
		},
	})
}

func TestSharedDriveImportAdoptionZeroDriftWithOmittedBlocks(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	srv.MutateDrive("d-backups", func(d *testnas.Drive) {
		d.SambaRecycleEnabled = testnas.BoolPtr(true)
		d.Usage = 10 * 1_000_000_000
	})

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive" "backups" {
  name = "backups"
}
`,
				ResourceName:       "unifidrive_shared_drive.backups",
				ImportState:        true,
				ImportStateId:      "d-backups",
				ImportStatePersist: true,
			},
			// Adopting an existing drive with quota=500 and recycle=true without setting
			// quota_policy/recycle_bin/encryption/initial_access yields ZERO drift!
			{
				Config: providerConfig(srv) + `
resource "unifidrive_shared_drive" "backups" {
  name = "backups"
}
`,
				PlanOnly: true,
			},
		},
	})
	_ = http.StatusOK
}
