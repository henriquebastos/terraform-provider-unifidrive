# End-to-end scenario: private `models` shared drive with explicit pool
# placement, 1000 GB quota, SMB recycle bin disabled, authoritative RBAC access
# policy with exclusivity proof, daily 7-snapshot retention, and access audit.
terraform {
  required_version = ">= 1.11.0"

  required_providers {
    unifidrive = {
      source = "henriquebastos/unifidrive"
    }
  }
}

# Configure credentials via environment variables:
#   UNIFIDRIVE_URL, UNIFIDRIVE_USERNAME, UNIFIDRIVE_PASSWORD, UNIFIDRIVE_CA_CERT_FILE
provider "unifidrive" {}

data "unifidrive_storage_pools" "all" {}

data "unifidrive_user" "automation" {
  username = "automation"
}

data "unifidrive_group" "consumers" {
  name = "model_consumers"
}

resource "unifidrive_shared_drive" "models" {
  name            = "models"
  storage_pool_id = data.unifidrive_storage_pools.all.pools[0].id

  quota_policy = {
    limit_gb = 1000
  }

  recycle_bin = {
    enabled = false
  }
}

resource "unifidrive_shared_drive_access_policy" "models" {
  shared_drive_id           = unifidrive_shared_drive.models.id
  require_exclusivity_proof = true

  members = [
    {
      user_id = data.unifidrive_user.automation.id
      role    = "editor"
    },
  ]

  groups = [
    {
      group_id = data.unifidrive_group.consumers.id
      role     = "viewer"
    },
  ]
}

resource "unifidrive_shared_drive_snapshot_policy" "models" {
  shared_drive_id  = unifidrive_shared_drive.models.id
  schedule_enabled = true
  max_snapshots    = 7
  weekdays         = "*"
  first_run_time   = "02:00"
  last_run_time    = "04:00"
  interval_minutes = 1440
}

data "unifidrive_shared_drive_access" "models" {
  shared_drive_id = unifidrive_shared_drive.models.id
  depends_on      = [unifidrive_shared_drive_access_policy.models]
}

output "models_summary" {
  value = {
    drive_id               = unifidrive_shared_drive.models.id
    observed_quota_gb      = unifidrive_shared_drive.models.observed_quota_gb
    exclusivity_verifiable = data.unifidrive_shared_drive_access.models.exclusivity_verifiable
    effective_users        = data.unifidrive_shared_drive_access.models.effective_users
    independent_backup     = unifidrive_shared_drive_snapshot_policy.models.independent_backup
  }
}
