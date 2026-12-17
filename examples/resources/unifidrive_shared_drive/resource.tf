# A new, empty shared drive. With a single operational storage pool, the pool
# is chosen automatically via GET /proxy/drive/api/v2/storage.
resource "unifidrive_shared_drive" "media" {
  name = "media"
}

# Explicit pool placement with managed SI GB quota, SMB recycle bin, and
# creation-only atomic initial RBAC access grants.
resource "unifidrive_shared_drive" "projects" {
  name            = "projects"
  storage_pool_id = "00000000-0000-0000-0000-000000000000"

  quota_policy = {
    limit_gb = 1000
  }

  recycle_bin = {
    enabled = true
  }

  initial_access = {
    members = [
      {
        user_id = "11111111-1111-4111-8111-111111111111"
        role    = "editor"
      }
    ]
    groups = [
      {
        group_id = "22222222-2222-4222-8222-222222222222"
        role     = "viewer"
      }
    ]
  }
}

# Creation-only encrypted shared drive using a WriteOnly pool password (never
# stored in Terraform/OpenTofu plan or state). Requires OpenTofu/Terraform >= 1.11.
variable "storage_pool_encryption_password" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "unifidrive_shared_drive" "vault" {
  name            = "vault"
  storage_pool_id = "00000000-0000-0000-0000-000000000000"

  encryption = {
    enabled          = true
    pool_password_wo = var.storage_pool_encryption_password
  }
}

# Renaming changes the NFS export path and breaks mounts: it must be allowed
# explicitly.
resource "unifidrive_shared_drive" "archive" {
  name         = "archive_2026"
  allow_rename = true
}
