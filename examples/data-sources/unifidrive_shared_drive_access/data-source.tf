# Audit effective access and exclusivity verifiability for a shared drive
# (requires local session authentication).
data "unifidrive_shared_drive_access" "models" {
  shared_drive_id = "00000000-0000-0000-0000-000000000000"
}

output "models_access_audit" {
  value = {
    exclusivity_verifiable = data.unifidrive_shared_drive_access.models.exclusivity_verifiable
    unverifiable_channels  = data.unifidrive_shared_drive_access.models.unverifiable_channels
    implicit_admin_ids     = data.unifidrive_shared_drive_access.models.implicit_admin_ids
    effective_users        = data.unifidrive_shared_drive_access.models.effective_users
    nfs_exports            = data.unifidrive_shared_drive_access.models.nfs_exports
    public_link_count      = length(data.unifidrive_shared_drive_access.models.public_links)
  }
}
