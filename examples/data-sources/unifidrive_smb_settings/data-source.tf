# Observe global SMB, Time Machine, NFS, public file-sharing, and Advanced ACL
# flags on Drive 4.6.4 (requires local session authentication).
data "unifidrive_smb_settings" "this" {}

output "global_services" {
  value = {
    smb_enabled          = data.unifidrive_smb_settings.this.smb_enabled
    time_machine_enabled = data.unifidrive_smb_settings.this.time_machine_enabled
    nfs_enabled          = data.unifidrive_smb_settings.this.nfs_enabled
    file_sharing_enabled = data.unifidrive_smb_settings.this.file_sharing_enabled
    public_link_count    = data.unifidrive_smb_settings.this.public_link_count
    advanced_acl_enabled = data.unifidrive_smb_settings.this.advanced_acl_enabled
  }
}
