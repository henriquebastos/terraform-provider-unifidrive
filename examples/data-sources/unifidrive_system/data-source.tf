data "unifidrive_system" "this" {}

output "nas_summary" {
  value = {
    model            = data.unifidrive_system.this.model
    name             = data.unifidrive_system.this.name
    unifi_os_version = data.unifidrive_system.this.unifi_os_version
    drive_version    = data.unifidrive_system.this.drive_version
    auth_mode        = data.unifidrive_system.this.auth_mode
    os_device_state  = data.unifidrive_system.this.os_device_state
  }
}

output "manageable_domains" {
  value = [
    for domain, cap in data.unifidrive_system.this.capabilities : domain
    if cap.manageable
  ]
}
