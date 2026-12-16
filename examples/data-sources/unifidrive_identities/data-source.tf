data "unifidrive_identities" "all" {}

output "drive_admin_ids" {
  value = [
    for u in data.unifidrive_identities.all.users : u.id
    if u.is_drive_admin
  ]
}

# Grouped by name (list of IDs per name) so duplicate group names never cause
# an HCL evaluation error.
output "group_ids_by_name" {
  value = {
    for g in data.unifidrive_identities.all.groups : g.name => g.id...
  }
}
