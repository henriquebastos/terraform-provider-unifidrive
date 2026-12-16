data "unifidrive_identities" "all" {}

output "drive_admin_ids" {
  value = [
    for u in data.unifidrive_identities.all.users : u.id
    if u.is_drive_admin
  ]
}

output "groups_by_name" {
  value = {
    for g in data.unifidrive_identities.all.groups : g.name => g.id
  }
}
