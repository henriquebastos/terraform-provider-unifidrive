# Look up a UniFi OS user by username (fails if absent or ambiguous).
data "unifidrive_user" "operator" {
  username = "operator"
}

# Or by stable unique_id.
data "unifidrive_user" "by_id" {
  id = "00000000-0000-0000-0000-000000000000"
}

output "operator_is_drive_admin" {
  value = data.unifidrive_user.operator.is_drive_admin
}
