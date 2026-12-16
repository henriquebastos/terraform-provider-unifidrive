# Look up a UniFi OS user group by name (fails if absent or ambiguous).
data "unifidrive_group" "engineering" {
  name = "engineering"
}

# Or by stable unique_id.
data "unifidrive_group" "by_id" {
  id = "00000000-0000-0000-0000-000000000000"
}

output "engineering_member_ids" {
  value = data.unifidrive_group.engineering.member_user_ids
}
