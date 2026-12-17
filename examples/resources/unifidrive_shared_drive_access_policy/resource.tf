# Authoritative RBAC access policy for a shared drive.
# Both `members` and `groups` are required sets (use [] explicitly for empty).
# Do not combine with `unifidrive_shared_drive_access_grant` on the same drive.
resource "unifidrive_shared_drive_access_policy" "models" {
  shared_drive_id           = unifidrive_shared_drive.models.id
  require_exclusivity_proof = true

  members = [
    {
      user_id = "11111111-1111-4111-8111-111111111111"
      role    = "editor"
    },
  ]

  groups = [
    {
      group_id = "22222222-2222-4222-8222-222222222222"
      role     = "viewer"
    },
  ]
}
