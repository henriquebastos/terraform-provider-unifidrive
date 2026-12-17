# Surgical single-user grant preserving all other grants on the shared drive.
resource "unifidrive_shared_drive_access_grant" "automation" {
  shared_drive_id = unifidrive_shared_drive.models.id
  principal_type  = "user"
  principal_id    = "11111111-1111-4111-8111-111111111111"
  role            = "editor"
}

# Surgical single-group grant on the same shared drive.
resource "unifidrive_shared_drive_access_grant" "consumers" {
  shared_drive_id = unifidrive_shared_drive.models.id
  principal_type  = "group"
  principal_id    = "22222222-2222-4222-8222-222222222222"
  role            = "viewer"
}
