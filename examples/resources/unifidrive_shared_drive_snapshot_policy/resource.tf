# Daily snapshot policy retaining up to 7 snapshots.
# Note: snapshots live on the same storage pool and are NOT independent backups
# (`independent_backup` is always false).
resource "unifidrive_shared_drive_snapshot_policy" "models" {
  shared_drive_id  = unifidrive_shared_drive.models.id
  schedule_enabled = true
  max_snapshots    = 7
  weekdays         = "*"
  first_run_time   = "02:00"
  last_run_time    = "04:00"
  interval_minutes = 1440
}

# Pause scheduling safely without deleting any existing snapshots.
resource "unifidrive_shared_drive_snapshot_policy" "paused" {
  shared_drive_id  = "00000000-0000-0000-0000-000000000000"
  schedule_enabled = false
  max_snapshots    = 14
}
