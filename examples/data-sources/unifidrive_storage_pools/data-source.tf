data "unifidrive_storage_pools" "all" {}

output "storage_pools" {
  value = [
    for p in data.unifidrive_storage_pools.all.pools : {
      id                    = p.id
      status                = p.status
      configured_raid_level = p.configured_raid_level
      active_raid_level     = p.active_raid_level
      is_operational        = p.is_operational
      is_degraded           = p.is_degraded
      available_bytes       = p.available_bytes
    }
  ]
}

output "populated_disk_bays" {
  value = [
    for d in data.unifidrive_storage_pools.all.disks : {
      slot_id       = d.slot_id
      state         = d.state
      model         = d.model
      temperature_c = d.temperature_c
      pool_id       = d.pool_id
    }
    if d.state != "empty"
  ]
}
