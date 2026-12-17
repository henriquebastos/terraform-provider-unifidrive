package provider

import (
	"net/http"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func TestStoragePoolsDataSourceAPIKeyAndSession(t *testing.T) {
	t.Parallel()
	modes := []struct {
		name  string
		cfgFn func(*testnas.Server) string
	}{
		{"api_key", providerConfigAPIKey},
		{"session", providerConfig},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			srv := startNAS(t)
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: providerFactories(),
				Steps: []resource.TestStep{{
					Config: tc.cfgFn(srv) + `data "unifidrive_storage_pools" "all" {}`,
					Check: resource.ComposeAggregateTestCheckFunc(
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.#", "1"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.id", "pool-1"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.number", "1"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.status", "fullyOperational"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.data_status", "fullyOperational"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.initializing_status", "successful"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.type", "none"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.total_bytes", "7992834523136"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.used_bytes", "2164391936"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.available_bytes", "7990670131200"),
						// Configured RAID level (raid5) MUST stay explicitly separate from active RAID level (raid1).
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.preferred_raid_level", "raid5"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.configured_raid_level", "raid5"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.active_raid_level", "raid1"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.current_protection", "1"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.expected_protection", "1"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.is_degraded", "false"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.is_operational", "true"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.active_raid_group_id", "10000001:20000002:30000003:40000004"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.data_scrubbing_status", "idle"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.data_scrubbing_enabled", "false"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.raid_groups.#", "1"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.raid_groups.0.config_level", "raid5"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.raid_groups.0.current_level", "raid1"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.raid_groups.0.is_ssd_cache", "false"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.raid_groups.0.recommended_disk_size_bytes", "8001563222016"),

						// 7 drive bays: 2 optimal HDDs + 5 empty bays.
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.#", "7"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.0.slot_id", "1"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.0.state", "optimal"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.0.type", "HDD"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.0.model", "ST8000VN004-3CP101"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.0.firmware", "SC60"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.0.capacity_bytes", "8001563222016"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.0.pool_id", "pool-1"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.0.raid_group_id", "10000001:20000002:30000003:40000004"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.0.health_score", "5"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.0.temperature_c", "47"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.0.rpm", "7200"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.0.power_on_hours", "130"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.0.smart_test_supported", "true"),

						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.1.slot_id", "2"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.1.state", "optimal"),

						// Empty bays retain slot_id and state="empty", with null pool/raid references.
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.2.slot_id", "3"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.2.state", "empty"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.2.capacity_bytes", "0"),
						resource.TestCheckNoResourceAttr("data.unifidrive_storage_pools.all", "disks.2.pool_id"),
						resource.TestCheckNoResourceAttr("data.unifidrive_storage_pools.all", "disks.2.raid_group_id"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.6.slot_id", "7"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.6.state", "empty"),
					),
					ConfigStateChecks: []statecheck.StateCheck{
						// Typed empty-list checks fail if lists are null instead of [].
						statecheck.ExpectKnownValue("data.unifidrive_storage_pools.all", tfjsonpath.New("disks").AtSliceIndex(0).AtMapKey("incompatible_reasons"), knownvalue.ListSizeExact(0)),
						statecheck.ExpectKnownValue("data.unifidrive_storage_pools.all", tfjsonpath.New("disks").AtSliceIndex(0).AtMapKey("risk_reasons"), knownvalue.ListSizeExact(0)),
						statecheck.ExpectKnownValue("data.unifidrive_storage_pools.all", tfjsonpath.New("disks").AtSliceIndex(2).AtMapKey("incompatible_reasons"), knownvalue.ListSizeExact(0)),
						statecheck.ExpectKnownValue("data.unifidrive_storage_pools.all", tfjsonpath.New("disks").AtSliceIndex(2).AtMapKey("risk_reasons"), knownvalue.ListSizeExact(0)),
					},
				}},
			})
			assertNoMutatingHTTPRequests(t, srv, 0)
		})
	}
}

func TestStoragePoolsSortingNullActiveRAIDScrubbingAndDegraded(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	// Raw payload exercises:
	// - pool-1: dataScrubbing.schedule omitted -> data_scrubbing_enabled null; currentLevel whitespace -> active_raid_level null
	// - pool-2: dataScrubbing.schedule.enabled explicit null -> data_scrubbing_enabled null; currentLevel "Unknown" -> active_raid_level null
	// - pool-3: dataScrubbing.schedule.enabled explicit false -> false; raidGroups empty -> typed empty list []
	// - pool-4: dataScrubbing.schedule.enabled explicit true -> true; preferLevel "UNKNOWN", configLevel "   " -> null
	srv.InjectRawBody("/proxy/drive/api/v2/storage", http.StatusOK, `{
		"pools": [
			{
				"id": "pool-4",
				"number": 4,
				"status": "fullyOperational",
				"dataStatus": "fullyOperational",
				"capacity": 4000,
				"usage": 500,
				"preferLevel": "UNKNOWN",
				"activeRaidGroupId": "rg-4",
				"dataScrubbing": {"status": "running", "schedule": {"enabled": true}},
				"raidGroups": [{
					"id": "rg-4", "number": 1, "configLevel": "   ", "currentLevel": "raid1",
					"currentProtection": 1, "expectedProtection": 1
				}]
			},
			{
				"id": "pool-3",
				"number": 3,
				"status": "degraded",
				"dataStatus": "degraded",
				"capacity": 1000,
				"usage": 200,
				"preferLevel": "raid5",
				"dataScrubbing": {"status": "idle", "schedule": {"enabled": false}},
				"raidGroups": []
			},
			{
				"id": "pool-2",
				"number": 2,
				"status": "fullyOperational",
				"dataStatus": "fullyOperational",
				"capacity": 4000,
				"usage": 1000,
				"preferLevel": "raid5",
				"activeRaidGroupId": "rg-2",
				"dataScrubbing": {"status": "idle", "schedule": {"enabled": null}},
				"raidGroups": [{
					"id": "rg-2", "number": 1, "configLevel": "raid5", "currentLevel": "Unknown",
					"currentProtection": 1, "expectedProtection": 1
				}]
			},
			{
				"id": "pool-1",
				"number": 1,
				"status": "fullyOperational",
				"dataStatus": "fullyOperational",
				"capacity": 4000,
				"usage": 1000,
				"preferLevel": "raid5",
				"activeRaidGroupId": "rg-1",
				"dataScrubbing": {"status": "idle"},
				"raidGroups": [{
					"id": "rg-1", "number": 1, "configLevel": "raid5", "currentLevel": "   ",
					"currentProtection": 0, "expectedProtection": 1
				}]
			}
		],
		"disks": [
			{"slotId": "nvme0", "state": "optimal"},
			{"slotId": "10", "state": "empty"},
			{"slotId": "2", "state": "optimal"},
			{"slotId": "1", "state": "optimal"}
		]
	}`)
	defer srv.ClearFaults()

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{{
			Config: providerConfigAPIKey(srv) + `data "unifidrive_storage_pools" "all" {}`,
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.#", "4"),

				// pool-1: whitespace active RAID -> null; omitted schedule -> data_scrubbing_enabled null; degraded protection
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.id", "pool-1"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.configured_raid_level", "raid5"),
				resource.TestCheckNoResourceAttr("data.unifidrive_storage_pools.all", "pools.0.active_raid_level"),
				resource.TestCheckNoResourceAttr("data.unifidrive_storage_pools.all", "pools.0.raid_groups.0.current_level"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.data_scrubbing_status", "idle"),
				resource.TestCheckNoResourceAttr("data.unifidrive_storage_pools.all", "pools.0.data_scrubbing_enabled"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.is_degraded", "true"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.is_operational", "false"),

				// pool-2: "Unknown" active RAID -> null; explicit JSON null schedule.enabled -> null
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.1.id", "pool-2"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.1.configured_raid_level", "raid5"),
				resource.TestCheckNoResourceAttr("data.unifidrive_storage_pools.all", "pools.1.active_raid_level"),
				resource.TestCheckNoResourceAttr("data.unifidrive_storage_pools.all", "pools.1.raid_groups.0.current_level"),
				resource.TestCheckNoResourceAttr("data.unifidrive_storage_pools.all", "pools.1.data_scrubbing_enabled"),

				// pool-3: empty raid_groups -> null active RAID & protections; explicit false schedule.enabled
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.2.id", "pool-3"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.2.configured_raid_level", "raid5"),
				resource.TestCheckNoResourceAttr("data.unifidrive_storage_pools.all", "pools.2.active_raid_level"),
				resource.TestCheckNoResourceAttr("data.unifidrive_storage_pools.all", "pools.2.current_protection"),
				resource.TestCheckNoResourceAttr("data.unifidrive_storage_pools.all", "pools.2.expected_protection"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.2.data_scrubbing_enabled", "false"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.2.is_degraded", "true"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.2.is_operational", "false"),

				// pool-4: "UNKNOWN" preferred & whitespace config -> null; active raid1 preserved; explicit true schedule.enabled
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.3.id", "pool-4"),
				resource.TestCheckNoResourceAttr("data.unifidrive_storage_pools.all", "pools.3.preferred_raid_level"),
				resource.TestCheckNoResourceAttr("data.unifidrive_storage_pools.all", "pools.3.configured_raid_level"),
				resource.TestCheckNoResourceAttr("data.unifidrive_storage_pools.all", "pools.3.raid_groups.0.config_level"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.3.active_raid_level", "raid1"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.3.data_scrubbing_enabled", "true"),

				// Numeric slots sorted numerically before lexical slots: 1, 2, 10, nvme0.
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.0.slot_id", "1"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.1.slot_id", "2"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.2.slot_id", "10"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.3.slot_id", "nvme0"),
			),
			ConfigStateChecks: []statecheck.StateCheck{
				statecheck.ExpectKnownValue("data.unifidrive_storage_pools.all", tfjsonpath.New("pools").AtSliceIndex(2).AtMapKey("raid_groups"), knownvalue.ListSizeExact(0)),
				statecheck.ExpectKnownValue("data.unifidrive_storage_pools.all", tfjsonpath.New("disks").AtSliceIndex(0).AtMapKey("incompatible_reasons"), knownvalue.ListSizeExact(0)),
				statecheck.ExpectKnownValue("data.unifidrive_storage_pools.all", tfjsonpath.New("disks").AtSliceIndex(0).AtMapKey("risk_reasons"), knownvalue.ListSizeExact(0)),
			},
		}},
	})
}

func TestStoragePoolsContractDriftBadRAID(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	srv.InjectRawBody("/proxy/drive/api/v2/storage", http.StatusOK, `{
		"pools": [{
			"id": "pool-bad",
			"number": 1,
			"status": "fullyOperational",
			"activeRaidGroupId": "dangling-rg",
			"raidGroups": [{"id": "rg-1", "number": 1, "configLevel": "raid5", "currentLevel": "raid1"}]
		}],
		"disks": []
	}`)
	defer srv.ClearFaults()

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{{
			Config:      providerConfigAPIKey(srv) + `data "unifidrive_storage_pools" "all" {}`,
			ExpectError: regexp.MustCompile(`Unexpected UniFi Drive API response \(contract drift\)[\s\S]*activeRaidGroupId`),
		}},
	})
}
