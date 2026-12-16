package provider

import (
	"net/http"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func TestStoragePoolsDataSourceAPIKeyAndSession(t *testing.T) {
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
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.0.incompatible_reasons.#", "0"),
						resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.0.risk_reasons.#", "0"),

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
				}},
			})
			assertNoMutatingHTTPRequests(t, srv, 0)
		})
	}
}

func TestStoragePoolsSortingNullActiveRAIDAndDegraded(t *testing.T) {
	srv := startNAS(t, testnas.WithStorageOverview(testnas.StorageOverview{
		Pools: []testnas.StoragePool{
			{
				ID:          "pool-b",
				Number:      2,
				Status:      "degraded",
				DataStatus:  "degraded",
				Capacity:    1000,
				Usage:       200,
				PreferLevel: "raid5",
				// No active RAID group -> active_raid_level must be null (NEVER conflated with preferLevel).
				RAIDGroups: []testnas.RAIDGroup{},
			},
			{
				ID:                "pool-a",
				Number:            1,
				Status:            "fullyOperational",
				DataStatus:        "fullyOperational",
				Capacity:          4000,
				Usage:             1000,
				PreferLevel:       "raid5",
				ActiveRAIDGroupID: "rg-1",
				RAIDGroups: []testnas.RAIDGroup{
					{
						ID:                 "rg-1",
						Number:             1,
						ConfigLevel:        "raid5",
						CurrentLevel:       "", // unknown active RAID level -> null
						CurrentProtection:  0,
						ExpectedProtection: 1,
					},
				},
			},
		},
		Disks: []testnas.StorageDisk{
			{SlotID: "nvme0", State: "optimal"},
			{SlotID: "10", State: "empty"},
			{SlotID: "2", State: "optimal"},
			{SlotID: "1", State: "optimal"},
		},
	}))

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{{
			Config: providerConfigAPIKey(srv) + `data "unifidrive_storage_pools" "all" {}`,
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.#", "2"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.id", "pool-a"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.configured_raid_level", "raid5"),
				resource.TestCheckNoResourceAttr("data.unifidrive_storage_pools.all", "pools.0.active_raid_level"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.is_degraded", "true"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.0.is_operational", "false"),
				resource.TestCheckNoResourceAttr("data.unifidrive_storage_pools.all", "pools.0.data_scrubbing_status"),
				resource.TestCheckNoResourceAttr("data.unifidrive_storage_pools.all", "pools.0.data_scrubbing_enabled"),

				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.1.id", "pool-b"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.1.configured_raid_level", "raid5"),
				resource.TestCheckNoResourceAttr("data.unifidrive_storage_pools.all", "pools.1.active_raid_level"),
				resource.TestCheckNoResourceAttr("data.unifidrive_storage_pools.all", "pools.1.current_protection"),
				resource.TestCheckNoResourceAttr("data.unifidrive_storage_pools.all", "pools.1.expected_protection"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.1.is_degraded", "true"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "pools.1.is_operational", "false"),

				// Numeric slots sorted numerically before lexical slots: 1, 2, 10, nvme0.
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.0.slot_id", "1"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.1.slot_id", "2"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.2.slot_id", "10"),
				resource.TestCheckResourceAttr("data.unifidrive_storage_pools.all", "disks.3.slot_id", "nvme0"),
			),
		}},
	})
}

func TestStoragePoolsContractDriftBadRAID(t *testing.T) {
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
