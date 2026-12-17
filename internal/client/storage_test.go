package client

import (
	"context"
	"math"
	"net/http"
	"strings"
	"testing"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func TestGetStorageGoldenFixtureAndHelpers(t *testing.T) {
	t.Parallel()
	fixture := loadGoldenFixture(t, "v2_storage.json")
	srv := testnas.New(t)
	srv.InjectRawBody("/proxy/drive/api/v2/storage", http.StatusOK, fixture)

	apiClient, err := New(Config{URL: srv.URL(), APIKey: testnas.DefaultAPIKey, CAPEM: srv.CAPEM()})
	if err != nil {
		t.Fatal(err)
	}
	sessionClient := newTestClient(t, srv, testnas.DefaultPassword)

	for _, c := range []*Client{apiClient, sessionClient} {
		inv, err := c.GetStorage(context.Background())
		if err != nil {
			t.Fatalf("GetStorage (%s): %v", c.AuthMode(), err)
		}
		if len(inv.Pools) != 1 {
			t.Fatalf("expected 1 pool, got %d", len(inv.Pools))
		}
		p := inv.Pools[0]
		if p.ID != "11111111-1111-4111-8111-111111111111" || p.Number != 1 {
			t.Fatalf("unexpected pool identity: %+v", p)
		}
		if p.Capacity != 7992834523136 || p.Usage != 2164391936 {
			t.Fatalf("unexpected pool capacity/usage: %+v", p)
		}
		if got, want := p.AvailableBytes(), int64(7992834523136-2164391936); got != want {
			t.Fatalf("AvailableBytes() = %d, want %d", got, want)
		}
		// Configured vs Active RAID level must NEVER be conflated.
		if p.ConfiguredRAIDLevel() != "raid5" {
			t.Fatalf("ConfiguredRAIDLevel() = %q, want raid5", p.ConfiguredRAIDLevel())
		}
		if p.ActiveRAIDLevel() != "raid1" {
			t.Fatalf("ActiveRAIDLevel() = %q, want raid1", p.ActiveRAIDLevel())
		}
		rg, ok := p.ActiveRAIDGroup()
		if !ok || rg.ID != "10000001:20000002:30000003:40000004" || rg.CurrentProtection != 1 || rg.ExpectedProtection != 1 || rg.IsSSDCache {
			t.Fatalf("unexpected ActiveRAIDGroup: ok=%v rg=%+v", ok, rg)
		}
		if p.IsDegraded() {
			t.Fatalf("healthy 2-disk raid5->raid1 pool must not report degraded: %+v", p)
		}
		if !p.IsOperational() {
			t.Fatalf("fullyOperational pool should report operational: %+v", p)
		}
		if p.DataScrubbing == nil || p.DataScrubbing.Status != "idle" || p.DataScrubbing.Schedule == nil || p.DataScrubbing.Schedule.Enabled == nil || *p.DataScrubbing.Schedule.Enabled {
			t.Fatalf("unexpected DataScrubbing: %+v", p.DataScrubbing)
		}

		// 7 bays: 2 populated optimal HDDs, 5 empty.
		if len(inv.Disks) != 7 {
			t.Fatalf("expected 7 disk bays, got %d", len(inv.Disks))
		}
		populated, empty := 0, 0
		for _, d := range inv.Disks {
			switch d.State {
			case "optimal":
				populated++
				if d.Type != "HDD" || d.Model != "ST8000VN004-3CP101" || d.Size != 8001563222016 || d.RPM != 7200 || !d.SMARTTestSupported {
					t.Fatalf("unexpected populated disk: %+v", d)
				}
				if d.PoolID != p.ID || d.RAIDGroupID != p.ActiveRAIDGroupID {
					t.Fatalf("disk %s pool/raidGroup mismatch: %+v", d.SlotID, d)
				}
			case "empty":
				empty++
			default:
				t.Fatalf("unexpected disk state %q on slot %s", d.State, d.SlotID)
			}
		}
		if populated != 2 || empty != 5 {
			t.Fatalf("populated=%d empty=%d, want 2/5", populated, empty)
		}
	}
}

func TestStoragePoolHelperEdgeCases(t *testing.T) {
	t.Parallel()
	// Usage exceeding capacity or negative counts clamp AvailableBytes to 0 without overflow.
	over := StoragePool{Capacity: 100, Usage: 150}
	if over.AvailableBytes() != 0 {
		t.Fatalf("expected 0 available bytes, got %d", over.AvailableBytes())
	}
	negUsage := StoragePool{Capacity: math.MaxInt64, Usage: -1}
	if negUsage.AvailableBytes() != 0 {
		t.Fatalf("expected 0 available bytes on negative usage (no overflow), got %d", negUsage.AvailableBytes())
	}
	negCap := StoragePool{Capacity: -10, Usage: 0}
	if negCap.AvailableBytes() != 0 || negCap.IsOperational() {
		t.Fatalf("negative capacity pool must clamp to 0 and not be operational")
	}

	// ActiveRAIDLevel never falls back to PreferLevel/ConfigLevel.
	noActive := StoragePool{ID: "p1", PreferLevel: "raid5"}
	if noActive.ConfiguredRAIDLevel() != "raid5" {
		t.Fatalf("expected ConfiguredRAIDLevel fallback to preferLevel, got %q", noActive.ConfiguredRAIDLevel())
	}
	if noActive.ActiveRAIDLevel() != "" {
		t.Fatalf("ActiveRAIDLevel must not fall back to preferLevel, got %q", noActive.ActiveRAIDLevel())
	}

	// Single non-SSD-cache RAIDGroup selected when activeRaidGroupId is empty.
	implicit := StoragePool{
		ID:     "p2",
		Status: "fullyOperational",
		RAIDGroups: []RAIDGroup{
			{ID: "cache-1", IsSSDCache: true, ConfigLevel: "raid0", CurrentLevel: "raid0"},
			{ID: "data-1", IsSSDCache: false, ConfigLevel: "raid6", CurrentLevel: "raid5", CurrentProtection: 1, ExpectedProtection: 2},
		},
	}
	if implicit.ConfiguredRAIDLevel() != "raid6" || implicit.ActiveRAIDLevel() != "raid5" {
		t.Fatalf("unexpected implicit RAID levels: config=%q active=%q", implicit.ConfiguredRAIDLevel(), implicit.ActiveRAIDLevel())
	}
	if !implicit.IsDegraded() {
		t.Fatal("expected pool with currentProtection < expectedProtection to report degraded")
	}
	if implicit.IsOperational() {
		t.Fatal("degraded pool must not report operational")
	}

	// Status or dataStatus containing "degraded" reports degraded.
	if !(StoragePool{ID: "p3", Status: "degraded"}).IsDegraded() {
		t.Fatal("expected status=degraded to report IsDegraded=true")
	}
	if !(StoragePool{ID: "p4", Status: "fullyOperational", DataStatus: "degraded"}).IsDegraded() {
		t.Fatal("expected dataStatus=degraded to report IsDegraded=true")
	}
}

func TestGetStorageFailClosedValidation(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		body string
	}{
		{"missing_pools", `{"disks":[]}`},
		{"null_pools", `{"pools":null,"disks":[]}`},
		{"null_pool_entry", `{"pools":[null],"disks":[]}`},
		{"empty_pool_id", `{"pools":[{"id":"","status":"fullyOperational"}],"disks":[]}`},
		{"duplicate_pool_id", `{"pools":[{"id":"p1","status":"fullyOperational"},{"id":"p1","status":"fullyOperational"}],"disks":[]}`},
		{"negative_capacity", `{"pools":[{"id":"p1","status":"fullyOperational","capacity":-1,"usage":0}],"disks":[]}`},
		{"negative_usage", `{"pools":[{"id":"p1","status":"fullyOperational","capacity":100,"usage":-5}],"disks":[]}`},
		{"dangling_active_raid_group", `{"pools":[{"id":"p1","status":"fullyOperational","activeRaidGroupId":"rg-missing","raidGroups":[{"id":"rg-1","configLevel":"raid5","currentLevel":"raid1"}]}],"disks":[]}`},
		{"duplicate_raid_group_id", `{"pools":[{"id":"p1","status":"fullyOperational","activeRaidGroupId":"rg-1","raidGroups":[{"id":"rg-1"},{"id":"rg-1"}]}],"disks":[]}`},
		{"empty_raid_group_id", `{"pools":[{"id":"p1","status":"fullyOperational","raidGroups":[{"id":""}]}],"disks":[]}`},
		{"ambiguous_non_cache_raid_groups", `{"pools":[{"id":"p1","status":"fullyOperational","raidGroups":[{"id":"rg-1","isSSDCache":false},{"id":"rg-2","isSSDCache":false}]}],"disks":[]}`},
		{"null_disk_entry", `{"pools":[{"id":"p1","status":"fullyOperational"}],"disks":[null]}`},
		{"blank_disk_slot_id", `{"pools":[{"id":"p1","status":"fullyOperational"}],"disks":[{"slotId":"  ","state":"empty"}]}`},
		{"duplicate_disk_slot_id", `{"pools":[{"id":"p1","status":"fullyOperational"}],"disks":[{"slotId":"1","state":"empty"},{"slotId":"1","state":"empty"}]}`},
		{"negative_disk_size", `{"pools":[{"id":"p1","status":"fullyOperational"}],"disks":[{"slotId":"1","state":"optimal","size":-1}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := testnas.New(t)
			srv.InjectRawBody("/proxy/drive/api/v2/storage", http.StatusOK, tc.body)
			c, err := New(Config{URL: srv.URL(), APIKey: testnas.DefaultAPIKey, CAPEM: srv.CAPEM()})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.GetStorage(context.Background()); !IsKind(err, KindContractDrift) {
				t.Fatalf("%s: expected KindContractDrift, got %v", tc.name, err)
			}
		})
	}

	// External sensitive strings in duplicate pool/slot IDs are sanitized in diagnostics.
	const secretEmail = "disk.admin@private.example"
	srv := testnas.New(t)
	srv.InjectRawBody("/proxy/drive/api/v2/storage", http.StatusOK,
		`{"pools":[{"id":"`+secretEmail+`","status":"fullyOperational"},{"id":"`+secretEmail+`","status":"fullyOperational"}],"disks":[]}`)
	c, err := New(Config{URL: srv.URL(), APIKey: testnas.DefaultAPIKey, CAPEM: srv.CAPEM()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetStorage(context.Background()); err == nil || strings.Contains(err.Error(), secretEmail) {
		t.Fatalf("storage diagnostic leaked email: %v", err)
	}
}

func TestGetStorageFractionalDiskThroughputKBPS(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	srv.InjectRawBody("/proxy/drive/api/v2/storage", http.StatusOK, `{
		"pools": [{"id": "pool-1", "status": "fullyOperational", "dataStatus": "healthy", "capacity": 1000, "usage": 100}],
		"disks": [{"slotId": "1", "state": "optimal", "size": 1000, "readKBPS": 12.75, "writeKBPS": 0.25}]
	}`)
	c, err := New(Config{URL: srv.URL(), APIKey: testnas.DefaultAPIKey, CAPEM: srv.CAPEM()})
	if err != nil {
		t.Fatal(err)
	}
	inv, err := c.GetStorage(context.Background())
	if err != nil {
		t.Fatalf("GetStorage with fractional readKBPS/writeKBPS failed: %v", err)
	}
	if len(inv.Disks) != 1 || inv.Disks[0].ReadKBPS != 12.75 || inv.Disks[0].WriteKBPS != 0.25 {
		t.Fatalf("unexpected disk throughput: %+v", inv.Disks)
	}
}

func TestGetStorageRAIDRedactsIPMACAndPreservesOpaquePoolID(t *testing.T) {
	t.Parallel()
	t.Run("redacts_ip_and_mac_in_raid_validation_error", func(t *testing.T) {
		srv := testnas.New(t)
		const ipID = "192.0.2.42"
		const macID = "aa:bb:cc:dd:ee:ff"
		srv.InjectRawBody("/proxy/drive/api/v2/storage", http.StatusOK,
			`{"pools":[{"id":"`+ipID+`","status":"fullyOperational","activeRaidGroupId":"rg-missing","raidGroups":[{"id":"`+macID+`"},{"id":"`+macID+`"}]}],"disks":[]}`)
		c, err := New(Config{URL: srv.URL(), APIKey: testnas.DefaultAPIKey, CAPEM: srv.CAPEM()})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.GetStorage(context.Background())
		if !IsKind(err, KindContractDrift) {
			t.Fatalf("expected KindContractDrift, got %v", err)
		}
		if strings.Contains(err.Error(), ipID) || strings.Contains(err.Error(), macID) {
			t.Fatalf("RAID validation diagnostic leaked IP or MAC: %v", err)
		}
		if !strings.Contains(err.Error(), "[REDACTED_IP]") || !strings.Contains(err.Error(), `"[REDACTED]"`) {
			t.Fatalf("expected [REDACTED_IP] and [REDACTED] in RAID diagnostic, got %v", err)
		}
	})

	t.Run("preserves_ordinary_opaque_pool_id_token_pool", func(t *testing.T) {
		pools := []StoragePool{
			{ID: "token-pool", Status: "fullyOperational"},
			{ID: "archive-pool", Status: "fullyOperational"},
		}
		_, _, err := PlanCreateSharedDriveWithPools(nil, pools, "Media", "")
		if err == nil {
			t.Fatal("expected ambiguous pool error")
		}
		if !strings.Contains(err.Error(), "token-pool") || !strings.Contains(err.Error(), "archive-pool") {
			t.Fatalf("ordinary opaque pool ID token-pool was mangled: %v", err)
		}
	})
}
