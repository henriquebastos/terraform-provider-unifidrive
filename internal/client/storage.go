package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

const storagePath = "/storage"

// StorageInventory mirrors the unwrapped JSON returned by
// GET /proxy/drive/api/v2/storage on UNAS Pro (UniFi OS 6.0.20 / Drive 4.6.4).
type StorageInventory struct {
	Pools      []StoragePool     `json:"pools"`
	Disks      []StorageDisk     `json:"disks"`
	CacheSlots []json.RawMessage `json:"cacheSlots,omitempty"`
}

// StoragePool mirrors one pool entry in GET /proxy/drive/api/v2/storage.
type StoragePool struct {
	ID                 string         `json:"id"`
	Number             int            `json:"number"`
	Status             string         `json:"status"`
	DataStatus         string         `json:"dataStatus"`
	InitializingStatus string         `json:"initializingStatus"`
	Type               string         `json:"type"`
	Capacity           int64          `json:"capacity"`
	Usage              int64          `json:"usage"`
	PreferLevel        string         `json:"preferLevel"`
	ActiveRAIDGroupID  string         `json:"activeRaidGroupId"`
	RAIDGroups         []RAIDGroup    `json:"raidGroups"`
	DataScrubbing      *DataScrubbing `json:"dataScrubbing,omitempty"`
}

// RAIDGroup mirrors one raidGroups entry inside a StoragePool.
// Note that ConfigLevel (target/configured RAID level, e.g. "raid5") and
// CurrentLevel (actual active RAID level, e.g. "raid1" on a 2-disk pool) can
// differ and must never be conflated.
type RAIDGroup struct {
	ID                  string  `json:"id"`
	Number              int     `json:"number"`
	ConfigLevel         string  `json:"configLevel"`
	CurrentLevel        string  `json:"currentLevel"`
	CurrentProtection   int     `json:"currentProtection"`
	ExpectedProtection  int     `json:"expectedProtection"`
	Estimate            int64   `json:"estimate"`
	Progress            float64 `json:"progress"`
	IsSSDCache          bool    `json:"isSSDCache"`
	RecommendedDiskSize int64   `json:"recommendedDiskSize"`
	RemnantReason       string  `json:"remnantReason"`
}

// DataScrubbingSchedule mirrors dataScrubbing.schedule on a StoragePool.
type DataScrubbingSchedule struct {
	Enabled bool `json:"enabled"`
}

// DataScrubbing mirrors dataScrubbing on a StoragePool.
type DataScrubbing struct {
	Status      string                `json:"status"`
	Estimate    json.RawMessage       `json:"estimate,omitempty"`
	LastTaskRun json.RawMessage       `json:"lastTaskRun,omitempty"`
	NextRun     json.RawMessage       `json:"nextRun,omitempty"`
	Schedule    DataScrubbingSchedule `json:"schedule"`
}

// StorageDisk mirrors one drive bay entry in GET /proxy/drive/api/v2/storage.
type StorageDisk struct {
	SlotID                   string   `json:"slotId"`
	State                    string   `json:"state"`
	Type                     string   `json:"type"`
	Model                    string   `json:"model"`
	Serial                   string   `json:"serial"`
	Firmware                 string   `json:"firmware"`
	Size                     int64    `json:"size"`
	PoolID                   string   `json:"poolId"`
	RAIDGroupID              string   `json:"raidGroupId"`
	MetadataGroupID          string   `json:"metadataGroupId"`
	Location                 string   `json:"location"`
	HealthScore              int      `json:"healthScore"`
	Temperature              int      `json:"temperature"`
	RPM                      int      `json:"rpm"`
	PowerOnHours             int64    `json:"powerOnHours"`
	ATA                      string   `json:"ata"`
	SATA                     string   `json:"sata"`
	NVMeVersion              string   `json:"nvmeVersion"`
	SectorFormat             string   `json:"sectorFormat"`
	BadSectorCount           int64    `json:"badSectorCount"`
	UncorrectableSectorCount int64    `json:"uncorrectableSectorCount"`
	SMARTReadErrorCount      int64    `json:"smartReadErrorCount"`
	SMARTTestSupported       bool     `json:"smartTestSupported"`
	ReadErrorRate            int64    `json:"readErrorRate"`
	ReadKBPS                 int64    `json:"readKBPS"`
	WriteKBPS                int64    `json:"writeKBPS"`
	IsGlobalHotSpare         bool     `json:"isGlobalHotSpare"`
	IsLocalHotSpare          bool     `json:"isLocalHotSpare"`
	IncompatibleReasons      []string `json:"incompatibleReasons"`
	RiskReasons              []string `json:"riskReasons"`
}

// AvailableBytes returns the remaining non-negative capacity of the pool in bytes.
func (p StoragePool) AvailableBytes() int64 {
	avail := p.Capacity - p.Usage
	if avail < 0 {
		return 0
	}
	return avail
}

// ActiveRAIDGroup returns a copy of the pool's active RAID group.
// It matches ActiveRAIDGroupID first; when ActiveRAIDGroupID is empty and
// exactly one non-SSD-cache RAID group exists, it returns that group.
func (p StoragePool) ActiveRAIDGroup() (*RAIDGroup, bool) {
	if p.ActiveRAIDGroupID != "" {
		for _, rg := range p.RAIDGroups {
			if rg.ID == p.ActiveRAIDGroupID {
				cp := rg
				return &cp, true
			}
		}
		return nil, false
	}

	var candidate *RAIDGroup
	for _, rg := range p.RAIDGroups {
		if rg.IsSSDCache {
			continue
		}
		if candidate != nil {
			return nil, false
		}
		cp := rg
		candidate = &cp
	}
	if candidate == nil {
		return nil, false
	}
	return candidate, true
}

// ConfiguredRAIDLevel returns the target/configured RAID level of the pool
// (configLevel on the active RAID group, falling back to preferLevel).
// It never returns currentLevel.
func (p StoragePool) ConfiguredRAIDLevel() string {
	if rg, ok := p.ActiveRAIDGroup(); ok && strings.TrimSpace(rg.ConfigLevel) != "" {
		return rg.ConfigLevel
	}
	return p.PreferLevel
}

// ActiveRAIDLevel returns the active RAID level (currentLevel) of the pool's
// active RAID group. It never falls back to configLevel or preferLevel.
func (p StoragePool) ActiveRAIDLevel() string {
	if rg, ok := p.ActiveRAIDGroup(); ok {
		return rg.CurrentLevel
	}
	return ""
}

// IsDegraded reports whether the pool or its active RAID group is currently
// degraded or operating below expected disk-fault protection.
//
// Note: a healthy 2-disk pool configured for raid5 running active raid1 with
// status "fullyOperational" and currentProtection == expectedProtection == 1
// is NOT degraded.
func (p StoragePool) IsDegraded() bool {
	if strings.Contains(strings.ToLower(p.Status), "degrad") ||
		strings.Contains(strings.ToLower(p.DataStatus), "degrad") {
		return true
	}
	if rg, ok := p.ActiveRAIDGroup(); ok {
		if rg.ExpectedProtection > 0 && rg.CurrentProtection < rg.ExpectedProtection {
			return true
		}
	}
	return false
}

// IsOperational reports whether the pool is reported as healthy/operational and
// suitable for automatic default pool selection when creating a shared drive.
func (p StoragePool) IsOperational() bool {
	if !isOperationalStatus(p.Status) {
		return false
	}
	if strings.TrimSpace(p.DataStatus) != "" && !isOperationalStatus(p.DataStatus) {
		return false
	}
	return !p.IsDegraded()
}

func isOperationalStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "fullyoperational", "operational", "healthy", "active", "online", "ready":
		return true
	default:
		return false
	}
}

// GetStorage fetches storage pools and physical drive bays from
// GET /proxy/drive/api/v2/storage. Works under both API key and local session
// authentication. Rejects missing/null pools or empty/duplicate pool IDs with
// KindContractDrift.
func (c *Client) GetStorage(ctx context.Context) (StorageInventory, error) {
	var inv StorageInventory
	if err := c.callV2(ctx, http.MethodGet, storagePath, nil, &inv); err != nil {
		return StorageInventory{}, err
	}
	if inv.Pools == nil {
		return StorageInventory{}, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_storage",
			Message: "storage response without pools: read rejected",
			Path:    storagePath,
		}
	}
	seen := make(map[string]bool, len(inv.Pools))
	for _, p := range inv.Pools {
		if strings.TrimSpace(p.ID) == "" {
			return StorageInventory{}, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_storage",
				Message: "storage pool entry has empty id: read rejected",
				Path:    storagePath,
			}
		}
		if seen[p.ID] {
			return StorageInventory{}, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_storage",
				Message: fmt.Sprintf("duplicate storage pool id %q in inventory: read rejected", p.ID),
				Path:    storagePath,
			}
		}
		seen[p.ID] = true
	}
	return inv, nil
}
