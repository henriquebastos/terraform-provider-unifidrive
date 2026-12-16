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
// Enabled is a pointer so omitted/null JSON values remain distinguishable from
// an explicit false.
type DataScrubbingSchedule struct {
	Enabled *bool `json:"enabled,omitempty"`
}

// DataScrubbing mirrors dataScrubbing on a StoragePool.
type DataScrubbing struct {
	Status      string                 `json:"status"`
	Estimate    json.RawMessage        `json:"estimate,omitempty"`
	LastTaskRun json.RawMessage        `json:"lastTaskRun,omitempty"`
	NextRun     json.RawMessage        `json:"nextRun,omitempty"`
	Schedule    *DataScrubbingSchedule `json:"schedule,omitempty"`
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
// Negative capacity/usage values clamp to 0 without signed-integer overflow.
func (p StoragePool) AvailableBytes() int64 {
	if p.Capacity <= 0 || p.Usage < 0 || p.Usage >= p.Capacity {
		return 0
	}
	return p.Capacity - p.Usage
}

// ActiveRAIDGroup returns a copy of the pool's active RAID group.
// It matches ActiveRAIDGroupID first; when ActiveRAIDGroupID is empty and
// exactly one non-SSD-cache RAID group exists, it returns that group.
func (p StoragePool) ActiveRAIDGroup() (*RAIDGroup, bool) {
	if strings.TrimSpace(p.ActiveRAIDGroupID) != "" {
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

func (p StoragePool) validateRAIDGroups() error {
	seenRG := make(map[string]bool, len(p.RAIDGroups))
	nonCacheCount := 0
	activeFound := false
	activeID := strings.TrimSpace(p.ActiveRAIDGroupID)

	for _, rg := range p.RAIDGroups {
		if strings.TrimSpace(rg.ID) == "" {
			return &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_storage",
				Message: "storage pool RAID group entry has empty id: read rejected",
				Path:    storagePath,
			}
		}
		if seenRG[rg.ID] {
			return &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_storage",
				Message: fmt.Sprintf("duplicate RAID group id %q in storage pool %q: read rejected", sanitizeDiagIdent(rg.ID), sanitizeDiagIdent(p.ID)),
				Path:    storagePath,
			}
		}
		seenRG[rg.ID] = true
		if !rg.IsSSDCache {
			nonCacheCount++
		}
		if activeID != "" && rg.ID == p.ActiveRAIDGroupID {
			activeFound = true
		}
	}

	if activeID != "" && !activeFound {
		return &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_storage",
			Message: fmt.Sprintf("storage pool %q activeRaidGroupId does not match any RAID group: read rejected", sanitizeDiagIdent(p.ID)),
			Path:    storagePath,
		}
	}
	if activeID == "" && nonCacheCount > 1 {
		return &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_storage",
			Message: fmt.Sprintf("storage pool %q has %d non-cache RAID groups without activeRaidGroupId: read rejected", sanitizeDiagIdent(p.ID), nonCacheCount),
			Path:    storagePath,
		}
	}
	return nil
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
// suitable for shared drive placement. Fails closed if byte counts are negative
// or RAID group references are dangling/ambiguous.
func (p StoragePool) IsOperational() bool {
	if p.Capacity < 0 || p.Usage < 0 {
		return false
	}
	if p.validateRAIDGroups() != nil {
		return false
	}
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

type storageInventoryWire struct {
	Pools      []*StoragePool    `json:"pools"`
	Disks      []*StorageDisk    `json:"disks"`
	CacheSlots []json.RawMessage `json:"cacheSlots,omitempty"`
}

// GetStorage fetches storage pools and physical drive bays from
// GET /proxy/drive/api/v2/storage. Works under both API key and local session
// authentication. Rejects missing/null pools, empty/duplicate pool IDs,
// negative byte counts, dangling/duplicate/ambiguous RAID group references, and
// null/blank/duplicate disk slots with KindContractDrift.
func (c *Client) GetStorage(ctx context.Context) (StorageInventory, error) {
	var wire storageInventoryWire
	if err := c.callV2(ctx, http.MethodGet, storagePath, nil, &wire); err != nil {
		return StorageInventory{}, err
	}
	if wire.Pools == nil {
		return StorageInventory{}, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_storage",
			Message: "storage response without pools: read rejected",
			Path:    storagePath,
		}
	}

	pools := make([]StoragePool, 0, len(wire.Pools))
	seenPools := make(map[string]bool, len(wire.Pools))
	for _, pp := range wire.Pools {
		if pp == nil {
			return StorageInventory{}, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_storage",
				Message: "storage pools contains null entry: read rejected",
				Path:    storagePath,
			}
		}
		p := *pp
		if strings.TrimSpace(p.ID) == "" {
			return StorageInventory{}, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_storage",
				Message: "storage pool entry has empty id: read rejected",
				Path:    storagePath,
			}
		}
		if seenPools[p.ID] {
			return StorageInventory{}, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_storage",
				Message: fmt.Sprintf("duplicate storage pool id %q in inventory: read rejected", sanitizeDiagIdent(p.ID)),
				Path:    storagePath,
			}
		}
		if p.Capacity < 0 || p.Usage < 0 {
			return StorageInventory{}, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_storage",
				Message: fmt.Sprintf("storage pool %q reported negative capacity or usage: read rejected", sanitizeDiagIdent(p.ID)),
				Path:    storagePath,
			}
		}
		if err := p.validateRAIDGroups(); err != nil {
			return StorageInventory{}, err
		}
		seenPools[p.ID] = true
		pools = append(pools, p)
	}

	var disks []StorageDisk
	if wire.Disks != nil {
		disks = make([]StorageDisk, 0, len(wire.Disks))
		seenSlots := make(map[string]bool, len(wire.Disks))
		for _, dp := range wire.Disks {
			if dp == nil {
				return StorageInventory{}, &Error{
					Kind:    KindContractDrift,
					Status:  http.StatusOK,
					Code:    "invalid_storage",
					Message: "storage disks contains null entry: read rejected",
					Path:    storagePath,
				}
			}
			d := *dp
			if strings.TrimSpace(d.SlotID) == "" {
				return StorageInventory{}, &Error{
					Kind:    KindContractDrift,
					Status:  http.StatusOK,
					Code:    "invalid_storage",
					Message: "storage disk entry has empty slotId: read rejected",
					Path:    storagePath,
				}
			}
			if seenSlots[d.SlotID] {
				return StorageInventory{}, &Error{
					Kind:    KindContractDrift,
					Status:  http.StatusOK,
					Code:    "invalid_storage",
					Message: fmt.Sprintf("duplicate disk slotId %q in storage inventory: read rejected", sanitizeDiagIdent(d.SlotID)),
					Path:    storagePath,
				}
			}
			if d.Size < 0 {
				return StorageInventory{}, &Error{
					Kind:    KindContractDrift,
					Status:  http.StatusOK,
					Code:    "invalid_storage",
					Message: fmt.Sprintf("storage disk slot %q reported negative size: read rejected", sanitizeDiagIdent(d.SlotID)),
					Path:    storagePath,
				}
			}
			seenSlots[d.SlotID] = true
			disks = append(disks, d)
		}
	}

	return StorageInventory{
		Pools:      pools,
		Disks:      disks,
		CacheSlots: wire.CacheSlots,
	}, nil
}
