package drivecore

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// StoragePool represents one storage pool in NAS storage inventory.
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

// RAIDGroup represents one RAID group inside a StoragePool. ConfigLevel
// (target/configured RAID level) and CurrentLevel (actual running RAID level)
// can differ and must never be conflated.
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

// DataScrubbingSchedule represents dataScrubbing.schedule on a StoragePool.
type DataScrubbingSchedule struct {
	Enabled *bool `json:"enabled,omitempty"`
}

// DataScrubbing represents dataScrubbing metadata on a StoragePool.
type DataScrubbing struct {
	Status      string                 `json:"status"`
	Estimate    json.RawMessage        `json:"estimate,omitempty"`
	LastTaskRun json.RawMessage        `json:"lastTaskRun,omitempty"`
	NextRun     json.RawMessage        `json:"nextRun,omitempty"`
	Schedule    *DataScrubbingSchedule `json:"schedule,omitempty"`
}

// StorageDisk represents one physical drive bay entry in storage inventory.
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
	ReadKBPS                 float64  `json:"readKBPS"`
	WriteKBPS                float64  `json:"writeKBPS"`
	IsGlobalHotSpare         bool     `json:"isGlobalHotSpare"`
	IsLocalHotSpare          bool     `json:"isLocalHotSpare"`
	IncompatibleReasons      []string `json:"incompatibleReasons"`
	RiskReasons              []string `json:"riskReasons"`
}

// AvailableBytes returns the remaining non-negative capacity of the pool in
// bytes, clamping negative or over-capacity values to 0 without overflow.
func (p StoragePool) AvailableBytes() int64 {
	if p.Capacity <= 0 || p.Usage < 0 || p.Usage >= p.Capacity {
		return 0
	}
	return p.Capacity - p.Usage
}

// ActiveRAIDGroup returns a copy of the pool's active RAID group. It matches
// ActiveRAIDGroupID first; when ActiveRAIDGroupID is empty and exactly one
// non-SSD-cache RAID group exists, it returns that group.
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

// ValidateRAIDGroups checks that all RAID group IDs are non-empty and unique,
// that a specified ActiveRAIDGroupID exists, and that multiple non-cache RAID
// groups are not ambiguous when ActiveRAIDGroupID is omitted.
func (p StoragePool) ValidateRAIDGroups() error {
	seenRG := make(map[string]bool, len(p.RAIDGroups))
	nonCacheCount := 0
	activeFound := false
	activeID := strings.TrimSpace(p.ActiveRAIDGroupID)

	for _, rg := range p.RAIDGroups {
		if strings.TrimSpace(rg.ID) == "" {
			return &Violation{
				Reason:  ReasonInvalidRAID,
				ID:      p.ID,
				Status:  "empty_rg_id",
				Message: "storage pool RAID group entry has empty id: read rejected",
			}
		}
		if seenRG[rg.ID] {
			return &Violation{
				Reason:  ReasonInvalidRAID,
				ID:      p.ID,
				IDs:     []string{rg.ID},
				Status:  "duplicate_rg_id",
				Message: fmt.Sprintf("duplicate RAID group id %q in storage pool %q: read rejected", rg.ID, p.ID),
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
		return &Violation{
			Reason:  ReasonInvalidRAID,
			ID:      p.ID,
			Status:  "dangling_active_rg",
			Message: fmt.Sprintf("storage pool %q activeRaidGroupId does not match any RAID group: read rejected", p.ID),
		}
	}
	if activeID == "" && nonCacheCount > 1 {
		return &Violation{
			Reason:  ReasonInvalidRAID,
			ID:      p.ID,
			Status:  "ambiguous_rg",
			Actual:  int64(nonCacheCount),
			Message: fmt.Sprintf("storage pool %q has %d non-cache RAID groups without activeRaidGroupId: read rejected", p.ID, nonCacheCount),
		}
	}
	return nil
}

// ConfiguredRAIDLevel returns the target/configured RAID level of the pool
// (configLevel on the active RAID group, falling back to preferLevel).
func (p StoragePool) ConfiguredRAIDLevel() string {
	if rg, ok := p.ActiveRAIDGroup(); ok && strings.TrimSpace(rg.ConfigLevel) != "" {
		return rg.ConfigLevel
	}
	return p.PreferLevel
}

// ActiveRAIDLevel returns the actual running RAID level (currentLevel) of the
// pool's active RAID group. It never falls back to configLevel or preferLevel.
func (p StoragePool) ActiveRAIDLevel() string {
	if rg, ok := p.ActiveRAIDGroup(); ok {
		return rg.CurrentLevel
	}
	return ""
}

// IsDegraded reports whether the pool or its active RAID group is degraded or
// operating below expected disk-fault protection.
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

// IsOperational reports whether the pool is healthy/operational and suitable
// for shared drive placement. Fails closed on negative byte counts or invalid
// RAID group references.
func (p StoragePool) IsOperational() bool {
	if p.Capacity < 0 || p.Usage < 0 {
		return false
	}
	if p.ValidateRAIDGroups() != nil {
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

// NormalizeRAIDLevel trims whitespace and normalizes empty or "unknown"
// (case-insensitive) RAID levels to "".
func NormalizeRAIDLevel(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || strings.EqualFold(trimmed, "unknown") {
		return ""
	}
	return trimmed
}

// CompareSlotIDs orders physical bay slot identifiers numerically when both
// parse as integers, with numeric slots before non-numeric slots and
// lexicographic tie-breaking.
func CompareSlotIDs(a, b string) bool {
	ai, aErr := strconv.Atoi(strings.TrimSpace(a))
	bi, bErr := strconv.Atoi(strings.TrimSpace(b))
	switch {
	case aErr == nil && bErr == nil:
		if ai != bi {
			return ai < bi
		}
		return a < b
	case aErr == nil:
		return true
	case bErr == nil:
		return false
	default:
		return a < b
	}
}
