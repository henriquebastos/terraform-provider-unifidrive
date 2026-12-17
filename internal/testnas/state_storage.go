package testnas

// RAIDGroup mirrors one raidGroups entry in GET /proxy/drive/api/v2/storage.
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

// DataScrubbingSchedule mirrors dataScrubbing.schedule in GET /proxy/drive/api/v2/storage.
type DataScrubbingSchedule struct {
	Enabled bool `json:"enabled"`
}

// DataScrubbing mirrors dataScrubbing in GET /proxy/drive/api/v2/storage.
type DataScrubbing struct {
	Status      string                `json:"status"`
	Estimate    any                   `json:"estimate"`
	LastTaskRun any                   `json:"lastTaskRun"`
	NextRun     any                   `json:"nextRun"`
	Schedule    DataScrubbingSchedule `json:"schedule"`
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

// StorageDisk mirrors one bay entry in GET /proxy/drive/api/v2/storage.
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

// StorageOverview mirrors the real UNAS Pro (UniFi OS 6.0.20 / Drive 4.6.4)
// payload for GET /proxy/drive/api/v2/storage.
type StorageOverview struct {
	CacheSlots []any         `json:"cacheSlots"`
	Expansions any           `json:"expansions"`
	Pools      []StoragePool `json:"pools"`
	Disks      []StorageDisk `json:"disks"`
}
