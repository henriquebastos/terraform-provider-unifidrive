package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/drivecore"
)

const storagePath = "/storage"

// Storage domain types re-exported from internal/drivecore as aliases.
type (
	StoragePool           = drivecore.StoragePool
	RAIDGroup             = drivecore.RAIDGroup
	DataScrubbingSchedule = drivecore.DataScrubbingSchedule
	DataScrubbing         = drivecore.DataScrubbing
	StorageDisk           = drivecore.StorageDisk
)

// StorageInventory mirrors the unwrapped JSON returned by
// GET /proxy/drive/api/v2/storage on UNAS Pro (UniFi OS 6.0.20 / Drive 4.6.4).
type StorageInventory struct {
	Pools      []StoragePool     `json:"pools"`
	Disks      []StorageDisk     `json:"disks"`
	CacheSlots []json.RawMessage `json:"cacheSlots,omitempty"`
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
		if err := p.ValidateRAIDGroups(); err != nil {
			return StorageInventory{}, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_storage",
				Message: formatRAIDValidationMessage(err),
				Path:    storagePath,
				Cause:   err,
			}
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

func formatRAIDValidationMessage(err error) string {
	var v *drivecore.Violation
	if !errors.As(err, &v) {
		return sanitizeDiagIdent(err.Error())
	}
	switch v.Status {
	case "empty_rg_id":
		return "storage pool RAID group entry has empty id: read rejected"
	case "duplicate_rg_id":
		rgID := ""
		if len(v.IDs) > 0 {
			rgID = v.IDs[0]
		}
		return fmt.Sprintf("duplicate RAID group id %q in storage pool %q: read rejected", sanitizeDiagIdent(rgID), sanitizeDiagIdent(v.ID))
	case "dangling_active_rg":
		return fmt.Sprintf("storage pool %q activeRaidGroupId does not match any RAID group: read rejected", sanitizeDiagIdent(v.ID))
	case "ambiguous_rg":
		return fmt.Sprintf("storage pool %q has %d non-cache RAID groups without activeRaidGroupId: read rejected", sanitizeDiagIdent(v.ID), v.Actual)
	default:
		return sanitizeDiagIdent(v.Error())
	}
}
