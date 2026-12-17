package testnas

import (
	"encoding/json"
	"net/http"
	"slices"
)

var (
	allowedUpdateSharedDrive = map[string]bool{
		"name":                true,
		"quota":               true,
		"members":             true,
		"sambaRecycleEnabled": true,
		"compressionLevel":    true,
		"dataSync":            true,
		"recordSize":          true,
		"deduplication":       true,
		"worm":                true,
	}
	allowedMembersMutation = map[string]bool{
		"members":         true,
		"revokeMemberIds": true,
	}
	allowedGroupsMutation = map[string]bool{
		"groupPermissions": true,
		"revokeGroupIds":   true,
	}
	allowedSnapshotSetting = map[string]bool{
		"name":         true,
		"enabled":      true,
		"maxSnapshots": true,
		"schedule":     true,
	}
	allowedSnapshotSchedule = map[string]bool{
		"enable":       true,
		"weekdays":     true,
		"monthdays":    true,
		"firstRunTime": true,
		"lastRunTime":  true,
		"interval":     true,
	}
	allowedBatchOperation = map[string]bool{
		"action": true,
		"names":  true,
		"auth":   true,
	}
	validDriveRoles = map[string]bool{
		"admin":  true,
		"owner":  true,
		"editor": true,
		"viewer": true,
	}
)

// WithDriveSystemInfo overrides the simulated GET /v1/systems/info payload.
func WithDriveSystemInfo(info DriveSystemInfo) Option {
	return func(s *Server) {
		s.driveSystemInfo = cloneDriveSystemInfo(info)
	}
}

// WithServices overrides the simulated Drive 4.6.4 global services state.
func WithServices(svc ServicesState) Option {
	return func(s *Server) {
		s.services = cloneServicesState(svc)
	}
}

// WithDriveGroups overrides the simulated GET /v1/groups inventory.
func WithDriveGroups(groups []DriveGroupInventory) Option {
	return func(s *Server) {
		s.driveGroups = cloneDriveGroups(groups)
	}
}

// WithPoolEncryptionPassword configures the encryption pool password accepted
// by POST /v1/encryption/storage/pools/:poolId/auth for poolID.
func WithPoolEncryptionPassword(poolID, password string) Option {
	return func(s *Server) {
		if s.poolPasswords == nil {
			s.poolPasswords = make(map[string]string)
		}
		s.poolPasswords[poolID] = password
	}
}

// DrivePatches returns copies of accepted PATCH /v1/shared/:name payloads.
func (s *Server) DrivePatches() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneCreatePayloads(s.drivePatches)
}

// MemberMutations returns copies of accepted POST /v2/drives/:id/members payloads.
func (s *Server) MemberMutations() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneCreatePayloads(s.memberMutations)
}

// GroupMutations returns copies of accepted POST /v2/drives/:id/group-permissions payloads.
func (s *Server) GroupMutations() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneCreatePayloads(s.groupMutations)
}

// SnapshotSettingUpdates returns copies of accepted PUT /v1/snapshot-settings/shared/:name payloads.
func (s *Server) SnapshotSettingUpdates() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneCreatePayloads(s.snapshotUpdates)
}

// SnapshotSettingDeletes returns names passed to DELETE /v1/snapshot-settings/shared/:name.
func (s *Server) SnapshotSettingDeletes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.snapshotDeletes)
}

// BatchOperations returns copies of accepted POST /v1/systems/storage/shared/batch-operation payloads.
func (s *Server) BatchOperations() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneCreatePayloads(s.batchOps)
}

// PoolAuthRequests returns the storage pool IDs authenticated via
// POST /v1/encryption/storage/pools/:poolId/auth (never passwords or tokens).
func (s *Server) PoolAuthRequests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.poolAuthRequests)
}

func writeCollectionEnvelope(w http.ResponseWriter, data any, limit, total int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":   "collection",
		"data":   data,
		"err":    nil,
		"limit":  limit,
		"offset": 0,
		"total":  total,
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(v)
}
