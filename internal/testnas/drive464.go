package testnas

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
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

func (s *Server) driveListViewLocked(expandGroups bool) []map[string]any {
	out := make([]map[string]any, 0, len(s.drives))
	for _, d := range s.drives {
		out = append(out, s.driveListItemViewLocked(d, expandGroups))
	}
	return out
}

func (s *Server) driveListItemViewLocked(d Drive, expandGroups bool) map[string]any {
	item := map[string]any{
		"compressionLevel":         d.CompressionLevel,
		"dataSync":                 d.DataSync,
		"deduplication":            d.Deduplication,
		"deduplicationEverEnabled": false,
		"id":                       d.ID,
		"memberCount":              d.MemberCount,
		"name":                     d.Name,
		"protections":              d.Protections,
		"quota":                    d.Quota,
		"recordSize":               d.RecordSize,
		"role":                     d.Role,
		"status":                   d.Status,
		"storagePoolId":            d.StoragePoolID,
		"type":                     d.Type,
		"usage":                    d.Usage,
	}
	if d.ACL != nil {
		item["acl"] = map[string]any{
			"aces":   nil,
			"state":  d.ACL.State,
			"status": d.ACL.Status,
		}
	}
	if d.NFSIsolated != nil {
		item["nfsIsolated"] = *d.NFSIsolated
	}
	if d.SambaRecycleEnabled != nil {
		item["sambaRecycleEnabled"] = *d.SambaRecycleEnabled
		item["sambaRecycleStatus"] = d.SambaRecycleStatus
	}
	if expandGroups {
		groups := d.Groups
		if groups == nil {
			groups = []DriveGroup{}
		}
		item["groups"] = groups
	}
	return item
}

func hasExpandToken(rawExpand, token string) bool {
	for _, part := range strings.Split(rawExpand, ",") {
		if strings.TrimSpace(part) == token {
			return true
		}
	}
	return false
}

func (s *Server) handleListSharedDrivesLocked(w http.ResponseWriter) {
	items := make([]map[string]any, 0, len(s.drives))
	for _, d := range s.drives {
		if d.Type != "shared" {
			continue
		}
		items = append(items, s.sharedDriveViewLocked(d))
	}
	writeCollectionEnvelope(w, http.StatusOK, items, 0, 0, len(items))
}

func (s *Server) sharedDriveViewLocked(d Drive) map[string]any {
	members := d.Members
	if members == nil {
		members = []DriveMember{}
	}
	groups := d.Groups
	if groups == nil {
		groups = []DriveGroup{}
	}
	encStatus := d.Protections.EncryptionStatus
	if encStatus == "" {
		encStatus = "unencrypted"
	}
	sec := d.Security
	if sec == "" {
		if encStatus == "encrypted" {
			sec = "encryption"
		} else {
			sec = "none"
		}
	}
	encMigrating := false
	if d.EncryptionMigrating != nil {
		encMigrating = *d.EncryptionMigrating
	}
	nfsIso := false
	if d.NFSIsolated != nil {
		nfsIso = *d.NFSIsolated
	}
	m := map[string]any{
		"capabilities":        map[string]bool{"canManagePermissions": true},
		"encryptionMigrating": encMigrating,
		"encryptionStatus":    encStatus,
		"groups":              groups,
		"id":                  d.ID,
		"members":             members,
		"name":                d.Name,
		"nfsIsolated":         nfsIso,
		"quota":               d.Quota,
		"remoteBackupTasks":   []any{},
		"sambaRecycleStatus":  d.SambaRecycleStatus,
		"security":            sec,
		"snapshot":            snapshotSummaryView(d.Snapshot, false),
		"status":              d.Status,
		"storagePoolId":       d.StoragePoolID,
		"usage":               d.Usage,
	}
	if d.SambaRecycleEnabled != nil {
		m["sambaRecycleEnabled"] = *d.SambaRecycleEnabled
	}
	return m
}

func snapshotSummaryView(sc *DriveSnapshotConfig, includeLockedCount bool) map[string]any {
	if sc == nil {
		view := map[string]any{
			"coverageSize":           0,
			"deletionCount":          0,
			"lastSnapshotTime":       nil,
			"maxCount":               0,
			"nextSnapshotTime":       nil,
			"paused":                 false,
			"restoreTriggerDisabled": false,
			"restoringDrive":         false,
			"schedule": SnapshotSchedule{
				Enable:       false,
				FirstRunTime: "",
				Interval:     0,
				LastRunTime:  "",
				Monthdays:    "",
				Weekdays:     "",
			},
			"settingId":  nil,
			"totalCount": 0,
		}
		if includeLockedCount {
			view["lockedCount"] = 0
		}
		return view
	}
	var settingID any
	if sc.Enabled {
		if sc.SettingID != "" {
			settingID = sc.SettingID
		} else {
			settingID = "snap-setting-1"
		}
	}
	var lastTS any
	if sc.LastSnapshotTime != "" {
		lastTS = sc.LastSnapshotTime
	}
	var nextTS any
	if sc.NextSnapshotTime != "" {
		nextTS = sc.NextSnapshotTime
	}
	view := map[string]any{
		"coverageSize":           sc.CoverageSize,
		"deletionCount":          0,
		"lastSnapshotTime":       lastTS,
		"maxCount":               sc.MaxCount,
		"nextSnapshotTime":       nextTS,
		"paused":                 sc.Paused,
		"restoreTriggerDisabled": false,
		"restoringDrive":         false,
		"schedule":               sc.Schedule,
		"settingId":              settingID,
		"totalCount":             len(sc.Records),
	}
	if includeLockedCount {
		locked := 0
		for _, r := range sc.Records {
			if r.Locked {
				locked++
			}
		}
		view["lockedCount"] = locked
	}
	return view
}

func (s *Server) handleV2DriveByIDLocked(w http.ResponseWriter, id string) {
	for _, d := range s.drives {
		if d.ID == id {
			view := map[string]any{
				"capabilities":             map[string]bool{"canManagePermissions": true},
				"compressionLevel":         d.CompressionLevel,
				"dataSync":                 d.DataSync,
				"deduplication":            d.Deduplication,
				"deduplicationEverEnabled": false,
				"id":                       d.ID,
				"name":                     d.Name,
				"quota":                    d.Quota,
				"recordSize":               d.RecordSize,
				"role":                     d.Role,
				"status":                   d.Status,
				"storagePoolId":            d.StoragePoolID,
				"type":                     d.Type,
				"usage":                    d.Usage,
			}
			if d.ACL != nil {
				view["acl"] = map[string]any{
					"aces":   nil,
					"state":  d.ACL.State,
					"status": d.ACL.Status,
				}
			}
			if d.NFSIsolated != nil {
				view["nfsIsolated"] = *d.NFSIsolated
			}
			if d.SambaRecycleEnabled != nil {
				view["sambaRecycleEnabled"] = *d.SambaRecycleEnabled
				view["sambaRecycleStatus"] = d.SambaRecycleStatus
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(view)
			return
		}
	}
	writeEnvelope(w, http.StatusNotFound, nil, map[string]string{
		"code": "ErrNotFound",
		"msg":  "drive not found",
	})
}

func (s *Server) handleV2DriveMembersLocked(w http.ResponseWriter, r *http.Request, driveID string) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrReadBody", "msg": "failed to read body"})
		return
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil || payload == nil {
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrJSON", "msg": "invalid json"})
		return
	}
	if extra := outsideFlatAllowList(payload, allowedMembersMutation); len(extra) > 0 {
		s.recordViolationLocked("POST /v2/drives/%s/members outside allow list: %v", driveID, extra)
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrValidation", "msg": "unexpected fields: " + strings.Join(extra, ", ")})
		return
	}
	var req struct {
		Members         []DriveMember `json:"members"`
		RevokeMemberIDs []string      `json:"revokeMemberIds"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrJSON", "msg": "invalid members payload"})
		return
	}
	for _, m := range req.Members {
		if strings.TrimSpace(m.ID) == "" || !validDriveRoles[m.Role] {
			s.recordViolationLocked("POST /v2/drives/%s/members invalid member %+v", driveID, m)
			writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrValidation", "msg": "invalid member id or role"})
			return
		}
	}

	idx := -1
	for i := range s.drives {
		if s.drives[i].ID == driveID && s.drives[i].Type == "shared" {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeEnvelope(w, http.StatusNotFound, nil, map[string]string{"code": "ErrNotFound", "msg": "shared drive not found"})
		return
	}

	byID := make(map[string]string, len(s.drives[idx].Members))
	for _, m := range s.drives[idx].Members {
		byID[m.ID] = m.Role
	}
	for _, m := range req.Members {
		byID[m.ID] = m.Role
	}
	for _, rid := range req.RevokeMemberIDs {
		delete(byID, rid)
	}
	updated := make([]DriveMember, 0, len(byID))
	for id, role := range byID {
		updated = append(updated, DriveMember{ID: id, Role: role})
	}
	slices.SortFunc(updated, func(a, b DriveMember) int { return strings.Compare(a.ID, b.ID) })
	s.drives[idx].Members = updated
	s.drives[idx].MemberCount = len(updated)
	s.memberMutations = append(s.memberMutations, cloneMapAny(payload))
	writeEnvelope(w, http.StatusOK, nil, nil)
}

func (s *Server) handleV2DriveGroupPermissionsLocked(w http.ResponseWriter, r *http.Request, driveID string) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrReadBody", "msg": "failed to read body"})
		return
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil || payload == nil {
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrJSON", "msg": "invalid json"})
		return
	}
	if extra := outsideFlatAllowList(payload, allowedGroupsMutation); len(extra) > 0 {
		s.recordViolationLocked("POST /v2/drives/%s/group-permissions outside allow list: %v", driveID, extra)
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrValidation", "msg": "unexpected fields: " + strings.Join(extra, ", ")})
		return
	}
	var req struct {
		GroupPermissions []DriveGroup `json:"groupPermissions"`
		RevokeGroupIDs   []string     `json:"revokeGroupIds"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrJSON", "msg": "invalid group-permissions payload"})
		return
	}
	for _, g := range req.GroupPermissions {
		if strings.TrimSpace(g.ID) == "" || !validDriveRoles[g.Role] {
			s.recordViolationLocked("POST /v2/drives/%s/group-permissions invalid group %+v", driveID, g)
			writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrValidation", "msg": "invalid group id or role"})
			return
		}
	}

	idx := -1
	for i := range s.drives {
		if s.drives[i].ID == driveID && s.drives[i].Type == "shared" {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeEnvelope(w, http.StatusNotFound, nil, map[string]string{"code": "ErrNotFound", "msg": "shared drive not found"})
		return
	}

	byID := make(map[string]string, len(s.drives[idx].Groups))
	for _, g := range s.drives[idx].Groups {
		byID[g.ID] = g.Role
	}
	for _, g := range req.GroupPermissions {
		byID[g.ID] = g.Role
	}
	for _, rid := range req.RevokeGroupIDs {
		delete(byID, rid)
	}
	updated := make([]DriveGroup, 0, len(byID))
	for id, role := range byID {
		updated = append(updated, DriveGroup{ID: id, Role: role})
	}
	slices.SortFunc(updated, func(a, b DriveGroup) int { return strings.Compare(a.ID, b.ID) })
	s.drives[idx].Groups = updated
	s.groupMutations = append(s.groupMutations, cloneMapAny(payload))
	writeEnvelope(w, http.StatusOK, nil, nil)
}

func (s *Server) handleSystemsSnapshotLocked(w http.ResponseWriter) {
	shared := make([]map[string]any, 0, len(s.drives))
	for _, d := range s.drives {
		if d.Type != "shared" {
			continue
		}
		entry := snapshotSummaryView(d.Snapshot, true)
		entry["sharedDrive"] = map[string]any{
			"id":     d.ID,
			"name":   d.Name,
			"status": d.Status,
		}
		shared = append(shared, entry)
	}
	writeEnvelope(w, http.StatusOK, map[string]any{
		"personal": []any{},
		"shared":   shared,
	}, nil)
}

func (s *Server) handleListSharedSnapshotsLocked(w http.ResponseWriter, driveName string) {
	for _, d := range s.drives {
		if d.Type == "shared" && d.Name == driveName {
			var recs []SnapshotRecord
			if d.Snapshot != nil && d.Snapshot.Records != nil {
				recs = d.Snapshot.Records
			} else {
				recs = []SnapshotRecord{}
			}
			writeCollectionEnvelope(w, http.StatusOK, recs, 256, 0, len(recs))
			return
		}
	}
	writeEnvelope(w, http.StatusNotFound, nil, map[string]string{"code": "ErrNotFound", "msg": "shared drive not found"})
}

func (s *Server) handlePutSnapshotSettingsLocked(w http.ResponseWriter, r *http.Request, driveName string) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrReadBody", "msg": "failed to read body"})
		return
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil || payload == nil {
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrJSON", "msg": "invalid json"})
		return
	}
	if extra := outsideFlatAllowList(payload, allowedSnapshotSetting); len(extra) > 0 {
		s.recordViolationLocked("PUT /snapshot-settings/shared/%s outside allow list: %v", driveName, extra)
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrValidation", "msg": "unexpected fields: " + strings.Join(extra, ", ")})
		return
	}
	if schedRaw, ok := payload["schedule"].(map[string]any); ok {
		if extra := outsideFlatAllowList(schedRaw, allowedSnapshotSchedule); len(extra) > 0 {
			s.recordViolationLocked("PUT /snapshot-settings/shared/%s schedule outside allow list: %v", driveName, extra)
			writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrValidation", "msg": "unexpected schedule fields: " + strings.Join(extra, ", ")})
			return
		}
	}
	var req struct {
		Name         string           `json:"name"`
		Enabled      bool             `json:"enabled"`
		MaxSnapshots int              `json:"maxSnapshots"`
		Schedule     SnapshotSchedule `json:"schedule"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrJSON", "msg": "invalid snapshot setting payload"})
		return
	}
	if req.Name != driveName || !req.Enabled || req.MaxSnapshots < 1 || req.MaxSnapshots > 256 || req.Schedule.Interval < 0 || req.Schedule.Interval > 720 {
		s.recordViolationLocked("PUT /snapshot-settings/shared/%s invalid body: %+v", driveName, req)
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrValidation", "msg": "invalid snapshot settings"})
		return
	}

	idx := -1
	for i := range s.drives {
		if s.drives[i].Type == "shared" && s.drives[i].Name == driveName {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeEnvelope(w, http.StatusNotFound, nil, map[string]string{"code": "ErrNotFound", "msg": "shared drive not found"})
		return
	}

	sc := s.drives[idx].Snapshot
	if sc == nil {
		sc = &DriveSnapshotConfig{
			SettingID: fmt.Sprintf("snap-setting-%s", s.drives[idx].ID),
		}
		s.drives[idx].Snapshot = sc
	}
	if sc.SettingID == "" {
		sc.SettingID = fmt.Sprintf("snap-setting-%s", s.drives[idx].ID)
	}
	sc.Enabled = true
	sc.MaxCount = req.MaxSnapshots
	sc.Schedule = req.Schedule
	s.drives[idx].Protections.SnapshotEnabled = BoolPtr(true)

	// Faithfully simulate Drive 4.6.4 behavior: lowering maxSnapshots below the
	// existing count immediately removes the oldest UNLOCKED snapshots.
	if len(sc.Records) > req.MaxSnapshots {
		toDrop := len(sc.Records) - req.MaxSnapshots
		kept := make([]SnapshotRecord, 0, len(sc.Records))
		for _, rec := range sc.Records {
			if toDrop > 0 && !rec.Locked {
				toDrop--
				continue
			}
			kept = append(kept, rec)
		}
		sc.Records = kept
	}

	s.snapshotUpdates = append(s.snapshotUpdates, cloneMapAny(payload))
	writeEnvelope(w, http.StatusOK, nil, nil)
}

func (s *Server) handleDeleteSnapshotSettingsLocked(w http.ResponseWriter, driveName string) {
	idx := -1
	for i := range s.drives {
		if s.drives[i].Type == "shared" && s.drives[i].Name == driveName {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeEnvelope(w, http.StatusNotFound, nil, map[string]string{"code": "ErrNotFound", "msg": "shared drive not found"})
		return
	}
	// Faithfully simulate Drive 4.6.4 destructive behavior: DELETE wipes ALL
	// existing snapshots (including locked) and clears the setting.
	s.drives[idx].Snapshot = nil
	s.drives[idx].Protections.SnapshotEnabled = BoolPtr(false)
	s.snapshotDeletes = append(s.snapshotDeletes, driveName)
	writeEnvelope(w, http.StatusOK, nil, nil)
}

func (s *Server) handlePoolEncryptionAuthLocked(w http.ResponseWriter, r *http.Request, poolID string) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrReadBody", "msg": "failed to read body"})
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrJSON", "msg": "invalid json"})
		return
	}
	s.poolAuthRequests = append(s.poolAuthRequests, poolID)
	expected, ok := s.poolPasswords[poolID]
	if !ok || expected == "" || req.Password != expected {
		writeEnvelope(w, http.StatusUnauthorized, nil, map[string]string{
			"code": "ErrInvalidEncryptionPassword",
			"msg":  "invalid storage pool encryption password",
		})
		return
	}
	s.nextPoolAuthSeq++
	tok := fmt.Sprintf("enc-tok-%d", s.nextPoolAuthSeq)
	if s.poolAuthTokens == nil {
		s.poolAuthTokens = make(map[string]string)
	}
	s.poolAuthTokens[tok] = poolID
	writeEnvelope(w, http.StatusOK, map[string]string{"accessToken": tok}, nil)
}

func (s *Server) handleSharedBatchOperationLocked(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrReadBody", "msg": "failed to read body"})
		return
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil || payload == nil {
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrJSON", "msg": "invalid json"})
		return
	}
	if extra := outsideFlatAllowList(payload, allowedBatchOperation); len(extra) > 0 {
		s.recordViolationLocked("POST /systems/storage/shared/batch-operation outside allow list: %v", extra)
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrValidation", "msg": "unexpected fields: " + strings.Join(extra, ", ")})
		return
	}
	var req struct {
		Action string   `json:"action"`
		Names  []string `json:"names"`
	}
	if err := json.Unmarshal(raw, &req); err != nil || len(req.Names) == 0 {
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrValidation", "msg": "invalid batch operation"})
		return
	}
	switch req.Action {
	case "delete":
		targets := make(map[string]bool, len(req.Names))
		for _, n := range req.Names {
			targets[n] = true
		}
		matched := 0
		kept := make([]Drive, 0, len(s.drives))
		for _, d := range s.drives {
			if d.Type == "shared" && targets[d.Name] {
				if !strings.EqualFold(d.Status, "deactivated") {
					writeEnvelope(w, http.StatusInternalServerError, nil, map[string]string{
						"code": "ErrInternal",
						"msg":  "deleted shared drive db record err: shared drive is not deactivated",
					})
					return
				}
				matched++
				continue
			}
			kept = append(kept, d)
		}
		if matched != len(targets) {
			writeEnvelope(w, http.StatusNotFound, nil, map[string]string{"code": "ErrNotFound", "msg": "one or more shared drives not found"})
			return
		}
		s.drives = kept
	case "activate", "deactivate":
		status := "active"
		if req.Action == "deactivate" {
			status = "deactivated"
		}
		targets := make(map[string]bool, len(req.Names))
		for _, n := range req.Names {
			targets[n] = true
		}
		for i := range s.drives {
			if s.drives[i].Type == "shared" && targets[s.drives[i].Name] {
				s.drives[i].Status = status
			}
		}
	default:
		s.recordViolationLocked("POST /systems/storage/shared/batch-operation unknown action %q", req.Action)
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrValidation", "msg": "unknown batch action"})
		return
	}

	s.batchOps = append(s.batchOps, cloneMapAny(payload))
	writeEnvelope(w, http.StatusOK, nil, nil)
}

func writeCollectionEnvelope(w http.ResponseWriter, status int, data any, limit, offset, total int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":   "collection",
		"data":   data,
		"err":    nil,
		"limit":  limit,
		"offset": offset,
		"total":  total,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
