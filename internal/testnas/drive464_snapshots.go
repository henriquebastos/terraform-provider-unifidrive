package testnas

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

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
			writeCollectionEnvelope(w, recs, 256, len(recs))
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
