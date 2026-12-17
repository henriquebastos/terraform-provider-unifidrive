package testnas

import (
	"encoding/json"
	"net/http"
	"strings"
)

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
	writeCollectionEnvelope(w, items, 0, len(items))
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
