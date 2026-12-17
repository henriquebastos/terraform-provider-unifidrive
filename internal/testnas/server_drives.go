package testnas

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
)

func (s *Server) handleCreateSharedDriveLocked(w http.ResponseWriter, r *http.Request) {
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
	if extra := outsideFlatAllowList(payload, allowedCreateSharedDrive); len(extra) > 0 {
		s.recordViolationLocked("POST /shared outside allow list: %v", extra)
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrValidation", "msg": "unexpected fields: " + strings.Join(extra, ", ")})
		return
	}

	name, _ := payload["name"].(string)
	if name == "" {
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrValidation", "msg": "missing name"})
		return
	}
	// Preserve upstream test sentinel for unwrapped HTTP 400 error body coverage.
	if name == "reject_400" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"message":"invalid shared drive name"}`)
		return
	}

	pool, _ := payload["storagePoolId"].(string)
	dataSync, _ := payload["dataSync"].(string)
	recordSize, _ := payload["recordSize"].(string)
	compression, _ := payload["compressionLevel"].(string)
	dedup, _ := payload["deduplication"].(string)
	security, _ := payload["security"].(string)
	if security == "" {
		security = "none"
	}
	sambaRecycle, _ := payload["sambaRecycleEnabled"].(bool)
	var quota int64
	if q, ok := payload["quota"].(float64); ok {
		quota = int64(q)
	}

	var parsedReq struct {
		Members []DriveMember `json:"members"`
		Groups  []DriveGroup  `json:"groups"`
	}
	if err := json.Unmarshal(raw, &parsedReq); err != nil {
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrValidation", "msg": "invalid members or groups"})
		return
	}
	for _, m := range parsedReq.Members {
		if strings.TrimSpace(m.ID) == "" || !validDriveRoles[m.Role] {
			s.recordViolationLocked("POST /shared invalid member %+v", m)
			writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrValidation", "msg": "invalid member"})
			return
		}
	}
	for _, g := range parsedReq.Groups {
		if strings.TrimSpace(g.ID) == "" || !validDriveRoles[g.Role] {
			s.recordViolationLocked("POST /shared invalid group %+v", g)
			writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrValidation", "msg": "invalid group"})
			return
		}
	}

	encStatus := "unencrypted"
	if security == "encryption" {
		authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
		tok, ok := strings.CutPrefix(authHdr, "Bearer ")
		if !ok || tok == "" || s.poolAuthTokens[tok] != pool {
			writeEnvelope(w, http.StatusUnauthorized, nil, map[string]string{
				"code": "ErrEncryptionAuthRequired",
				"msg":  "valid storage pool encryption Bearer token required",
			})
			return
		}
		encStatus = "encrypted"
	}

	s.creates = append(s.creates, cloneMapAny(payload))
	s.createdNames = append(s.createdNames, name)
	driveID := s.allocateDriveIDLocked()
	s.drives = append(s.drives, Drive{
		ID:                  driveID,
		Name:                name,
		Type:                "shared",
		Status:              "active",
		Quota:               quota,
		Usage:               65536,
		NFSIsolated:         BoolPtr(false),
		StoragePoolID:       pool,
		DataSync:            dataSync,
		RecordSize:          recordSize,
		CompressionLevel:    compression,
		Deduplication:       dedup,
		Protections:         Protections{EncryptionStatus: encStatus},
		Members:             slices.Clone(parsedReq.Members),
		Groups:              slices.Clone(parsedReq.Groups),
		MemberCount:         len(parsedReq.Members),
		SambaRecycleEnabled: BoolPtr(sambaRecycle),
		Security:            security,
		ACL:                 &DriveACLInfo{State: "rbac", Status: "idle"},
	})

	if s.failNextCreateArmed {
		status := s.failNextCreateStatus
		s.failNextCreateArmed = false
		s.failNextCreateStatus = 0
		if status <= 0 {
			rc := http.NewResponseController(w)
			if conn, _, hijackErr := rc.Hijack(); hijackErr == nil {
				_ = conn.Close()
				return
			}
			status = http.StatusBadGateway
		}
		writeRawError(w, status, "POST_WRITE_FAILURE", "simulated ambiguous post-write failure")
		return
	}

	writeEnvelope(w, http.StatusOK, nil, nil)
}

func (s *Server) allocateDriveIDLocked() string {
	if s.usedDriveIDs == nil {
		s.usedDriveIDs = make(map[string]bool)
	}
	for {
		s.nextDriveSeq++
		candidate := fmt.Sprintf("d-new-%d", s.nextDriveSeq)
		if !s.usedDriveIDs[candidate] && !s.hasDriveIDLocked(candidate) {
			s.usedDriveIDs[candidate] = true
			return candidate
		}
	}
}

func (s *Server) recordUsedDriveIDsLocked(drives []Drive) {
	if s.usedDriveIDs == nil {
		s.usedDriveIDs = make(map[string]bool)
	}
	for _, d := range drives {
		if d.ID != "" {
			s.usedDriveIDs[d.ID] = true
		}
	}
}

func (s *Server) hasDriveIDLocked(id string) bool {
	for _, d := range s.drives {
		if d.ID == id {
			return true
		}
	}
	return false
}

func (s *Server) handleUpdateSharedDriveLocked(w http.ResponseWriter, r *http.Request, path string) {
	// net/http has already percent-decoded r.URL.Path exactly once; do not call
	// url.PathUnescape again or literal "%20" in a drive name would be decoded twice.
	oldName := strings.TrimPrefix(path, "/shared/")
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
	extra := outsideFlatAllowList(payload, allowedUpdateSharedDrive)
	if len(extra) > 0 || len(payload) == 0 {
		s.recordViolationLocked("PATCH /shared unexpected body: %v", payload)
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrValidation", "msg": "invalid update body"})
		return
	}
	if rawName, hasName := payload["name"]; hasName {
		if sName, ok := rawName.(string); !ok || sName == "" {
			s.recordViolationLocked("PATCH /shared invalid name: %v", rawName)
			writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrValidation", "msg": "invalid name"})
			return
		}
	}

	for i := range s.drives {
		if s.drives[i].Name == oldName && s.drives[i].Type == "shared" {
			if newName, ok := payload["name"].(string); ok && newName != "" {
				s.drives[i].Name = newName
				s.renames = append(s.renames, oldName+"->"+newName)
			}
			if q, ok := payload["quota"].(float64); ok {
				s.drives[i].Quota = int64(q)
			}
			if rb, ok := payload["sambaRecycleEnabled"].(bool); ok {
				s.drives[i].SambaRecycleEnabled = BoolPtr(rb)
			}
			s.drivePatches = append(s.drivePatches, cloneMapAny(payload))
			writeEnvelope(w, http.StatusOK, nil, nil)
			return
		}
	}
	writeEnvelope(w, http.StatusNotFound, nil, map[string]string{
		"code": "ErrNotFound",
		"msg":  "shared drive not found",
	})
}
