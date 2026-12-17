package testnas

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
)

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
