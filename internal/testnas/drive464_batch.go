package testnas

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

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
