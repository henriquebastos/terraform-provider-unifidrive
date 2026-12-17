package testnas

import (
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strings"
)

// nfsViewLocked mirrors the real GET /services/nfs/advanced-settings payload:
// extra read-only fields are included, and noRootSquash is omitted.
func (s *Server) nfsViewLocked() map[string]any {
	conns := make([]map[string]any, 0, len(s.nfs.Connections))
	for _, c := range s.nfs.Connections {
		shares := make([]map[string]any, 0, len(c.SharedDrives))
		for _, p := range c.SharedDrives {
			shares = append(shares, map[string]any{
				"id":               p.ID,
				"name":             "n-" + p.ID,
				"permission":       p.Permission,
				"status":           "active",
				"encryptionStatus": "unencrypted",
				"errorCodes":       []string{},
			})
		}
		conns = append(conns, map[string]any{
			"client":       c.Client,
			"async":        c.Async,
			"sharedDrives": shares,
			"errorCodes":   []string{},
		})
	}
	return map[string]any{
		"connections":        conns,
		"domainName":         "localdomain",
		"maxProtocolVersion": "4.2",
		"security":           "sys",
	}
}

func (s *Server) handlePatchNFSLocked(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrReadBody", "msg": "failed to read body"})
		return
	}
	if extra, parseErr := outsideNFSAllowList(raw); parseErr != nil {
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrJSON", "msg": "invalid json"})
		return
	} else if len(extra) > 0 {
		s.recordViolationLocked("PATCH /services/nfs/advanced-settings outside allow list: %v", extra)
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrValidation", "msg": "unexpected fields: " + strings.Join(extra, ", ")})
		return
	}

	var parsed NFSSettings
	if err := json.Unmarshal(raw, &parsed); err != nil || parsed.Connections == nil {
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrJSON", "msg": "json"})
		return
	}

	isolatedByID := make(map[string]bool, len(s.drives))
	for _, d := range s.drives {
		if d.Type == "shared" && d.NFSIsolated != nil && *d.NFSIsolated {
			isolatedByID[d.ID] = true
		}
	}
	for _, conn := range parsed.Connections {
		for _, sd := range conn.SharedDrives {
			if sd.NoRootSquash && !isolatedByID[sd.ID] {
				s.recordViolationLocked("PATCH /services/nfs/advanced-settings sent noRootSquash=true on non-isolated drive %s", sd.ID)
				writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{
					"code": "ErrIsolation",
					"msg":  "noRootSquash=true on non-isolated drive " + sd.ID,
				})
				return
			}
		}
	}

	s.rawPatches = append(s.rawPatches, string(raw))
	s.patches = append(s.patches, cloneNFS(parsed))
	s.nfs = cloneNFS(parsed)
	writeEnvelope(w, http.StatusOK, nil, nil)
}

func outsideNFSAllowList(raw []byte) ([]string, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, err
	}
	var extra []string
	for k := range root {
		if !allowedNFSRoot[k] {
			extra = append(extra, k)
		}
	}
	if connsRaw, ok := root["connections"]; ok {
		var conns []map[string]json.RawMessage
		if err := json.Unmarshal(connsRaw, &conns); err == nil {
			for _, c := range conns {
				for k := range c {
					if !allowedNFSConnection[k] {
						extra = append(extra, "connections."+k)
					}
				}
				if sdRaw, ok := c["sharedDrives"]; ok {
					var sds []map[string]json.RawMessage
					if err := json.Unmarshal(sdRaw, &sds); err == nil {
						for _, p := range sds {
							for k := range p {
								if !allowedNFSSharedDrive[k] {
									extra = append(extra, "connections.sharedDrives."+k)
								}
							}
						}
					}
				}
			}
		}
	}
	sort.Strings(extra)
	return extra, nil
}
