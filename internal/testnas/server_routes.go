package testnas

import (
	"encoding/json"
	"net/http"
	"strings"
)

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if r.URL.Path == loginPath {
		s.loginAttempts++
		s.requests = append(s.requests, RecordedRequest{
			Method:   r.Method,
			Path:     r.URL.Path,
			RawQuery: r.URL.RawQuery,
			AuthMode: "none",
		})
		if fault, ok := s.lookupPathFaultLocked(r.Method, r.URL.Path); ok {
			writePathFault(w, fault)
			return
		}
		s.handleLoginLocked(w, r)
		return
	}

	authMode, ok := s.authenticateLocked(w, r)
	s.requests = append(s.requests, RecordedRequest{
		Method:        r.Method,
		Path:          r.URL.Path,
		RawQuery:      r.URL.RawQuery,
		AuthMode:      authMode,
		HasBearerAuth: strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Authorization"))), "bearer "),
	})
	if !ok {
		return
	}

	if fault, ok := s.lookupPathFaultLocked(r.Method, r.URL.Path); ok {
		writePathFault(w, fault)
		return
	}
	if s.requestHook != nil {
		if status, body, handled := s.requestHook(r.Method, r.URL.Path); handled {
			writePathFault(w, pathFault{status: status, hasBody: true, body: body})
			return
		}
	}

	switch {
	case r.URL.Path == systemPath && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(s.osSystem)
	case strings.HasPrefix(r.URL.Path, usersV2Prefix):
		s.handleUsersV2Locked(w, r, strings.TrimPrefix(r.URL.Path, usersV2Prefix))
	case strings.HasPrefix(r.URL.Path, v1Prefix):
		s.handleV1Locked(w, r, strings.TrimPrefix(r.URL.Path, v1Prefix))
	case strings.HasPrefix(r.URL.Path, v2Prefix):
		s.handleV2Locked(w, r, strings.TrimPrefix(r.URL.Path, v2Prefix))
	default:
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			s.otherWrites = append(s.otherWrites, r.Method+" "+r.URL.Path)
		}
		writeEnvelope(w, http.StatusNotFound, nil, map[string]string{
			"code": "ErrNotFound",
			"msg":  "route not found",
		})
	}
}

func (s *Server) handleV1Locked(w http.ResponseWriter, r *http.Request, path string) {
	switch {
	case path == "/drives" && r.Method == http.MethodGet:
		if r.URL.Query().Get("includeNFSIsolated") != "true" {
			s.recordViolationLocked("GET /drives missing includeNFSIsolated=true: isolated drives would be invisible")
		}
		// Real NAS returns {"drives":[...]} without the {err,type,data} envelope.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"drives": s.driveListViewLocked(hasExpandToken(r.URL.Query().Get("expand"), "groups")),
		})

	case path == "/blacklist" && r.Method == http.MethodGet:
		writeEnvelope(w, http.StatusOK, s.blacklist, nil)

	case path == "/shared" && r.Method == http.MethodGet:
		s.handleListSharedDrivesLocked(w)

	case path == "/systems/info" && r.Method == http.MethodGet:
		writeEnvelope(w, http.StatusOK, s.driveSystemInfo, nil)

	case path == "/systems/snapshot" && r.Method == http.MethodGet:
		s.handleSystemsSnapshotLocked(w)

	case strings.HasPrefix(path, "/snapshots/shared/") && r.Method == http.MethodGet:
		s.handleListSharedSnapshotsLocked(w, strings.TrimPrefix(path, "/snapshots/shared/"))

	case strings.HasPrefix(path, "/snapshot-settings/shared/") && r.Method == http.MethodPut:
		s.handlePutSnapshotSettingsLocked(w, r, strings.TrimPrefix(path, "/snapshot-settings/shared/"))

	case strings.HasPrefix(path, "/snapshot-settings/shared/") && r.Method == http.MethodDelete:
		s.handleDeleteSnapshotSettingsLocked(w, strings.TrimPrefix(path, "/snapshot-settings/shared/"))

	case path == "/services/smb/settings" && r.Method == http.MethodGet:
		writeEnvelope(w, http.StatusOK, map[string]any{"enable": s.services.SMBEnabled}, nil)

	case path == "/services/smb/advanced-settings" && r.Method == http.MethodGet:
		writeEnvelope(w, http.StatusOK, map[string]any{
			"personalDriveRecycleEnabled": s.services.SMBPersonalRecycleEnabled,
			"personalDriveRecycleStatus":  s.services.SMBPersonalRecycleStatus,
		}, nil)

	case path == "/services/time-machine/settings" && r.Method == http.MethodGet:
		writeEnvelope(w, http.StatusOK, map[string]any{"enable": s.services.TimeMachineEnabled}, nil)

	case path == "/services/nfs/settings" && r.Method == http.MethodGet:
		writeEnvelope(w, http.StatusOK, map[string]any{"enable": s.services.NFSEnabled}, nil)

	case path == "/services/nfs/advanced-settings" && r.Method == http.MethodGet:
		writeEnvelope(w, http.StatusOK, s.nfsViewLocked(), nil)

	case path == "/services/nfs/advanced-settings" && r.Method == http.MethodPatch:
		s.handlePatchNFSLocked(w, r)

	case path == "/file-sharing/info" && r.Method == http.MethodGet:
		writeJSON(w, map[string]any{"enabled": s.services.FileSharingInfoEnabled})

	case path == "/file-sharing/settings" && r.Method == http.MethodGet:
		writeJSON(w, map[string]any{
			"enabled":                           s.services.FileSharingEnabled,
			"nonAdminPersonalDriveGuestUploads": s.services.FileSharingNonAdminGuestUploads,
		})

	case path == "/file-sharing/links" && r.Method == http.MethodGet:
		links := s.services.FileSharingLinks
		if links == nil {
			links = []FileSharingLink{}
		}
		writeCollectionEnvelope(w, links, 0, len(links))

	case path == "/groups" && r.Method == http.MethodGet:
		groups := s.driveGroups
		if groups == nil {
			groups = []DriveGroupInventory{}
		}
		writeCollectionEnvelope(w, groups, 0, len(groups))

	case strings.HasPrefix(path, "/encryption/storage/pools/") && strings.HasSuffix(path, "/auth") && r.Method == http.MethodPost:
		poolID := strings.TrimSuffix(strings.TrimPrefix(path, "/encryption/storage/pools/"), "/auth")
		s.handlePoolEncryptionAuthLocked(w, r, poolID)

	case path == "/systems/storage/shared/batch-operation" && r.Method == http.MethodPost:
		s.handleSharedBatchOperationLocked(w, r)

	case path == "/shared" && r.Method == http.MethodPost:
		s.handleCreateSharedDriveLocked(w, r)

	case strings.HasPrefix(path, "/shared/") && r.Method == http.MethodPatch:
		s.handleUpdateSharedDriveLocked(w, r, path)

	default:
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			s.otherWrites = append(s.otherWrites, r.Method+" "+path)
		}
		writeEnvelope(w, http.StatusNotFound, nil, map[string]string{
			"code": "ErrNotFound",
			"msg":  "route not found",
		})
	}
}

func (s *Server) handleV2Locked(w http.ResponseWriter, r *http.Request, path string) {
	switch {
	case path == "/systems/device-info" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(s.deviceInfo)

	case path == "/storage" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(s.storage)

	case path == "/drives" && r.Method == http.MethodGet:
		writeJSON(w, map[string]any{
			"drives": s.driveListViewLocked(hasExpandToken(r.URL.Query().Get("expand"), "groups")),
		})

	case strings.HasPrefix(path, "/drives/") && strings.HasSuffix(path, "/members") && r.Method == http.MethodPost:
		driveID := strings.TrimSuffix(strings.TrimPrefix(path, "/drives/"), "/members")
		s.handleV2DriveMembersLocked(w, r, driveID)

	case strings.HasPrefix(path, "/drives/") && strings.HasSuffix(path, "/group-permissions") && r.Method == http.MethodPost:
		driveID := strings.TrimSuffix(strings.TrimPrefix(path, "/drives/"), "/group-permissions")
		s.handleV2DriveGroupPermissionsLocked(w, r, driveID)

	case strings.HasPrefix(path, "/drives/") && !strings.Contains(strings.TrimPrefix(path, "/drives/"), "/") && r.Method == http.MethodGet:
		s.handleV2DriveByIDLocked(w, strings.TrimPrefix(path, "/drives/"))

	case path == "/acl/settings" && r.Method == http.MethodGet:
		writeJSON(w, map[string]any{
			"defaultOn": s.services.ACLDefaultOn,
			"enable":    s.services.ACLEnabled,
		})

	default:
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			s.otherWrites = append(s.otherWrites, r.Method+" "+r.URL.Path)
		}
		writeEnvelope(w, http.StatusNotFound, nil, map[string]string{
			"code": "ErrNotFound",
			"msg":  "route not found",
		})
	}
}

func (s *Server) handleUsersV2Locked(w http.ResponseWriter, r *http.Request, path string) {
	switch {
	case path == "/users" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code":        1,
			"codeS":       "SUCCESS",
			"msg":         "success",
			"data":        s.users,
			"num":         len(s.users),
			"page":        1,
			"total":       len(s.users),
			"show_source": false,
			"update_time": int64(1700000000),
		})

	case path == "/user_groups" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code":  1,
			"codeS": "SUCCESS",
			"msg":   "success",
			"data":  s.groups,
		})

	default:
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			s.otherWrites = append(s.otherWrites, r.Method+" "+r.URL.Path)
		}
		writeEnvelope(w, http.StatusNotFound, nil, map[string]string{
			"code": "ErrNotFound",
			"msg":  "route not found",
		})
	}
}
