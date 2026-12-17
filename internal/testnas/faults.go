package testnas

import (
	"fmt"
	"net/http"
	"strings"
)

type pathFaultKey struct {
	method string // "" matches any method; otherwise uppercase HTTP method (e.g. "GET")
	path   string
}

type pathFault struct {
	status  int
	hasBody bool
	body    string
}

// ExpireSession forces the next session-authenticated request to fail with
// HTTP 401 so clients must re-authenticate.
func (s *Server) ExpireSession() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireNextSession = true
}

// FailLoginWithMFA forces POST /api/auth/login to return HTTP 499 (UniFi OS
// MFA required response) until ClearFaults is called.
func (s *Server) FailLoginWithMFA() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failLoginWithMFA = true
}

// FailLoginWithRateLimit forces POST /api/auth/login to return HTTP 429 until
// ClearFaults is called.
func (s *Server) FailLoginWithRateLimit() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failLoginWithRateLimit = true
}

// DropDrive removes the drive with the given ID from the server state.
// It returns true if a matching drive was found and removed.
func (s *Server) DropDrive(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, d := range s.drives {
		if d.ID == id {
			s.drives = append(s.drives[:i], s.drives[i+1:]...)
			return true
		}
	}
	return false
}

// ReplaceDriveID replaces oldID with newID on a drive in-place, simulating a
// drive that was deleted and recreated with the same name under a new ID.
// It returns true if oldID was found.
func (s *Server) ReplaceDriveID(oldID, newID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.drives {
		if s.drives[i].ID == oldID {
			s.drives[i].ID = newID
			if newID != "" {
				if s.usedDriveIDs == nil {
					s.usedDriveIDs = make(map[string]bool)
				}
				s.usedDriveIDs[newID] = true
			}
			return true
		}
	}
	return false
}

// MutateDrive calls fn with a pointer to the drive matching id while holding
// the server state lock. It returns true if id was found.
func (s *Server) MutateDrive(id string, fn func(*Drive)) bool {
	if fn == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.drives {
		if s.drives[i].ID == id {
			fn(&s.drives[i])
			return true
		}
	}
	return false
}

// MutateNFS calls fn with a pointer to the server's NFS settings while holding
// the server state lock.
func (s *Server) MutateNFS(fn func(*NFSSettings)) {
	if fn == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.nfs)
}

// FailNextCreateAfterWrite arms a one-shot fault on the next POST /shared: the
// server creates the drive in its state first, then fails the HTTP response.
//
// If status > 0 (for example, http.StatusBadGateway), the server responds with
// that HTTP status code. If status <= 0, the server abruptly closes the TCP
// connection to simulate a network reset / EOF after write.
func (s *Server) FailNextCreateAfterWrite(status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failNextCreateArmed = true
	s.failNextCreateStatus = status
}

// InjectRawBody overrides responses for any HTTP method on path with the given
// HTTP status and raw body string (useful for simulating ContractDrift,
// malformed JSON, or arbitrary candidate endpoint fixtures).
//
// If path does not start with "/proxy/" or "/api/", it is matched against both
// the exact path and "/proxy/drive/api/v1" + path. If status <= 0, HTTP 200 is
// used.
func (s *Server) InjectRawBody(path string, status int, body string) {
	s.InjectMethodRawBody("", path, status, body)
}

// InjectMethodRawBody overrides responses only for requests matching method
// (case-insensitive; empty matches any method) and path.
func (s *Server) InjectMethodRawBody(method, path string, status int, body string) {
	if status <= 0 {
		status = http.StatusOK
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pathFaults[pathFaultKey{
		method: strings.ToUpper(strings.TrimSpace(method)),
		path:   normalizeFaultPath(path),
	}] = pathFault{
		status:  status,
		hasBody: true,
		body:    body,
	}
}

// InjectStatus overrides responses for any HTTP method on path with the given
// HTTP status code. For status >= 400, a minimal JSON error envelope is
// returned.
func (s *Server) InjectStatus(path string, status int) {
	s.InjectMethodStatus("", path, status)
}

// InjectMethodStatus overrides responses only for requests matching method
// (case-insensitive; empty matches any method) and path with status.
func (s *Server) InjectMethodStatus(method, path string, status int) {
	if status <= 0 {
		status = http.StatusInternalServerError
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pathFaults[pathFaultKey{
		method: strings.ToUpper(strings.TrimSpace(method)),
		path:   normalizeFaultPath(path),
	}] = pathFault{
		status:  status,
		hasBody: false,
	}
}

// ClearPathFault removes any method-wildcard injected fault for path.
func (s *Server) ClearPathFault(path string) {
	s.ClearMethodPathFault("", path)
}

// ClearMethodPathFault removes an injected fault for the given method and path.
func (s *Server) ClearMethodPathFault(method, path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.pathFaults, pathFaultKey{
		method: strings.ToUpper(strings.TrimSpace(method)),
		path:   normalizeFaultPath(path),
	})
}

// SetHook registers a dynamic request interceptor evaluated after
// authentication and static path faults (pass nil to clear).
func (s *Server) SetHook(fn func(method, reqPath string) (int, string, bool)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requestHook = fn
}

// ClearFaults clears all injected path faults, session expiry, login MFA/rate
// limit faults, and pending post-write create failures.
func (s *Server) ClearFaults() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireNextSession = false
	s.failLoginWithMFA = false
	s.failLoginWithRateLimit = false
	s.failNextCreateArmed = false
	s.failNextCreateStatus = 0
	s.requestHook = nil
	clear(s.pathFaults)
}

// SetPassword updates the password accepted by POST /api/auth/login.
func (s *Server) SetPassword(password string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.password = password
}

// SetAPIKey updates the X-API-KEY accepted by v2 routes.
func (s *Server) SetAPIKey(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apiKey = key
}

// SetAPIKeyV1Drives500 toggles whether X-API-KEY requests to
// /proxy/drive/api/v1/drives return HTTP 500 instead of HTTP 403, mirroring
// observed real UNAS behavior on Drive v1 routes.
func (s *Server) SetAPIKeyV1Drives500(enabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apiKeyV1Drives500 = enabled
}

// SetStrictValidation enables or disables strict allow-list and protocol
// assertions (which call t.Errorf when a testing.TB was supplied).
func (s *Server) SetStrictValidation(enabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.strictValidation = enabled
}

// SetDrives replaces the server's drive inventory with a defensive copy.
func (s *Server) SetDrives(drives []Drive) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drives = cloneDrives(drives)
	s.recordUsedDriveIDsLocked(s.drives)
}

// SetNFS replaces the server's NFS configuration with a defensive copy.
func (s *Server) SetNFS(nfs NFSSettings) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nfs = cloneNFS(nfs)
}

// SetServices replaces the server's global services state with a defensive copy.
func (s *Server) SetServices(svc ServicesState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.services = cloneServicesState(svc)
}

// MutateServices calls fn with a pointer to the server's global services state
// while holding the server state lock.
func (s *Server) MutateServices(fn func(*ServicesState)) {
	if fn == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.services)
}

// SetPoolEncryptionPassword configures the password accepted by
// POST /v1/encryption/storage/pools/:poolId/auth for poolID.
func (s *Server) SetPoolEncryptionPassword(poolID, password string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.poolPasswords == nil {
		s.poolPasswords = make(map[string]string)
	}
	s.poolPasswords[poolID] = password
}

func normalizeFaultPath(path string) string {
	path = strings.TrimSpace(path)
	if idx := strings.IndexByte(path, '?'); idx >= 0 {
		path = path[:idx]
	}
	if path != "" && !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return path
}

func (s *Server) lookupPathFaultLocked(method, reqPath string) (pathFault, bool) {
	m := strings.ToUpper(method)
	if fault, ok := s.pathFaults[pathFaultKey{method: m, path: reqPath}]; ok {
		return fault, true
	}
	if trimmed, ok := strings.CutPrefix(reqPath, v1Prefix); ok {
		if fault, ok := s.pathFaults[pathFaultKey{method: m, path: trimmed}]; ok {
			return fault, true
		}
	}
	if fault, ok := s.pathFaults[pathFaultKey{method: "", path: reqPath}]; ok {
		return fault, true
	}
	if trimmed, ok := strings.CutPrefix(reqPath, v1Prefix); ok {
		if fault, ok := s.pathFaults[pathFaultKey{method: "", path: trimmed}]; ok {
			return fault, true
		}
	}
	return pathFault{}, false
}

func writePathFault(w http.ResponseWriter, fault pathFault) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(fault.status)
	if fault.hasBody {
		_, _ = w.Write([]byte(fault.body))
		return
	}
	if fault.status >= http.StatusBadRequest {
		msg := http.StatusText(fault.status)
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", fault.status)
		}
		_, _ = fmt.Fprintf(w, `{"type":"single","data":null,"err":{"code":"INJECTED_%d","msg":%q}}`, fault.status, msg)
	}
}
