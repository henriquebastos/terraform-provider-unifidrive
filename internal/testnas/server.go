package testnas

import (
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
)

const (
	loginPath     = "/api/auth/login"
	systemPath    = "/api/system"
	v1Prefix      = "/proxy/drive/api/v1"
	v2Prefix      = "/proxy/drive/api/v2"
	usersV2Prefix = "/proxy/users/api/v2"
)

// Allow-lists enforced on write endpoints to catch client protocol bugs early.
var (
	allowedNFSRoot = map[string]bool{
		"connections": true,
	}
	allowedNFSConnection = map[string]bool{
		"client":       true,
		"async":        true,
		"sharedDrives": true,
	}
	allowedNFSSharedDrive = map[string]bool{
		"id":           true,
		"permission":   true,
		"noRootSquash": true,
	}
	allowedCreateSharedDrive = map[string]bool{
		"name":                true,
		"storagePoolId":       true,
		"quota":               true,
		"members":             true,
		"groups":              true,
		"security":            true,
		"dataSync":            true,
		"recordSize":          true,
		"compressionLevel":    true,
		"deduplication":       true,
		"sambaRecycleEnabled": true,
		"isDuplicate":         true,
	}
)

// Option configures a testnas Server on creation.
type Option func(*Server)

// WithCredentials overrides the default session username and password.
func WithCredentials(username, password string) Option {
	return func(s *Server) {
		s.username = username
		s.password = password
	}
}

// WithAPIKey overrides the default X-API-KEY accepted on v2 routes.
func WithAPIKey(apiKey string) Option {
	return func(s *Server) {
		s.apiKey = apiKey
	}
}

// WithAPIKeyV1Drives500 makes X-API-KEY requests to /proxy/drive/api/v1/drives
// return HTTP 500 instead of HTTP 403, mirroring observed real UNAS behavior.
func WithAPIKeyV1Drives500(enabled bool) Option {
	return func(s *Server) {
		s.apiKeyV1Drives500 = enabled
	}
}

// WithDrives replaces the initial drive inventory.
func WithDrives(drives []Drive) Option {
	return func(s *Server) {
		s.drives = cloneDrives(drives)
	}
}

// WithNFS replaces the initial NFS configuration.
func WithNFS(nfs NFSSettings) Option {
	return func(s *Server) {
		s.nfs = cloneNFS(nfs)
	}
}

// WithDeviceInfo overrides the simulated GET /v2/systems/device-info payload.
func WithDeviceInfo(info DeviceInfo) Option {
	return func(s *Server) {
		s.deviceInfo = cloneDeviceInfo(info)
	}
}

// WithOSSystemInfo overrides the simulated GET /api/system payload.
func WithOSSystemInfo(info OSSystemInfo) Option {
	return func(s *Server) {
		s.osSystem = info
	}
}

// WithStorageOverview overrides the simulated GET /v2/storage payload.
func WithStorageOverview(storage StorageOverview) Option {
	return func(s *Server) {
		s.storage = cloneStorageOverview(storage)
	}
}

// WithUsers overrides the simulated GET /proxy/users/api/v2/users inventory.
func WithUsers(users []IdentityUser) Option {
	return func(s *Server) {
		s.users = cloneUsers(users)
	}
}

// WithGroups overrides the simulated GET /proxy/users/api/v2/user_groups inventory.
func WithGroups(groups []IdentityGroup) Option {
	return func(s *Server) {
		s.groups = cloneGroups(groups)
	}
}

// WithBlacklist overrides the simulated GET /proxy/drive/api/v1/blacklist entries.
func WithBlacklist(names []string) Option {
	return func(s *Server) {
		s.blacklist = slices.Clone(names)
	}
}

// WithStrictValidation controls whether allow-list / protocol violations call
// t.Errorf on the testing.TB provided to New (default true).
func WithStrictValidation(enabled bool) Option {
	return func(s *Server) {
		s.strictValidation = enabled
	}
}

// Server is a stateful HTTPS UniFi Drive simulator backed by httptest.Server.
type Server struct {
	t         testing.TB
	srv       *httptest.Server
	caPEM     []byte
	closeOnce sync.Once

	mu                sync.Mutex
	strictValidation  bool
	username          string
	password          string
	apiKey            string
	apiKeyV1Drives500 bool

	drives          []Drive
	nfs             NFSSettings
	deviceInfo      DeviceInfo
	driveSystemInfo DriveSystemInfo
	osSystem        OSSystemInfo
	storage         StorageOverview
	users           []IdentityUser
	groups          []IdentityGroup
	driveGroups     []DriveGroupInventory
	services        ServicesState
	blacklist       []string
	poolPasswords   map[string]string
	poolAuthTokens  map[string]string
	nextPoolAuthSeq int

	token         int
	session       string
	loginAttempts int
	logins        int
	nextDriveSeq  int
	usedDriveIDs  map[string]bool

	patches          []NFSSettings
	rawPatches       []string
	renames          []string
	drivePatches     []map[string]any
	creates          []map[string]any
	createdNames     []string
	memberMutations  []map[string]any
	groupMutations   []map[string]any
	snapshotUpdates  []map[string]any
	snapshotDeletes  []string
	batchOps         []map[string]any
	poolAuthRequests []string
	otherWrites      []string
	violations       []string
	requests         []RecordedRequest

	expireNextSession      bool
	failLoginWithMFA       bool
	failLoginWithRateLimit bool
	failNextCreateArmed    bool
	failNextCreateStatus   int
	pathFaults             map[pathFaultKey]pathFault
	requestHook            func(method, reqPath string) (int, string, bool)
}

// New starts a stateful TLS testnas Server. If t is non-nil, Close is
// automatically registered with t.Cleanup.
func New(t testing.TB, opts ...Option) *Server {
	s := &Server{
		t:                t,
		strictValidation: true,
		username:         DefaultUsername,
		password:         DefaultPassword,
		apiKey:           DefaultAPIKey,
		drives:           DefaultDrives(),
		nfs:              DefaultNFSSettings(),
		deviceInfo:       DefaultDeviceInfo(),
		driveSystemInfo:  DefaultDriveSystemInfo(),
		osSystem:         DefaultOSSystemInfo(),
		storage:          DefaultStorageOverview(),
		users:            DefaultUsers(),
		groups:           DefaultGroups(),
		driveGroups:      DefaultDriveGroups(),
		services:         DefaultServicesState(),
		blacklist:        DefaultBlacklist(),
		poolPasswords:    map[string]string{"pool-1": DefaultPoolEncryptionPassword},
		poolAuthTokens:   make(map[string]string),
		usedDriveIDs:     make(map[string]bool),
		pathFaults:       make(map[pathFaultKey]pathFault),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	s.recordUsedDriveIDsLocked(s.drives)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(s.serve))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	s.srv = srv

	if cert := srv.Certificate(); cert != nil {
		s.caPEM = pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: cert.Raw,
		})
	}
	if t != nil {
		t.Cleanup(s.Close)
	}
	return s
}

// URL returns the base HTTPS URL of the mock server.
func (s *Server) URL() string {
	return s.srv.URL
}

// CAPEM returns a copy of the PEM-encoded certificate that verifies the
// server's TLS certificate without InsecureSkipVerify.
func (s *Server) CAPEM() []byte {
	return slices.Clone(s.caPEM)
}

// Close shuts down the underlying httptest.Server. It is safe to call multiple times.
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		if s.srv != nil {
			s.srv.Close()
		}
	})
}

// LoginCount returns the number of successful POST /api/auth/login calls.
func (s *Server) LoginCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.logins
}

// LoginAttempts returns the total number of POST /api/auth/login calls (success or failure).
func (s *Server) LoginAttempts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loginAttempts
}

// Drives returns a deep copy of the server's current drive inventory.
func (s *Server) Drives() []Drive {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneDrives(s.drives)
}

// NFS returns a deep copy of the server's current NFS settings.
func (s *Server) NFS() NFSSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneNFS(s.nfs)
}

// Patches returns deep copies of all accepted PATCH /services/nfs/advanced-settings payloads.
func (s *Server) Patches() []NFSSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]NFSSettings, len(s.patches))
	for i, p := range s.patches {
		out[i] = cloneNFS(p)
	}
	return out
}

// RawPatches returns copies of raw JSON bodies accepted by PATCH /services/nfs/advanced-settings.
func (s *Server) RawPatches() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.rawPatches)
}

// Renames returns copies of accepted rename transitions ("old->new").
func (s *Server) Renames() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.renames)
}

// Creates returns deep copies of accepted POST /shared JSON objects.
func (s *Server) Creates() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneCreatePayloads(s.creates)
}

// CreatedNames returns the names of shared drives created via POST /shared.
func (s *Server) CreatedNames() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.createdNames)
}

// OtherWrites returns recorded unexpected non-GET requests ("METHOD /path").
func (s *Server) OtherWrites() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.otherWrites)
}

// Violations returns protocol or allow-list violations observed by the server.
func (s *Server) Violations() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.violations)
}

// Requests returns a copy of all HTTP requests handled by the server.
func (s *Server) Requests() []RecordedRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.requests)
}

func (s *Server) csrfLocked() string {
	return fmt.Sprintf("csrf-%d", s.token)
}

func (s *Server) recordViolationLocked(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	s.violations = append(s.violations, msg)
	if s.strictValidation && s.t != nil {
		s.t.Errorf("testnas protocol violation: %s", msg)
	}
}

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

func (s *Server) handleLoginLocked(w http.ResponseWriter, r *http.Request) {
	if s.failLoginWithMFA {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(499)
		_, _ = io.WriteString(w, `{"code":"MFA_REQUIRED","message":"MFA required"}`)
		return
	}
	if s.failLoginWithRateLimit {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"code":"RATE_LIMITED","message":"Too many login attempts"}`)
		return
	}
	var creds map[string]any
	_ = json.NewDecoder(r.Body).Decode(&creds)
	user, _ := creds["username"].(string)
	pass, _ := creds["password"].(string)
	if r.Method != http.MethodPost || user != s.username || pass != s.password {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"code":"AUTHENTICATION_FAILED_INVALID_CREDENTIALS"}`)
		return
	}

	s.logins++
	s.token++
	s.session = "session-" + s.csrfLocked()
	http.SetCookie(w, &http.Cookie{
		Name:     "TOKEN",
		Value:    s.session,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-CSRF-Token", s.csrfLocked())
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"username": s.username})
}

func (s *Server) authenticateLocked(w http.ResponseWriter, r *http.Request) (string, bool) {
	cookie, _ := r.Cookie("TOKEN")
	if cookie != nil {
		if s.expireNextSession {
			s.expireNextSession = false
			writeRawError(w, http.StatusUnauthorized, "UNAUTHORIZED", "session expired")
			return "session", false
		}
		if s.session != "" && cookie.Value == s.session {
			if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
				if r.Header.Get("X-CSRF-Token") != s.csrfLocked() {
					writeEnvelope(w, http.StatusForbidden, nil, map[string]string{
						"code": "ErrCSRF",
						"msg":  "CSRF",
					})
					return "session", false
				}
			}
			// A real NAS rotates the CSRF token on every authenticated response.
			s.token++
			w.Header().Set("X-Updated-Csrf-Token", s.csrfLocked())
			return "session", true
		}
		if r.Header.Get("X-API-KEY") == "" {
			writeRawError(w, http.StatusUnauthorized, "UNAUTHORIZED", "invalid session")
			return "session", false
		}
	}

	if apiKey := r.Header.Get("X-API-KEY"); apiKey != "" {
		if s.apiKey == "" || apiKey != s.apiKey {
			writeRawError(w, http.StatusUnauthorized, "UNAUTHORIZED", "invalid api key")
			return "api_key", false
		}
		if r.Method == http.MethodGet && r.URL.Path == v1Prefix+"/blacklist" {
			return "api_key", true
		}
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, usersV2Prefix+"/") {
			return "api_key", true
		}
		if r.Method == http.MethodGet && r.URL.Path == systemPath {
			return "api_key", true
		}
		if strings.HasPrefix(r.URL.Path, v1Prefix) {
			if s.apiKeyV1Drives500 && r.URL.Path == v1Prefix+"/drives" {
				writeRawError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "internal server error")
				return "api_key", false
			}
			writeRawError(w, http.StatusForbidden, "FORBIDDEN", "invalid auth user ID")
			return "api_key", false
		}
		if r.Method == http.MethodGet && (r.URL.Path == v2Prefix+"/systems/device-info" || r.URL.Path == v2Prefix+"/storage") {
			return "api_key", true
		}
		if _, ok := s.lookupPathFaultLocked(r.Method, r.URL.Path); ok {
			return "api_key", true
		}
		writeRawError(w, http.StatusForbidden, "FORBIDDEN", "invalid auth user ID")
		return "api_key", false
	}

	if s.expireNextSession {
		s.expireNextSession = false
	}
	writeRawError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
	return "none", false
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
		writeJSON(w, http.StatusOK, map[string]any{"enabled": s.services.FileSharingInfoEnabled})

	case path == "/file-sharing/settings" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"enabled":                           s.services.FileSharingEnabled,
			"nonAdminPersonalDriveGuestUploads": s.services.FileSharingNonAdminGuestUploads,
		})

	case path == "/file-sharing/links" && r.Method == http.MethodGet:
		links := s.services.FileSharingLinks
		if links == nil {
			links = []FileSharingLink{}
		}
		writeCollectionEnvelope(w, http.StatusOK, links, 0, 0, len(links))

	case path == "/groups" && r.Method == http.MethodGet:
		groups := s.driveGroups
		if groups == nil {
			groups = []DriveGroupInventory{}
		}
		writeCollectionEnvelope(w, http.StatusOK, groups, 0, 0, len(groups))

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
		writeJSON(w, http.StatusOK, map[string]any{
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
		writeJSON(w, http.StatusOK, map[string]any{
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

func outsideFlatAllowList(payload map[string]any, allowed map[string]bool) []string {
	var extra []string
	for k := range payload {
		if !allowed[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	return extra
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

func writeEnvelope(w http.ResponseWriter, status int, data any, apiErr map[string]string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	env := map[string]any{
		"type": "single",
		"data": data,
		"err":  nil,
	}
	if apiErr != nil {
		env["err"] = apiErr
	}
	_ = json.NewEncoder(w).Encode(env)
}

func writeRawError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"err": map[string]string{
			"code": code,
			"msg":  msg,
		},
	})
}
