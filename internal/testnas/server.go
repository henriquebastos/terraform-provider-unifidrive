package testnas

import (
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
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
