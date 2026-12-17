package testnas

import "slices"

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
