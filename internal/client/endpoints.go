package client

import (
	"errors"
	"net/http"
	"strings"
)

const usersAPIPrefix = "/proxy/users/api/"

// EndpointID identifies a logical UniFi Drive or UniFi OS HTTP endpoint so
// callers outside internal/client do not match or hardcode raw NAS URL paths.
type EndpointID string

const (
	EndpointStorage          EndpointID = "storage"
	EndpointShared           EndpointID = "shared"
	EndpointBlacklist        EndpointID = "blacklist"
	EndpointDrives           EndpointID = "drives"
	EndpointUsers            EndpointID = "users"
	EndpointGroups           EndpointID = "groups"
	EndpointUserGroups       EndpointID = "user_groups"
	EndpointMembers          EndpointID = "members"
	EndpointGroupPermissions EndpointID = "group_permissions"
	EndpointSnapshotSettings EndpointID = "snapshot_settings"
	EndpointNFS              EndpointID = "nfs"
)

// EndpointPath returns the canonical full proxy path for a logical endpoint.
func EndpointPath(ep EndpointID) string {
	switch ep {
	case EndpointStorage:
		return apiV2Prefix + "/storage"
	case EndpointShared:
		return apiV1Prefix + "/shared"
	case EndpointBlacklist:
		return apiV1Prefix + "/blacklist"
	case EndpointDrives:
		return apiV1Prefix + "/drives"
	case EndpointUsers:
		return usersV2Prefix + "/users"
	case EndpointGroups:
		return apiV1Prefix + "/groups"
	case EndpointUserGroups:
		return usersV2Prefix + "/user_groups"
	case EndpointMembers:
		return apiV2Prefix + "/drives/:id/members"
	case EndpointGroupPermissions:
		return apiV2Prefix + "/drives/:id/group-permissions"
	case EndpointSnapshotSettings:
		return apiV1Prefix + "/snapshot-settings/shared/:name"
	case EndpointNFS:
		return apiV1Prefix + "/services/nfs/advanced-settings"
	default:
		return ""
	}
}

func matchExactPath(path string, allowed ...string) bool {
	for _, a := range allowed {
		if path == a {
			return true
		}
	}
	return false
}

// matchSingleSegment reports whether path equals prefix + <seg> + suffix where
// <seg> is a non-empty single path segment containing no '/'.
func matchSingleSegment(path, prefix, suffix string) bool {
	if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
		return false
	}
	if len(path) <= len(prefix)+len(suffix) {
		return false
	}
	seg := path[len(prefix) : len(path)-len(suffix)]
	return seg != "" && !strings.Contains(seg, "/")
}

func endpointMatchesPath(ep EndpointID, rawPath string) bool {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return false
	}
	if q := strings.IndexByte(p, '?'); q >= 0 {
		p = p[:q]
	}
	switch ep {
	case EndpointStorage:
		return matchExactPath(p, "/storage", apiV2Prefix+"/storage")
	case EndpointShared:
		return matchExactPath(p, "/shared", apiV1Prefix+"/shared")
	case EndpointBlacklist:
		return matchExactPath(p, "/blacklist", apiV1Prefix+"/blacklist")
	case EndpointDrives:
		return matchExactPath(p, "/drives", apiV1Prefix+"/drives", apiV2Prefix+"/drives")
	case EndpointUsers:
		return matchExactPath(p, "/users", usersV2Prefix+"/users", apiV1Prefix+"/users", apiV2Prefix+"/users")
	case EndpointGroups:
		return matchExactPath(p, "/groups", apiV1Prefix+"/groups", apiV2Prefix+"/groups")
	case EndpointUserGroups:
		return matchExactPath(p, "/user_groups", usersV2Prefix+"/user_groups")
	case EndpointMembers:
		return matchSingleSegment(p, "/drives/", "/members") ||
			matchSingleSegment(p, apiV2Prefix+"/drives/", "/members")
	case EndpointGroupPermissions:
		return matchSingleSegment(p, "/drives/", "/group-permissions") ||
			matchSingleSegment(p, apiV2Prefix+"/drives/", "/group-permissions")
	case EndpointSnapshotSettings:
		return matchExactPath(p, "/snapshot-settings/shared", apiV1Prefix+"/snapshot-settings/shared") ||
			matchSingleSegment(p, "/snapshot-settings/shared/", "") ||
			matchSingleSegment(p, apiV1Prefix+"/snapshot-settings/shared/", "")
	case EndpointNFS:
		return matchExactPath(p, "/services/nfs/advanced-settings", apiV1Prefix+"/services/nfs/advanced-settings")
	default:
		return false
	}
}

// IsMissingEndpoint reports whether err is a confirmed route-absent response
// (HTTP 404 with KindNotFound or HTTP 405 with KindUnsupported) originating
// specifically from the logical endpoint ep.
func IsMissingEndpoint(err error, ep EndpointID) bool {
	if err == nil {
		return false
	}
	var ce *Error
	if !errors.As(err, &ce) || ce == nil {
		return false
	}
	validMissing := (ce.Status == http.StatusNotFound && ce.Kind == KindNotFound) ||
		(ce.Status == http.StatusMethodNotAllowed && ce.Kind == KindUnsupported)
	if !validMissing {
		return false
	}
	return endpointMatchesPath(ep, ce.Path)
}

// IsIdentityError reports whether err originated from a UniFi Users or
// identity-bearing Drive endpoint whose error body may contain personal data
// (names, usernames, emails, or echoed credentials).
func IsIdentityError(err error) bool {
	var ce *Error
	if !errors.As(err, &ce) || ce == nil {
		return false
	}
	return isIdentityEndpointPath(ce.Path)
}

func isIdentityEndpointPath(p string) bool {
	p = strings.TrimSpace(p)
	if p == "" {
		return false
	}
	if q := strings.IndexByte(p, '?'); q >= 0 {
		p = p[:q]
	}
	if strings.HasPrefix(p, usersAPIPrefix) {
		return true
	}
	switch p {
	case "/users", "/groups", "/user_groups",
		apiV1Prefix + "/users", apiV1Prefix + "/groups",
		apiV2Prefix + "/users", apiV2Prefix + "/groups":
		return true
	}
	return strings.HasPrefix(p, "/users/") ||
		strings.HasPrefix(p, "/groups/") ||
		strings.HasPrefix(p, apiV1Prefix+"/users/") ||
		strings.HasPrefix(p, apiV1Prefix+"/groups/") ||
		strings.HasPrefix(p, apiV2Prefix+"/users/") ||
		strings.HasPrefix(p, apiV2Prefix+"/groups/") ||
		strings.HasSuffix(p, "/members") ||
		strings.HasSuffix(p, "/group-permissions")
}
