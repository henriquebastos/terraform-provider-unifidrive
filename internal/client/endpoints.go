package client

import (
	"errors"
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
		return apiV2Prefix + "/groups"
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

func endpointRoutePaths(ep EndpointID) []string {
	switch ep {
	case EndpointStorage:
		return []string{"/storage", apiV2Prefix + "/storage"}
	case EndpointShared:
		return []string{"/shared", apiV1Prefix + "/shared"}
	case EndpointBlacklist:
		return []string{"/blacklist", apiV1Prefix + "/blacklist"}
	case EndpointDrives:
		return []string{"/drives", apiV1Prefix + "/drives", apiV2Prefix + "/drives"}
	case EndpointUsers:
		return []string{"/users", usersV2Prefix + "/users", apiV1Prefix + "/users", apiV2Prefix + "/users"}
	case EndpointGroups:
		return []string{"/groups", apiV1Prefix + "/groups", apiV2Prefix + "/groups"}
	case EndpointUserGroups:
		return []string{"/user_groups", usersV2Prefix + "/user_groups"}
	case EndpointSnapshotSettings:
		return []string{"/snapshot-settings/shared", apiV1Prefix + "/snapshot-settings/shared"}
	case EndpointNFS:
		return []string{"/services/nfs/advanced-settings", apiV1Prefix + "/services/nfs/advanced-settings"}
	default:
		return nil
	}
}

// IsMissingEndpoint reports whether err is a confirmed route-absent response
// (HTTP 404 with KindNotFound or HTTP 405 with KindUnsupported) originating
// specifically from the logical endpoint ep.
func IsMissingEndpoint(err error, ep EndpointID) bool {
	paths := endpointRoutePaths(ep)
	if len(paths) == 0 {
		return false
	}
	return IsMissingRouteError(err, paths...)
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
