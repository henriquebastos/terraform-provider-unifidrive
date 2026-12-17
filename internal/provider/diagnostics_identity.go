package provider

import "strings"

func isSafeIdentityContractDriftCode(code string) bool {
	switch code {
	case "missing_code", "missing_data", "invalid_users", "invalid_groups",
		"invalid_drive_groups", "partial_inventory",
		"access_policy_not_converged", "access_grant_not_converged", "access_grant_revoke_not_converged":
		return true
	default:
		return false
	}
}

func isIdentityResource(resType string) bool {
	switch resType {
	case "unifidrive_identities", "unifidrive_user", "unifidrive_group":
		return true
	default:
		return false
	}
}

func isIdentityEndpointPath(p string) bool {
	p = strings.TrimSpace(p)
	if p == "" {
		return false
	}
	if q := strings.IndexByte(p, '?'); q >= 0 {
		p = p[:q]
	}
	if strings.HasPrefix(p, "/proxy/users/api/") {
		return true
	}
	switch p {
	case "/users", "/groups", "/user_groups",
		"/proxy/drive/api/v1/users", "/proxy/drive/api/v1/groups",
		"/proxy/drive/api/v2/users", "/proxy/drive/api/v2/groups":
		return true
	}
	return strings.HasPrefix(p, "/users/") ||
		strings.HasPrefix(p, "/groups/") ||
		strings.HasPrefix(p, "/proxy/drive/api/v1/users/") ||
		strings.HasPrefix(p, "/proxy/drive/api/v1/groups/") ||
		strings.HasPrefix(p, "/proxy/drive/api/v2/users/") ||
		strings.HasPrefix(p, "/proxy/drive/api/v2/groups/") ||
		strings.HasSuffix(p, "/members") ||
		strings.HasSuffix(p, "/group-permissions")
}
