package provider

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
