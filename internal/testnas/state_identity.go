package testnas

// IdentityRole mirrors one entry in a UniFi OS user's roles array.
type IdentityRole struct {
	UniqueID   string `json:"unique_id"`
	Name       string `json:"name"`
	SystemRole bool   `json:"system_role"`
	Level      int    `json:"level"`
	CreateTime string `json:"create_time,omitempty"`
	UpdateTime string `json:"update_time,omitempty"`
}

// IdentityUser mirrors one user in GET /proxy/users/api/v2/users.
type IdentityUser struct {
	UniqueID          string              `json:"unique_id"`
	SSOUUID           string              `json:"sso_uuid,omitempty"`
	Username          string              `json:"username,omitempty"`
	FirstName         string              `json:"first_name,omitempty"`
	LastName          string              `json:"last_name,omitempty"`
	FullName          string              `json:"full_name,omitempty"`
	Email             string              `json:"email,omitempty"`
	Status            string              `json:"status,omitempty"`
	UserStatus        string              `json:"user_status,omitempty"`
	OnlyLocalAccount  bool                `json:"only_local_account"`
	LocalAccountExist bool                `json:"local_account_exist"`
	Roles             []IdentityRole      `json:"roles,omitempty"`
	Permissions       map[string][]string `json:"permissions,omitempty"`
	Groups            []string            `json:"groups"`
}

// IdentityGroup mirrors one group in GET /proxy/users/api/v2/user_groups.
type IdentityGroup struct {
	UniqueID      string   `json:"unique_id"`
	Name          string   `json:"name"`
	MemberUserIDs []string `json:"member_user_ids,omitempty"`
}

// DriveGroupInventory mirrors one entry in GET /proxy/drive/api/v1/groups.
type DriveGroupInventory struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Type    string   `json:"type,omitempty"`
	UserIDs []string `json:"userIds"`
}
