package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

const (
	unifiUsersPath      = usersV2Prefix + "/users"
	unifiUserGroupsPath = usersV2Prefix + "/user_groups"
)

type unifiUsersEnvelope struct {
	Code  *int            `json:"code"`
	CodeS string          `json:"codeS"`
	Msg   string          `json:"msg"`
	Data  json.RawMessage `json:"data"`
	Total *int            `json:"total,omitempty"`
}

// IdentityRole mirrors one entry in a UniFi OS user's roles array.
type IdentityRole struct {
	UniqueID   string `json:"unique_id"`
	Name       string `json:"name"`
	SystemRole bool   `json:"system_role"`
	Level      int    `json:"level"`
	CreateTime string `json:"create_time,omitempty"`
	UpdateTime string `json:"update_time,omitempty"`
}

// IdentityUser mirrors one user returned by GET /proxy/users/api/v2/users.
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
	GroupIDs          []string            `json:"-"`
}

// UnmarshalJSON decodes IdentityUser while normalizing group memberships from
// either "groups" or "user_groups" (whether represented as string IDs or
// objects containing unique_id/id).
func (u *IdentityUser) UnmarshalJSON(data []byte) error {
	type alias IdentityUser
	var raw struct {
		alias
		Groups     idList `json:"groups"`
		UserGroups idList `json:"user_groups"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*u = IdentityUser(raw.alias)
	u.GroupIDs = mergeUniqueStrings(raw.Groups, raw.UserGroups)
	return nil
}

// IsDriveAdmin reports whether the user holds administrative privileges over
// UniFi Drive. When drive.management permissions are present, they are treated
// as authoritative (explicit non-admin permissions such as "viewer" are never
// overridden by role display names). When drive.management permissions are
// absent, fallback is restricted strictly to verified privileged system roles
// (SystemRole == true).
func (u IdentityUser) IsDriveAdmin() bool {
	if perms, hasDrivePerm := u.Permissions["drive.management"]; hasDrivePerm {
		for _, p := range perms {
			switch strings.ToLower(strings.TrimSpace(p)) {
			case "admin", "super_admin", "owner":
				return true
			}
		}
		return false
	}
	for _, r := range u.Roles {
		if !r.SystemRole {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(r.Name)) {
		case "owner", "super admin", "super_admin", "drive admin", "drive_admin":
			return true
		}
	}
	return false
}

// IdentityGroup mirrors one group returned by GET /proxy/users/api/v2/user_groups.
type IdentityGroup struct {
	UniqueID        string   `json:"unique_id"`
	ID              string   `json:"id,omitempty"`
	Name            string   `json:"name"`
	MemberUserIDs   []string `json:"-"`
	MembershipKnown bool     `json:"-"`
}

// UnmarshalJSON decodes IdentityGroup, normalizing UniqueID from unique_id/id
// and extracting member user IDs from member_user_ids and/or users.
// MembershipKnown is true only when at least one membership array was
// explicitly present (non-null) in the JSON payload.
func (g *IdentityGroup) UnmarshalJSON(data []byte) error {
	type alias IdentityGroup
	var raw struct {
		alias
		MemberUserIDs idList `json:"member_user_ids"`
		Users         idList `json:"users"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*g = IdentityGroup(raw.alias)
	if strings.TrimSpace(g.UniqueID) == "" && strings.TrimSpace(g.ID) != "" {
		g.UniqueID = g.ID
	}
	g.MembershipKnown = raw.MemberUserIDs != nil || raw.Users != nil
	g.MemberUserIDs = mergeUniqueStrings(raw.MemberUserIDs, raw.Users)
	return nil
}

// idList decodes a JSON array of either non-blank string IDs or objects
// carrying non-blank unique_id / id fields. Null, blank, or unrecognized
// elements fail closed so malformed membership entries are never dropped.
type idList []string

func (l *idList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*l = nil
		return nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(trimmed, &items); err != nil {
		return err
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		elem := bytes.TrimSpace(item)
		if len(elem) == 0 || bytes.Equal(elem, []byte("null")) {
			return fmt.Errorf("membership array contains null entry")
		}
		var s string
		if json.Unmarshal(elem, &s) == nil {
			if strings.TrimSpace(s) == "" {
				return fmt.Errorf("membership array contains blank string entry")
			}
			out = append(out, s)
			continue
		}
		var obj struct {
			UniqueID string `json:"unique_id"`
			ID       string `json:"id"`
		}
		if err := json.Unmarshal(elem, &obj); err != nil {
			return fmt.Errorf("membership array contains unsupported entry: %w", err)
		}
		switch {
		case strings.TrimSpace(obj.UniqueID) != "":
			out = append(out, obj.UniqueID)
		case strings.TrimSpace(obj.ID) != "":
			out = append(out, obj.ID)
		default:
			return fmt.Errorf("membership object missing non-blank unique_id or id")
		}
	}
	*l = out
	return nil
}

func mergeUniqueStrings(lists ...[]string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, list := range lists {
		for _, v := range list {
			if v == "" || seen[v] {
				continue
			}
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func decodeUniFiUsersEnvelope(env unifiUsersEnvelope, path string) (json.RawMessage, error) {
	if env.Code == nil {
		return nil, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "missing_code",
			Message: "UniFi Users response missing code field: read rejected",
			Path:    path,
		}
	}
	if *env.Code != 1 || env.CodeS != "SUCCESS" {
		rawCodeS := sanitizeErrorField(env.CodeS, RedactOptions{})
		rawMsg := sanitizeErrorField(env.Msg, RedactOptions{})
		lowerCode := strings.ToLower(rawCodeS)
		lowerMsg := strings.ToLower(rawMsg)
		kind := KindContractDrift
		if strings.Contains(lowerCode, "auth") ||
			strings.Contains(lowerCode, "forbidden") ||
			strings.Contains(lowerCode, "permission") ||
			strings.Contains(lowerMsg, "unauthorized") ||
			strings.Contains(lowerMsg, "forbidden") ||
			strings.Contains(lowerMsg, "permission") {
			kind = KindAuthFailed
		}
		safeCode := sanitizeDiagIdent(rawCodeS)
		if safeCode == "" || safeCode == "[REDACTED]" {
			safeCode = fmt.Sprintf("code_%d", *env.Code)
		}
		// Never copy arbitrary env.Msg text into diagnostics: UniFi Users error
		// bodies may contain personal names, usernames, emails, or echoed tokens.
		message := fmt.Sprintf("UniFi Users envelope returned non-success status (code=%d, codeS=%q)", *env.Code, safeCode)
		if kind == KindAuthFailed {
			message = fmt.Sprintf("UniFi Users API rejected request (code=%d, codeS=%q)", *env.Code, safeCode)
		}
		return nil, &Error{
			Kind:    kind,
			Status:  http.StatusOK,
			Code:    safeCode,
			Message: message,
			Path:    path,
		}
	}
	if !hasNonNullJSONValue(env.Data) {
		return nil, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "missing_data",
			Message: "UniFi Users response missing data field: read rejected",
			Path:    path,
		}
	}
	return env.Data, nil
}

// ListUsers fetches all UniFi OS users from GET /proxy/users/api/v2/users.
// Works under both API key and local session authentication. Rejects
// paginated/partial pages (total > len(data) or total < 0), null entries,
// empty IDs, and duplicate IDs with KindContractDrift.
func (c *Client) ListUsers(ctx context.Context) ([]IdentityUser, error) {
	var env unifiUsersEnvelope
	if err := c.callRaw(ctx, http.MethodGet, unifiUsersPath, nil, &env); err != nil {
		return nil, err
	}
	data, err := decodeUniFiUsersEnvelope(env, unifiUsersPath)
	if err != nil {
		return nil, err
	}
	var rawUsers []*IdentityUser
	if err := json.Unmarshal(data, &rawUsers); err != nil || rawUsers == nil {
		return nil, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_users",
			Message: "UniFi Users response data is not a valid user list: read rejected",
			Path:    unifiUsersPath,
			Cause:   err,
		}
	}
	if env.Total != nil && (*env.Total < 0 || *env.Total > len(rawUsers)) {
		return nil, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "partial_inventory",
			Message: fmt.Sprintf("UniFi Users response returned incomplete page (%d of %d users): read rejected", len(rawUsers), *env.Total),
			Path:    unifiUsersPath,
		}
	}
	users := make([]IdentityUser, 0, len(rawUsers))
	seen := make(map[string]bool, len(rawUsers))
	for _, up := range rawUsers {
		if up == nil {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_users",
				Message: "UniFi Users response contains null user entry: read rejected",
				Path:    unifiUsersPath,
			}
		}
		u := *up
		if strings.TrimSpace(u.UniqueID) == "" {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_users",
				Message: "UniFi user entry has empty unique_id: read rejected",
				Path:    unifiUsersPath,
			}
		}
		if seen[u.UniqueID] {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_users",
				Message: "duplicate user unique_id in inventory: read rejected",
				Path:    unifiUsersPath,
			}
		}
		seen[u.UniqueID] = true
		users = append(users, u)
	}
	return users, nil
}

// ListGroups fetches all UniFi OS user groups from GET /proxy/users/api/v2/user_groups.
// Works under both API key and local session authentication. Rejects
// paginated/partial pages, null entries, blank names, empty IDs, and duplicate
// IDs with KindContractDrift.
func (c *Client) ListGroups(ctx context.Context) ([]IdentityGroup, error) {
	var env unifiUsersEnvelope
	if err := c.callRaw(ctx, http.MethodGet, unifiUserGroupsPath, nil, &env); err != nil {
		return nil, err
	}
	data, err := decodeUniFiUsersEnvelope(env, unifiUserGroupsPath)
	if err != nil {
		return nil, err
	}
	var rawGroups []*IdentityGroup
	if err := json.Unmarshal(data, &rawGroups); err != nil || rawGroups == nil {
		return nil, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "invalid_groups",
			Message: "UniFi Users response data is not a valid group list: read rejected",
			Path:    unifiUserGroupsPath,
			Cause:   err,
		}
	}
	if env.Total != nil && (*env.Total < 0 || *env.Total > len(rawGroups)) {
		return nil, &Error{
			Kind:    KindContractDrift,
			Status:  http.StatusOK,
			Code:    "partial_inventory",
			Message: fmt.Sprintf("UniFi Users response returned incomplete group page (%d of %d groups): read rejected", len(rawGroups), *env.Total),
			Path:    unifiUserGroupsPath,
		}
	}
	groups := make([]IdentityGroup, 0, len(rawGroups))
	seen := make(map[string]bool, len(rawGroups))
	for _, gp := range rawGroups {
		if gp == nil {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_groups",
				Message: "UniFi Users response contains null group entry: read rejected",
				Path:    unifiUserGroupsPath,
			}
		}
		g := *gp
		if strings.TrimSpace(g.UniqueID) == "" {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_groups",
				Message: "UniFi group entry has empty unique_id/id: read rejected",
				Path:    unifiUserGroupsPath,
			}
		}
		if strings.TrimSpace(g.Name) == "" {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_groups",
				Message: "UniFi group entry has blank name: read rejected",
				Path:    unifiUserGroupsPath,
			}
		}
		if seen[g.UniqueID] {
			return nil, &Error{
				Kind:    KindContractDrift,
				Status:  http.StatusOK,
				Code:    "invalid_groups",
				Message: "duplicate group unique_id in inventory: read rejected",
				Path:    unifiUserGroupsPath,
			}
		}
		seen[g.UniqueID] = true
		groups = append(groups, g)
	}
	return groups, nil
}

// UserByID looks up a user by exact unique_id. Returns KindNotFound if absent.
func (c *Client) UserByID(ctx context.Context, id string) (IdentityUser, error) {
	users, err := c.ListUsers(ctx)
	if err != nil {
		return IdentityUser{}, err
	}
	for _, u := range users {
		if u.UniqueID == id {
			return u, nil
		}
	}
	return IdentityUser{}, &Error{
		Kind:    KindNotFound,
		Code:    "not_found",
		Message: "no user found with the requested unique_id",
		Path:    unifiUsersPath,
	}
}

// UserByUsername looks up a user case-insensitively by username.
// Returns KindNotFound if no user matches and KindConflict if more than one matches.
func (c *Client) UserByUsername(ctx context.Context, username string) (IdentityUser, error) {
	if strings.TrimSpace(username) == "" {
		return IdentityUser{}, &Error{
			Kind:    KindNotFound,
			Code:    "not_found",
			Message: "username must be non-empty",
			Path:    unifiUsersPath,
		}
	}
	users, err := c.ListUsers(ctx)
	if err != nil {
		return IdentityUser{}, err
	}
	var found []IdentityUser
	for _, u := range users {
		if strings.EqualFold(u.Username, username) {
			found = append(found, u)
		}
	}
	switch len(found) {
	case 0:
		return IdentityUser{}, &Error{
			Kind:    KindNotFound,
			Code:    "not_found",
			Message: "no user found matching the requested username",
			Path:    unifiUsersPath,
		}
	case 1:
		return found[0], nil
	default:
		return IdentityUser{}, &Error{
			Kind:    KindConflict,
			Code:    "ambiguous_username",
			Message: fmt.Sprintf("%d users match the requested username; look up by unique_id instead", len(found)),
			Path:    unifiUsersPath,
		}
	}
}

// GroupByID looks up a user group by exact unique_id. Returns KindNotFound if absent.
func (c *Client) GroupByID(ctx context.Context, id string) (IdentityGroup, error) {
	groups, err := c.ListGroups(ctx)
	if err != nil {
		return IdentityGroup{}, err
	}
	for _, g := range groups {
		if g.UniqueID == id {
			return g, nil
		}
	}
	return IdentityGroup{}, &Error{
		Kind:    KindNotFound,
		Code:    "not_found",
		Message: "no group found with the requested unique_id",
		Path:    unifiUserGroupsPath,
	}
}

// GroupByName looks up a user group case-insensitively by name.
// Returns KindNotFound if no group matches and KindConflict if more than one matches.
func (c *Client) GroupByName(ctx context.Context, name string) (IdentityGroup, error) {
	if strings.TrimSpace(name) == "" {
		return IdentityGroup{}, &Error{
			Kind:    KindNotFound,
			Code:    "not_found",
			Message: "group name must be non-empty",
			Path:    unifiUserGroupsPath,
		}
	}
	groups, err := c.ListGroups(ctx)
	if err != nil {
		return IdentityGroup{}, err
	}
	var found []IdentityGroup
	for _, g := range groups {
		if strings.EqualFold(g.Name, name) {
			found = append(found, g)
		}
	}
	switch len(found) {
	case 0:
		return IdentityGroup{}, &Error{
			Kind:    KindNotFound,
			Code:    "not_found",
			Message: "no group found matching the requested name",
			Path:    unifiUserGroupsPath,
		}
	case 1:
		return found[0], nil
	default:
		return IdentityGroup{}, &Error{
			Kind:    KindConflict,
			Code:    "ambiguous_group_name",
			Message: fmt.Sprintf("%d groups match the requested name; look up by unique_id instead", len(found)),
			Path:    unifiUserGroupsPath,
		}
	}
}
