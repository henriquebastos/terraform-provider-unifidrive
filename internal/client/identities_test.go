package client

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func TestIdentitiesGoldenFixturesAndBothAuthModes(t *testing.T) {
	t.Parallel()
	usersFixture := loadGoldenFixture(t, "v2_unifi_users.json")
	groupsFixture := loadGoldenFixture(t, "v2_unifi_user_groups.json")

	srv := testnas.New(t)
	srv.InjectRawBody("/proxy/users/api/v2/users", http.StatusOK, usersFixture)
	srv.InjectRawBody("/proxy/users/api/v2/user_groups", http.StatusOK, groupsFixture)

	apiClient, err := New(Config{URL: srv.URL(), APIKey: testnas.DefaultAPIKey, CAPEM: srv.CAPEM()})
	if err != nil {
		t.Fatal(err)
	}
	sessionClient := newTestClient(t, srv, testnas.DefaultPassword)

	for _, c := range []*Client{apiClient, sessionClient} {
		users, err := c.ListUsers(context.Background())
		if err != nil {
			t.Fatalf("ListUsers (%s): %v", c.AuthMode(), err)
		}
		if len(users) != 1 {
			t.Fatalf("expected 1 user, got %d", len(users))
		}
		u := users[0]
		if u.UniqueID != "44444444-4444-4444-8444-444444444444" || u.SSOUUID != "33333333-3333-4333-8333-333333333333" {
			t.Fatalf("unexpected user IDs: %+v", u)
		}
		if u.Status != "ACTIVE" || u.UserStatus != "ACTIVE" || !u.LocalAccountExist || u.OnlyLocalAccount {
			t.Fatalf("unexpected user account flags: %+v", u)
		}
		if len(u.Roles) != 1 || u.Roles[0].Name != "Owner" || !u.Roles[0].SystemRole || u.Roles[0].UniqueID != "22222222-2222-4222-8222-222222222222" {
			t.Fatalf("unexpected roles: %+v", u.Roles)
		}
		if !u.IsDriveAdmin() {
			t.Fatalf("owner with drive.management=[admin] must report IsDriveAdmin()=true")
		}

		groups, err := c.ListGroups(context.Background())
		if err != nil {
			t.Fatalf("ListGroups (%s): %v", c.AuthMode(), err)
		}
		if groups == nil || len(groups) != 0 {
			t.Fatalf("expected empty non-nil group slice, got %#v", groups)
		}
	}
}

func TestIdentityLookupsAdminDetectionAndGroupParsing(t *testing.T) {
	t.Parallel()
	srv := testnas.New(t)
	srv.InjectRawBody("/proxy/users/api/v2/users", http.StatusOK, `{
		"code": 1,
		"codeS": "SUCCESS",
		"msg": "success",
		"data": [
			{
				"unique_id": "u-owner",
				"username": "owner",
				"status": "ACTIVE",
				"roles": [{"unique_id": "r-1", "name": "Owner", "system_role": true, "level": 1}],
				"permissions": {"drive.management": ["admin"]},
				"groups": []
			},
			{
				"unique_id": "u-netadmin",
				"username": "netadmin",
				"status": "ACTIVE",
				"roles": [{"unique_id": "r-2", "name": "Network Admin", "system_role": false, "level": 5}],
				"permissions": {"network.management": ["admin"], "drive.management": ["viewer"]},
				"groups": ["g-ops"]
			},
			{
				"unique_id": "u-dup-1",
				"username": "dupuser",
				"status": "ACTIVE",
				"user_groups": [{"unique_id": "g-ops", "name": "Ops"}]
			},
			{
				"unique_id": "u-dup-2",
				"username": "DUPUSER",
				"status": "ACTIVE"
			}
		]
	}`)
	srv.InjectRawBody("/proxy/users/api/v2/user_groups", http.StatusOK, `{
		"code": 1,
		"codeS": "SUCCESS",
		"msg": "success",
		"data": [
			{"unique_id": "g-ops", "name": "Ops", "users": [{"unique_id": "u-netadmin"}, {"id": "u-dup-1"}]},
			{"id": "g-legacy", "name": "Legacy", "member_user_ids": ["u-owner"]},
			{"unique_id": "g-dup-1", "name": "Team"},
			{"unique_id": "g-dup-2", "name": "team"}
		]
	}`)

	c, err := New(Config{URL: srv.URL(), APIKey: testnas.DefaultAPIKey, CAPEM: srv.CAPEM()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	owner, err := c.UserByID(ctx, "u-owner")
	if err != nil || !owner.IsDriveAdmin() {
		t.Fatalf("owner lookup: %+v %v", owner, err)
	}
	netAdmin, err := c.UserByUsername(ctx, "NETADMIN")
	if err != nil || netAdmin.UniqueID != "u-netadmin" {
		t.Fatalf("netAdmin lookup: %+v %v", netAdmin, err)
	}
	if netAdmin.IsDriveAdmin() {
		t.Fatal("network-only admin with drive.management=viewer must not report IsDriveAdmin=true")
	}
	if len(netAdmin.GroupIDs) != 1 || netAdmin.GroupIDs[0] != "g-ops" {
		t.Fatalf("netAdmin.GroupIDs = %v, want [g-ops]", netAdmin.GroupIDs)
	}

	dup1, err := c.UserByID(ctx, "u-dup-1")
	if err != nil || len(dup1.GroupIDs) != 1 || dup1.GroupIDs[0] != "g-ops" {
		t.Fatalf("dup1 object group ref parsing failed: %+v %v", dup1, err)
	}

	// Ambiguous username -> KindConflict; missing -> KindNotFound.
	if _, err := c.UserByUsername(ctx, "dupuser"); !IsKind(err, KindConflict) {
		t.Fatalf("expected KindConflict for ambiguous username, got %v", err)
	}
	if _, err := c.UserByUsername(ctx, "nobody"); !IsKind(err, KindNotFound) {
		t.Fatalf("expected KindNotFound for missing username, got %v", err)
	}
	if _, err := c.UserByUsername(ctx, ""); !IsKind(err, KindNotFound) {
		t.Fatalf("expected KindNotFound for empty username, got %v", err)
	}
	if _, err := c.UserByID(ctx, "missing"); !IsKind(err, KindNotFound) {
		t.Fatalf("expected KindNotFound for missing user ID, got %v", err)
	}

	// Group lookups & member normalization.
	ops, err := c.GroupByName(ctx, "ops")
	if err != nil || ops.UniqueID != "g-ops" || len(ops.MemberUserIDs) != 2 {
		t.Fatalf("ops group lookup: %+v %v", ops, err)
	}
	legacy, err := c.GroupByID(ctx, "g-legacy")
	if err != nil || legacy.Name != "Legacy" || len(legacy.MemberUserIDs) != 1 || legacy.MemberUserIDs[0] != "u-owner" {
		t.Fatalf("legacy group lookup: %+v %v", legacy, err)
	}
	if _, err := c.GroupByName(ctx, "Team"); !IsKind(err, KindConflict) {
		t.Fatalf("expected KindConflict for ambiguous group name, got %v", err)
	}
	if _, err := c.GroupByName(ctx, "missing"); !IsKind(err, KindNotFound) {
		t.Fatalf("expected KindNotFound for missing group name, got %v", err)
	}
	if _, err := c.GroupByID(ctx, "missing"); !IsKind(err, KindNotFound) {
		t.Fatalf("expected KindNotFound for missing group ID, got %v", err)
	}

	// IsDriveAdmin must never trust custom non-system role display names and must
	// honor explicit non-admin drive.management permissions over role names.
	adminCases := []struct {
		name string
		user IdentityUser
		want bool
	}{
		{
			name: "drive_management_admin",
			user: IdentityUser{Permissions: map[string][]string{"drive.management": {"admin"}}},
			want: true,
		},
		{
			name: "custom_role_owner_without_permissions_rejected",
			user: IdentityUser{Roles: []IdentityRole{{Name: "Owner", SystemRole: false}}},
			want: false,
		},
		{
			name: "custom_role_drive_admin_with_viewer_perm_rejected",
			user: IdentityUser{
				Permissions: map[string][]string{"drive.management": {"viewer"}},
				Roles:       []IdentityRole{{Name: "Drive Admin", SystemRole: false}},
			},
			want: false,
		},
		{
			name: "system_role_owner_with_explicit_viewer_perm_rejected",
			user: IdentityUser{
				Permissions: map[string][]string{"drive.management": {"viewer"}},
				Roles:       []IdentityRole{{Name: "Owner", SystemRole: true}},
			},
			want: false,
		},
		{
			name: "verified_system_role_owner_when_permissions_absent",
			user: IdentityUser{
				Roles: []IdentityRole{{Name: "Owner", SystemRole: true}},
			},
			want: true,
		},
		{
			name: "network_admin_without_drive_perm_or_drive_system_role",
			user: IdentityUser{
				Permissions: map[string][]string{"network.management": {"admin"}},
				Roles:       []IdentityRole{{Name: "Admin", SystemRole: true}},
			},
			want: false,
		},
	}
	for _, tc := range adminCases {
		if got := tc.user.IsDriveAdmin(); got != tc.want {
			t.Errorf("%s: IsDriveAdmin() = %v, want %v", tc.name, got, tc.want)
		}
	}

	// Diagnostics must never leak synthetic emails/secrets passed to identity lookups.
	const secretEmail = "alice.secret@private.example"
	if _, err := c.UserByUsername(ctx, secretEmail); err == nil || strings.Contains(err.Error(), secretEmail) {
		t.Fatalf("UserByUsername not-found error leaked input: %v", err)
	}
	if _, err := c.UserByID(ctx, secretEmail); err == nil || strings.Contains(err.Error(), secretEmail) {
		t.Fatalf("UserByID not-found error leaked input: %v", err)
	}
	if _, err := c.GroupByName(ctx, secretEmail); err == nil || strings.Contains(err.Error(), secretEmail) {
		t.Fatalf("GroupByName not-found error leaked input: %v", err)
	}
	if _, err := c.GroupByID(ctx, secretEmail); err == nil || strings.Contains(err.Error(), secretEmail) {
		t.Fatalf("GroupByID not-found error leaked input: %v", err)
	}
	srv.InjectRawBody("/proxy/users/api/v2/users", http.StatusOK, `{
		"code": 1, "codeS": "SUCCESS", "msg": "success", "total": 2,
		"data": [
			{"unique_id": "u1", "username": "`+secretEmail+`"},
			{"unique_id": "u2", "username": "`+strings.ToUpper(secretEmail)+`"}
		]
	}`)
	if _, err := c.UserByUsername(ctx, secretEmail); !IsKind(err, KindConflict) || strings.Contains(err.Error(), secretEmail) {
		t.Fatalf("UserByUsername conflict error leaked email: %v", err)
	}
	srv.InjectRawBody("/proxy/users/api/v2/users", http.StatusOK, `{
		"code": 1, "codeS": "SUCCESS", "msg": "success", "total": 2,
		"data": [
			{"unique_id": "`+secretEmail+`", "username": "a"},
			{"unique_id": "`+secretEmail+`", "username": "b"}
		]
	}`)
	if _, err := c.ListUsers(ctx); !IsKind(err, KindContractDrift) || strings.Contains(err.Error(), secretEmail) {
		t.Fatalf("ListUsers duplicate error leaked raw ID: %v", err)
	}
}

func TestIdentitiesFailClosedEnvelopeValidation(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		path     string
		body     string
		wantKind ErrorKind
		isGroup  bool
	}{
		{"missing_code", "/proxy/users/api/v2/users", `{"codeS":"SUCCESS","data":[]}`, KindContractDrift, false},
		{"nonzero_error_code", "/proxy/users/api/v2/users", `{"code":5001,"codeS":"ERROR","msg":"bad state","data":[]}`, KindContractDrift, false},
		{"auth_envelope_error", "/proxy/users/api/v2/users", `{"code":401,"codeS":"UNAUTHORIZED","msg":"unauthorized","data":[]}`, KindAuthFailed, false},
		{"wrong_codeS", "/proxy/users/api/v2/users", `{"code":1,"codeS":"PARTIAL","msg":"partial","data":[]}`, KindContractDrift, false},
		{"null_data", "/proxy/users/api/v2/users", `{"code":1,"codeS":"SUCCESS","msg":"success","data":null}`, KindContractDrift, false},
		{"null_user_element", "/proxy/users/api/v2/users", `{"code":1,"codeS":"SUCCESS","msg":"success","data":[null]}`, KindContractDrift, false},
		{"partial_user_page", "/proxy/users/api/v2/users", `{"code":1,"codeS":"SUCCESS","msg":"success","total":5,"data":[{"unique_id":"u1","username":"a"}]}`, KindContractDrift, false},
		{"negative_user_total", "/proxy/users/api/v2/users", `{"code":1,"codeS":"SUCCESS","msg":"success","total":-1,"data":[]}`, KindContractDrift, false},
		{"empty_user_id", "/proxy/users/api/v2/users", `{"code":1,"codeS":"SUCCESS","msg":"success","data":[{"unique_id":"","username":"a"}]}`, KindContractDrift, false},
		{"dup_user_id", "/proxy/users/api/v2/users", `{"code":1,"codeS":"SUCCESS","msg":"success","data":[{"unique_id":"u1"},{"unique_id":"u1"}]}`, KindContractDrift, false},
		{"user_membership_null_entry", "/proxy/users/api/v2/users", `{"code":1,"codeS":"SUCCESS","msg":"success","data":[{"unique_id":"u1","groups":[null]}]}`, KindContractDrift, false},
		{"user_membership_blank_entry", "/proxy/users/api/v2/users", `{"code":1,"codeS":"SUCCESS","msg":"success","data":[{"unique_id":"u1","groups":["   "]}]}`, KindContractDrift, false},
		{"user_membership_unrecognized_obj", "/proxy/users/api/v2/users", `{"code":1,"codeS":"SUCCESS","msg":"success","data":[{"unique_id":"u1","groups":[{"foo":"bar"}]}]}`, KindContractDrift, false},
		{"group_null_data", "/proxy/users/api/v2/user_groups", `{"code":1,"codeS":"SUCCESS","msg":"success","data":null}`, KindContractDrift, true},
		{"group_null_element", "/proxy/users/api/v2/user_groups", `{"code":1,"codeS":"SUCCESS","msg":"success","data":[null]}`, KindContractDrift, true},
		{"group_partial_page", "/proxy/users/api/v2/user_groups", `{"code":1,"codeS":"SUCCESS","msg":"success","total":2,"data":[{"unique_id":"g1","name":"Ops"}]}`, KindContractDrift, true},
		{"group_empty_id", "/proxy/users/api/v2/user_groups", `{"code":1,"codeS":"SUCCESS","msg":"success","data":[{"unique_id":"","name":"x"}]}`, KindContractDrift, true},
		{"group_blank_name", "/proxy/users/api/v2/user_groups", `{"code":1,"codeS":"SUCCESS","msg":"success","data":[{"unique_id":"g1","name":"   "}]}`, KindContractDrift, true},
		{"group_dup_id", "/proxy/users/api/v2/user_groups", `{"code":1,"codeS":"SUCCESS","msg":"success","data":[{"unique_id":"g1","name":"a"},{"unique_id":"g1","name":"b"}]}`, KindContractDrift, true},
		{"group_membership_null_entry", "/proxy/users/api/v2/user_groups", `{"code":1,"codeS":"SUCCESS","msg":"success","data":[{"unique_id":"g1","name":"Ops","users":[null]}]}`, KindContractDrift, true},
		{"group_membership_unrecognized_obj", "/proxy/users/api/v2/user_groups", `{"code":1,"codeS":"SUCCESS","msg":"success","data":[{"unique_id":"g1","name":"Ops","member_user_ids":[{"foo":"bar"}]}]}`, KindContractDrift, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := testnas.New(t)
			srv.InjectRawBody(tc.path, http.StatusOK, tc.body)
			c, err := New(Config{URL: srv.URL(), APIKey: testnas.DefaultAPIKey, CAPEM: srv.CAPEM()})
			if err != nil {
				t.Fatal(err)
			}
			var gotErr error
			if tc.isGroup {
				_, gotErr = c.ListGroups(context.Background())
			} else {
				_, gotErr = c.ListUsers(context.Background())
			}
			if !IsKind(gotErr, tc.wantKind) {
				t.Fatalf("%s: got %v, want kind %q", tc.name, gotErr, tc.wantKind)
			}
		})
	}

	// Failed UniFi Users envelopes must never echo personal names, usernames,
	// emails, or tokens from untrusted server msg fields.
	srv := testnas.New(t)
	srv.InjectRawBody("/proxy/users/api/v2/users", http.StatusOK,
		`{"code":5001,"codeS":"ERR_DENIED","msg":"denied for Jane Q. Private (jprivate, jane@private.example) token=secret-tok-99","data":[]}`)
	c, err := New(Config{URL: srv.URL(), APIKey: testnas.DefaultAPIKey, CAPEM: srv.CAPEM()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.ListUsers(context.Background())
	if !IsKind(err, KindContractDrift) {
		t.Fatalf("expected KindContractDrift, got %v", err)
	}
	for _, forbidden := range []string{"Jane Q. Private", "jprivate", "jane@private.example", "secret-tok-99"} {
		if strings.Contains(err.Error(), forbidden) {
			t.Fatalf("identity envelope error leaked %q: %v", forbidden, err)
		}
	}
}
