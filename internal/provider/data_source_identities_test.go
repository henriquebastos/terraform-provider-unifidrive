package provider

import (
	"net/http"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func TestIdentitiesDataSourcesAPIKeyAndSession(t *testing.T) {
	modes := []struct {
		name  string
		cfgFn func(*testnas.Server) string
	}{
		{"api_key", providerConfigAPIKey},
		{"session", providerConfig},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			srv := startNAS(t)
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: providerFactories(),
				Steps: []resource.TestStep{{
					Config: tc.cfgFn(srv) + `
data "unifidrive_identities" "all" {}
data "unifidrive_user" "by_id" {
  id = "44444444-4444-4444-8444-444444444444"
}
data "unifidrive_user" "by_username" {
  username = "ALICE"
}
data "unifidrive_group" "by_id" {
  id = "77777777-7777-4777-8777-777777777777"
}
data "unifidrive_group" "by_name" {
  name = "ENGINEERING"
}
`,
					Check: resource.ComposeAggregateTestCheckFunc(
						// identities list (sorted by id: 4444... owner, 6666... alice)
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.#", "2"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.0.id", "44444444-4444-4444-8444-444444444444"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.0.sso_uuid", "33333333-3333-4333-8333-333333333333"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.0.username", "owner"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.0.display_name", "Console Owner"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.0.email", "owner@example.invalid"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.0.status", "ACTIVE"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.0.user_status", "ACTIVE"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.0.only_local_account", "false"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.0.local_account_exist", "true"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.0.roles.#", "1"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.0.roles.0.id", "22222222-2222-4222-8222-222222222222"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.0.roles.0.name", "Owner"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.0.roles.0.system_role", "true"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.0.drive_permissions.#", "1"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.0.drive_permissions.0", "admin"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.0.is_drive_admin", "true"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.0.group_ids.#", "0"),

						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.1.id", "66666666-6666-4666-8666-666666666666"),
						resource.TestCheckNoResourceAttr("data.unifidrive_identities.all", "users.1.sso_uuid"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.1.username", "alice"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.1.display_name", "Alice Example"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.1.only_local_account", "true"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.1.drive_permissions.0", "viewer"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.1.is_drive_admin", "false"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.1.group_ids.#", "1"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.1.group_ids.0", "77777777-7777-4777-8777-777777777777"),

						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "groups.#", "1"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "groups.0.id", "77777777-7777-4777-8777-777777777777"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "groups.0.name", "engineering"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "groups.0.member_user_ids.#", "1"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "groups.0.member_user_ids.0", "66666666-6666-4666-8666-666666666666"),

						// unifidrive_user lookups
						resource.TestCheckResourceAttr("data.unifidrive_user.by_id", "username", "owner"),
						resource.TestCheckResourceAttr("data.unifidrive_user.by_id", "is_drive_admin", "true"),
						resource.TestCheckResourceAttr("data.unifidrive_user.by_username", "id", "66666666-6666-4666-8666-666666666666"),
						resource.TestCheckResourceAttr("data.unifidrive_user.by_username", "username", "alice"),
						resource.TestCheckResourceAttr("data.unifidrive_user.by_username", "is_drive_admin", "false"),

						// unifidrive_group lookups
						resource.TestCheckResourceAttr("data.unifidrive_group.by_id", "name", "engineering"),
						resource.TestCheckResourceAttr("data.unifidrive_group.by_id", "member_user_ids.0", "66666666-6666-4666-8666-666666666666"),
						resource.TestCheckResourceAttr("data.unifidrive_group.by_name", "id", "77777777-7777-4777-8777-777777777777"),
						resource.TestCheckResourceAttr("data.unifidrive_group.by_name", "name", "engineering"),
					),
				}},
			})
			assertNoMutatingHTTPRequests(t, srv, 0)
		})
	}
}

func TestIdentitiesLookupValidationAndErrors(t *testing.T) {
	srv := startNAS(t,
		testnas.WithUsers([]testnas.IdentityUser{
			{UniqueID: "u-1", Username: "dup", FullName: "Dup One"},
			{UniqueID: "u-2", Username: "DUP", FullName: "Dup Two"},
		}),
		testnas.WithGroups([]testnas.IdentityGroup{
			{UniqueID: "g-1", Name: "devs"},
			{UniqueID: "g-2", Name: "DEVS"},
		}),
	)

	cases := []struct {
		name string
		hcl  string
		want string
	}{
		{
			name: "user_missing_both",
			hcl:  `data "unifidrive_user" "x" {}`,
			want: `Invalid Attribute Combination|Exactly one`,
		},
		{
			name: "user_both_set",
			hcl: `
data "unifidrive_user" "x" {
  id       = "u-1"
  username = "dup"
}
`,
			want: `Invalid Attribute Combination|cannot be specified`,
		},
		{
			name: "user_empty_username",
			hcl:  `data "unifidrive_user" "x" { username = "" }`,
			want: `Invalid Attribute Value Length|string length must be at least 1`,
		},
		{
			name: "user_ambiguous_conflict",
			hcl:  `data "unifidrive_user" "x" { username = "dup" }`,
			want: `Ambiguous UniFi OS user lookup[\s\S]*2 users match`,
		},
		{
			name: "user_not_found",
			hcl:  `data "unifidrive_user" "x" { username = "nobody_here" }`,
			want: `UniFi OS user not found`,
		},
		{
			name: "group_missing_both",
			hcl:  `data "unifidrive_group" "x" {}`,
			want: `Invalid Attribute Combination|Exactly one`,
		},
		{
			name: "group_both_set",
			hcl: `
data "unifidrive_group" "x" {
  id   = "g-1"
  name = "devs"
}
`,
			want: `Invalid Attribute Combination|cannot be specified`,
		},
		{
			name: "group_empty_name",
			hcl:  `data "unifidrive_group" "x" { name = "" }`,
			want: `Invalid Attribute Value Length|string length must be at least 1`,
		},
		{
			name: "group_ambiguous_conflict",
			hcl:  `data "unifidrive_group" "x" { name = "devs" }`,
			want: `Ambiguous UniFi OS user group lookup[\s\S]*2 groups match`,
		},
		{
			name: "group_not_found",
			hcl:  `data "unifidrive_group" "x" { id = "g-missing" }`,
			want: `UniFi OS user group not found`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: providerFactories(),
				Steps: []resource.TestStep{{
					Config:      providerConfigAPIKey(srv) + tc.hcl,
					ExpectError: regexp.MustCompile(tc.want),
				}},
			})
		})
	}
}

func TestIdentitiesContractDriftPartialPage(t *testing.T) {
	srv := startNAS(t)
	srv.InjectRawBody("/proxy/users/api/v2/users", http.StatusOK, `{
		"code": 1,
		"codeS": "SUCCESS",
		"msg": "success",
		"total": 5,
		"data": [{"unique_id": "u-1", "username": "alice"}]
	}`)
	defer srv.ClearFaults()

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{{
			Config:      providerConfigAPIKey(srv) + `data "unifidrive_identities" "all" {}`,
			ExpectError: regexp.MustCompile(`Unexpected UniFi Drive API response \(contract drift\)[\s\S]*partial_inventory`),
		}},
	})
}
