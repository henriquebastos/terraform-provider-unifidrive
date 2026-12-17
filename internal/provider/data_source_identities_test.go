package provider

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func TestIdentitiesDataSourcesAPIKeyAndSession(t *testing.T) {
	t.Parallel()
	modes := []struct {
		name  string
		cfgFn func(*testnas.Server) string
	}{
		{"api_key", providerConfigAPIKey},
		{"session", providerConfig},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			groups := append(testnas.DefaultGroups(), testnas.IdentityGroup{
				UniqueID:      "99999999-9999-4999-8999-999999999999",
				Name:          "empty_team",
				MemberUserIDs: []string{},
			})
			srv := startNAS(t, testnas.WithGroups(groups))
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

						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.1.id", "66666666-6666-4666-8666-666666666666"),
						resource.TestCheckNoResourceAttr("data.unifidrive_identities.all", "users.1.sso_uuid"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.1.username", "alice"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.1.display_name", "Alice Example"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.1.only_local_account", "true"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.1.drive_permissions.0", "viewer"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.1.is_drive_admin", "false"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.1.group_ids.#", "1"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "users.1.group_ids.0", "77777777-7777-4777-8777-777777777777"),

						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "groups.#", "2"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "groups.0.id", "77777777-7777-4777-8777-777777777777"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "groups.0.name", "engineering"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "groups.0.member_user_ids.#", "1"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "groups.0.member_user_ids.0", "66666666-6666-4666-8666-666666666666"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "groups.1.id", "99999999-9999-4999-8999-999999999999"),
						resource.TestCheckResourceAttr("data.unifidrive_identities.all", "groups.1.name", "empty_team"),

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
					ConfigStateChecks: []statecheck.StateCheck{
						// Typed empty-list checks fail if lists are null instead of [].
						statecheck.ExpectKnownValue("data.unifidrive_identities.all", tfjsonpath.New("users").AtSliceIndex(0).AtMapKey("group_ids"), knownvalue.ListSizeExact(0)),
						statecheck.ExpectKnownValue("data.unifidrive_identities.all", tfjsonpath.New("groups").AtSliceIndex(1).AtMapKey("member_user_ids"), knownvalue.ListSizeExact(0)),
						statecheck.ExpectKnownValue("data.unifidrive_user.by_id", tfjsonpath.New("group_ids"), knownvalue.ListSizeExact(0)),
					},
				}},
			})
			assertNoMutatingHTTPRequests(t, srv, 0)
		})
	}
}

func TestIdentitiesLookupValidationAndErrors(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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

// Failed UniFi Users responses (HTTP 409, HTTP 404, non-success envelope) must
// never misclassify server HTTP errors as local lookup ambiguity/not-found and
// must suppress untrusted server text containing personal names, usernames,
// emails, or configured credentials.
func TestIdentitiesServerErrorsSuppressPIIAndAvoidMisclassification(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv := startNAS(t)
	ps := configuredProtoServer(t, srv)

	schemaResp, err := ps.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	userType := schemaResp.DataSourceSchemas["unifidrive_user"].Block.ValueType()
	userObjT := mustType[tftypes.Object](t, userType)
	mkUserCfg := func() *tfprotov6.DynamicValue {
		vals := make(map[string]tftypes.Value, len(userObjT.AttributeTypes))
		for k, at := range userObjT.AttributeTypes {
			vals[k] = tftypes.NewValue(at, nil)
		}
		vals["username"] = tftypes.NewValue(tftypes.String, "alice")
		return mustDynamicValue(t, userType, tftypes.NewValue(userType, vals))
	}

	const (
		piiFullName = "Jane Q. Private"
		piiUsername = "jprivate_acct"
		piiEmail    = "jane.private@example.invalid"
	)
	piiSecrets := []string{piiFullName, piiUsername, piiEmail, testnas.DefaultPassword}

	cases := []struct {
		name        string
		status      int
		body        string
		wantSummary string
		forbidSum   string
	}{
		{
			name:        "server_409_not_ambiguous_lookup",
			status:      http.StatusConflict,
			body:        `{"err":{"code":"SYNC_BUSY","msg":"conflict for ` + piiFullName + ` (` + piiUsername + `, ` + piiEmail + `) pw=` + testnas.DefaultPassword + `"}}`,
			wantSummary: "UniFi Drive conflict",
			forbidSum:   "Ambiguous UniFi OS user lookup",
		},
		{
			name:        "server_404_not_local_user_not_found",
			status:      http.StatusNotFound,
			body:        `{"err":{"code":"ROUTE_MISSING","msg":"missing route for ` + piiFullName + ` ` + piiEmail + ` ` + testnas.DefaultPassword + `"}}`,
			wantSummary: "UniFi Drive endpoint or resource not found",
			forbidSum:   "UniFi OS user not found",
		},
		{
			name:        "envelope_error_suppresses_pii",
			status:      http.StatusOK,
			body:        `{"code":5001,"codeS":"ERR_FAIL","msg":"failed for ` + piiFullName + ` (` + piiUsername + `, ` + piiEmail + `) ` + testnas.DefaultPassword + `","data":[]}`,
			wantSummary: "Unexpected UniFi Drive API response (contract drift)",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv.InjectRawBody("/proxy/users/api/v2/users", tc.status, tc.body)
			defer srv.ClearFaults()

			resp, err := ps.ReadDataSource(ctx, &tfprotov6.ReadDataSourceRequest{
				TypeName: "unifidrive_user",
				Config:   mkUserCfg(),
			})
			if err != nil {
				t.Fatalf("ReadDataSource rpc err: %v", err)
			}
			if !diagHasErrorContaining(resp.Diagnostics, tc.wantSummary) {
				t.Fatalf("expected summary %q, got: %+v", tc.wantSummary, resp.Diagnostics)
			}
			for _, d := range resp.Diagnostics {
				if tc.forbidSum != "" && strings.Contains(d.Summary, tc.forbidSum) {
					t.Fatalf("misclassified server error as %q: %+v", tc.forbidSum, d)
				}
				full := d.Summary + "\n" + d.Detail
				for _, bad := range piiSecrets {
					if strings.Contains(full, bad) {
						t.Fatalf("identity diagnostic leaked %q:\n%s", bad, full)
					}
				}
			}
		})
	}
}
