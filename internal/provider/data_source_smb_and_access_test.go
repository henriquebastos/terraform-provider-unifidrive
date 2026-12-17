package provider

import (
	"fmt"
	"net/http"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func TestSMBSettingsDataSourceSessionAndAPIKeyRejection(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	srv.MutateServices(func(svc *testnas.ServicesState) {
		svc.NFSEnabled = true
		svc.FileSharingNonAdminGuestUploads = true
		svc.FileSharingLinks = []testnas.FileSharingLink{
			{ID: "lnk-1", Type: "public", Path: "/Media/demo", Status: "active"},
		}
		svc.ACLDefaultOn = false
		svc.ACLEnabled = false
	})

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			{
				Config: providerConfig(srv) + `data "unifidrive_smb_settings" "this" {}`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("data.unifidrive_smb_settings.this", "smb_enabled", "true"),
					resource.TestCheckResourceAttr("data.unifidrive_smb_settings.this", "personal_drive_recycle_enabled", "true"),
					resource.TestCheckResourceAttr("data.unifidrive_smb_settings.this", "time_machine_enabled", "true"),
					resource.TestCheckResourceAttr("data.unifidrive_smb_settings.this", "nfs_enabled", "true"),
					resource.TestCheckResourceAttr("data.unifidrive_smb_settings.this", "file_sharing_enabled", "true"),
					resource.TestCheckResourceAttr("data.unifidrive_smb_settings.this", "guest_uploads_enabled", "true"),
					resource.TestCheckResourceAttr("data.unifidrive_smb_settings.this", "public_link_count", "1"),
					resource.TestCheckResourceAttr("data.unifidrive_smb_settings.this", "advanced_acl_enabled", "false"),
					resource.TestCheckResourceAttr("data.unifidrive_smb_settings.this", "advanced_acl_default_on", "false"),
				),
			},
			{
				Config:      providerConfigAPIKey(srv) + `data "unifidrive_smb_settings" "this" {}`,
				ExpectError: regexp.MustCompile(`Authentication mode unsupported`),
			},
		},
	})
	assertNoMutatingHTTPRequests(t, srv, 0)
}

func TestSharedDriveAccessDataSourceAndEnrichedDrives(t *testing.T) {
	t.Parallel()
	const (
		ownerID    = "44444444-4444-4444-8444-444444444444"
		aliceID    = "66666666-6666-4666-8666-666666666666"
		engGroupID = "77777777-7777-4777-8777-777777777777"
	)
	srv := startNAS(t)
	srv.MutateDrive("d-media", func(d *testnas.Drive) {
		d.Usage = 123456
		d.SambaRecycleEnabled = testnas.BoolPtr(true)
		d.Role = "admin"
		d.Members = []testnas.DriveMember{{ID: aliceID, Role: "viewer"}}
		d.Groups = []testnas.DriveGroup{{ID: engGroupID, Role: "editor"}}
		d.ACL = &testnas.DriveACLInfo{State: "rbac", Status: "idle"}
	})
	srv.MutateServices(func(svc *testnas.ServicesState) {
		svc.NFSEnabled = true
		svc.FileSharingLinks = []testnas.FileSharingLink{
			{ID: "lnk-media", Type: "public", Path: "/Media/releases", UploadEnabled: false, HasPassword: true, Status: "active"},
		}
	})

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{
			{
				Config: providerConfig(srv) + `
data "unifidrive_shared_drive_access" "media" {
  shared_drive_id = "d-media"
}
data "unifidrive_drives" "all" {}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("data.unifidrive_shared_drive_access.media", "direct_users.#", "1"),
					resource.TestCheckResourceAttr("data.unifidrive_shared_drive_access.media", "direct_users.0.user_id", aliceID),
					resource.TestCheckResourceAttr("data.unifidrive_shared_drive_access.media", "direct_users.0.role", "viewer"),
					resource.TestCheckResourceAttr("data.unifidrive_shared_drive_access.media", "direct_groups.#", "1"),
					resource.TestCheckResourceAttr("data.unifidrive_shared_drive_access.media", "direct_groups.0.group_id", engGroupID),
					resource.TestCheckResourceAttr("data.unifidrive_shared_drive_access.media", "direct_groups.0.role", "editor"),
					resource.TestCheckResourceAttr("data.unifidrive_shared_drive_access.media", "effective_users.#", "2"),
					resource.TestCheckResourceAttr("data.unifidrive_shared_drive_access.media", "implicit_admin_ids.0", ownerID),
					resource.TestCheckResourceAttr("data.unifidrive_shared_drive_access.media", "nfs_exports.#", "1"),
					resource.TestCheckResourceAttr("data.unifidrive_shared_drive_access.media", "nfs_exports.0.client", "192.0.2.10"),
					resource.TestCheckResourceAttr("data.unifidrive_shared_drive_access.media", "public_links.#", "1"),
					resource.TestCheckResourceAttr("data.unifidrive_shared_drive_access.media", "public_links.0.id", "lnk-media"),
					resource.TestCheckResourceAttr("data.unifidrive_shared_drive_access.media", "public_links.0.has_password", "true"),
					resource.TestCheckResourceAttr("data.unifidrive_shared_drive_access.media", "smb_enabled", "true"),
					resource.TestCheckResourceAttr("data.unifidrive_shared_drive_access.media", "nfs_enabled", "true"),
					resource.TestCheckResourceAttr("data.unifidrive_shared_drive_access.media", "time_machine_enabled", "true"),
					resource.TestCheckResourceAttr("data.unifidrive_shared_drive_access.media", "advanced_acl_enabled", "false"),
					resource.TestCheckResourceAttr("data.unifidrive_shared_drive_access.media", "exclusivity_verifiable", "true"),
					resource.TestCheckResourceAttr("data.unifidrive_shared_drive_access.media", "unverifiable_channels.#", "0"),

					// Enriched data.unifidrive_drives for Media (index 1: Isolated, Media, backups, jdoe).
					resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.1.name", "Media"),
					resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.1.usage_bytes", "123456"),
					resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.1.samba_recycle_enabled", "true"),
					resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.1.member_count", "1"),
					resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.1.role", "admin"),
					resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.1.members.0.user_id", aliceID),
					resource.TestCheckResourceAttr("data.unifidrive_drives.all", "drives.1.groups.0.group_id", engGroupID),
				),
			},
			// Unreadable links channel marks exclusivity_verifiable = false with explicit unverifiable_channels entry.
			{
				PreConfig: func() {
					srv.InjectStatus("/proxy/drive/api/v1/file-sharing/links", http.StatusForbidden)
				},
				Config: providerConfig(srv) + `
data "unifidrive_shared_drive_access" "media" {
  shared_drive_id = "d-media"
}
`,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("data.unifidrive_shared_drive_access.media", "exclusivity_verifiable", "false"),
					resource.TestCheckResourceAttr("data.unifidrive_shared_drive_access.media", "unverifiable_channels.0", "file_sharing:links_unreadable"),
				),
			},
		},
	})
	_ = fmt.Sprint()
}
