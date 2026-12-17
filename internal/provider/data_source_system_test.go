package provider

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func TestSystemDataSourceAPIKeyAndSession(t *testing.T) {
	t.Parallel()
	modes := []struct {
		name             string
		cfgFn            func(*testnas.Server) string
		wantAuthMode     string
		wantV2Basis      string
		wantDrivesStatus string
		wantDrivesObs    string
		wantDrivesBasis  string
		wantSharedStatus string
		wantSharedManage string
		wantSharedBasis  string
		wantNFSBasis     string
		wantSMBStatus    string
		wantSMBObs       string
		wantSMBManage    string
		wantSMBBasis     string
		wantSNStatus     string
		wantSNManage     string
		wantSNBasis      string
		wantACLStatus    string
		wantACLManage    string
		wantACLBasis     string
	}{
		{
			name:             "api_key",
			cfgFn:            providerConfigAPIKey,
			wantAuthMode:     "api_key",
			wantV2Basis:      "hardware_verified",
			wantDrivesStatus: "requires_session_auth",
			wantDrivesObs:    "false",
			wantDrivesBasis:  "hardware_verified",
			wantSharedStatus: "requires_session_auth",
			wantSharedManage: "false",
			wantSharedBasis:  "inferred",
			wantNFSBasis:     "hardware_verified",
			wantSMBStatus:    "requires_session_auth",
			wantSMBObs:       "false",
			wantSMBManage:    "false",
			wantSMBBasis:     "hardware_verified",
			wantSNStatus:     "requires_session_auth",
			wantSNManage:     "false",
			wantSNBasis:      "hardware_verified",
			wantACLStatus:    "requires_session_auth",
			wantACLManage:    "false",
			wantACLBasis:     "hardware_verified",
		},
		{
			name:             "session",
			cfgFn:            providerConfig,
			wantAuthMode:     "session",
			wantV2Basis:      "hardware_verified",
			wantDrivesStatus: "observable",
			wantDrivesObs:    "true",
			wantDrivesBasis:  "hardware_verified",
			wantSharedStatus: "manageable",
			wantSharedManage: "true",
			wantSharedBasis:  "simulated",
			wantNFSBasis:     "simulated",
			wantSMBStatus:    "observable",
			wantSMBObs:       "true",
			wantSMBManage:    "false",
			wantSMBBasis:     "hardware_verified",
			wantSNStatus:     "manageable",
			wantSNManage:     "true",
			wantSNBasis:      "simulated",
			wantACLStatus:    "manageable",
			wantACLManage:    "true",
			wantACLBasis:     "simulated",
		},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			srv := startNAS(t)
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: providerFactories(),
				Steps: []resource.TestStep{{
					Config: tc.cfgFn(srv) + `data "unifidrive_system" "this" {}`,
					Check: resource.ComposeAggregateTestCheckFunc(
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "model", "UNASPRO"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "name", "UNAS Pro"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "unifi_os_version", "6.0.20"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "drive_version", "4.6.4"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "status", "STATE_RUNNING"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "startup_time", "2026-12-13T03:31:40Z"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "sfp_aggregation", "false"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "cpu_load_percent", "0.02"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "cpu_temperature_c", "54"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "memory_total_kib", "8265408"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "memory_free_kib", "3270976"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "memory_available_kib", "6663680"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "auth_mode", tc.wantAuthMode),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "os_device_state", "setup"),

						// Network interfaces sorted by interface_name: enp0s1 (disconnected, null address/mac), enp0s2 (connected)
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "network_interfaces.#", "2"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "network_interfaces.0.interface", "ethernet"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "network_interfaces.0.interface_name", "enp0s1"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "network_interfaces.0.connected", "false"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "network_interfaces.0.link_speed", ""),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "network_interfaces.0.max_speed", "GbE"),
						resource.TestCheckNoResourceAttr("data.unifidrive_system.this", "network_interfaces.0.address"),
						resource.TestCheckNoResourceAttr("data.unifidrive_system.this", "network_interfaces.0.mac"),

						resource.TestCheckResourceAttr("data.unifidrive_system.this", "network_interfaces.1.interface", "sfp+"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "network_interfaces.1.interface_name", "enp0s2"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "network_interfaces.1.connected", "true"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "network_interfaces.1.link_speed", "10 GbE"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "network_interfaces.1.max_speed", "10 GbE"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "network_interfaces.1.address", "192.0.2.10"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "network_interfaces.1.mac", "02:00:00:00:00:01"),

						// Capabilities map covers all 10 domains.
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.%", "10"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.system_info.status", "observable"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.system_info.observable", "true"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.system_info.manageable", "false"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.system_info.verification_basis", tc.wantV2Basis),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.storage_pools.status", "observable"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.storage_pools.verification_basis", tc.wantV2Basis),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.identities.status", "observable"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.identities.verification_basis", tc.wantV2Basis),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.blacklist.status", "observable"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.blacklist.verification_basis", tc.wantV2Basis),

						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.drives.status", tc.wantDrivesStatus),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.drives.observable", tc.wantDrivesObs),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.drives.manageable", "false"),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.drives.verification_basis", tc.wantDrivesBasis),

						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.shared_drives.status", tc.wantSharedStatus),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.shared_drives.manageable", tc.wantSharedManage),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.shared_drives.verification_basis", tc.wantSharedBasis),

						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.nfs.status", tc.wantSharedStatus),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.nfs.manageable", tc.wantSharedManage),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.nfs.verification_basis", tc.wantNFSBasis),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.smb.status", tc.wantSMBStatus),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.smb.observable", tc.wantSMBObs),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.smb.manageable", tc.wantSMBManage),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.smb.verification_basis", tc.wantSMBBasis),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.snapshots.status", tc.wantSNStatus),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.snapshots.manageable", tc.wantSNManage),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.snapshots.verification_basis", tc.wantSNBasis),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.access_control.status", tc.wantACLStatus),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.access_control.manageable", tc.wantACLManage),
						resource.TestCheckResourceAttr("data.unifidrive_system.this", "capabilities.access_control.verification_basis", tc.wantACLBasis),
					),
				}},
			})
			for _, req := range srv.Requests() {
				if strings.HasPrefix(req.Path, "/proxy/drive/api/v1/") {
					t.Fatalf("data.unifidrive_system must not make speculative Drive v1 calls; saw %s %s", req.Method, req.Path)
				}
			}
			assertNoMutatingHTTPRequests(t, srv, 0)
		})
	}
}

func TestSystemDataSourceOSSystemUnavailableIsNull(t *testing.T) {
	t.Parallel()
	srv := startNAS(t)
	srv.InjectStatus("/api/system", http.StatusNotFound)
	defer srv.ClearFaults()

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps: []resource.TestStep{{
			Config: providerConfigAPIKey(srv) + `data "unifidrive_system" "this" {}`,
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("data.unifidrive_system.this", "model", "UNASPRO"),
				resource.TestCheckNoResourceAttr("data.unifidrive_system.this", "os_device_state"),
			),
		}},
	})
}

func TestSystemDataSourceContractDriftAndMFAGuidance(t *testing.T) {
	t.Parallel()
	t.Run("contract_drift", func(t *testing.T) {
		srv := startNAS(t)
		srv.InjectRawBody("/proxy/drive/api/v2/systems/device-info", http.StatusOK, `{"name":"UNAS Pro"}`)
		defer srv.ClearFaults()

		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: providerFactories(),
			Steps: []resource.TestStep{{
				Config:      providerConfigAPIKey(srv) + `data "unifidrive_system" "this" {}`,
				ExpectError: regexp.MustCompile(`Unexpected UniFi Drive API response \(contract drift\)`),
			}},
		})
	})

	t.Run("mfa_499_guidance", func(t *testing.T) {
		srv := startNAS(t)
		srv.FailLoginWithMFA()
		defer srv.ClearFaults()

		resource.UnitTest(t, resource.TestCase{
			ProtoV6ProviderFactories: providerFactories(),
			Steps: []resource.TestStep{{
				Config:      providerConfig(srv) + `data "unifidrive_system" "this" {}`,
				ExpectError: regexp.MustCompile(`UniFi Drive login requires MFA \(HTTP 499\)[\s\S]*api_key`),
			}},
		})
	})
}
