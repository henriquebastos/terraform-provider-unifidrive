package testnas

// DefaultDrives returns the baseline drive inventory matching upstream client tests.
func DefaultDrives() []Drive {
	return []Drive{
		{
			ID:          "d-personal",
			Name:        "jdoe",
			Type:        "personal",
			Status:      "active",
			Protections: Protections{EncryptionStatus: ""},
		},
		{
			ID:                  "d-docs",
			Name:                "My Docs",
			Type:                "shared",
			Status:              "active",
			Usage:               65536,
			NFSIsolated:         BoolPtr(false),
			Protections:         Protections{EncryptionStatus: "unencrypted"},
			SambaRecycleEnabled: BoolPtr(false),
			Security:            "none",
			ACL:                 &DriveACLInfo{State: "rbac", Status: "idle"},
		},
		{
			ID:                  "d-backups",
			Name:                "backups",
			Type:                "shared",
			Status:              "active",
			Quota:               500,
			Usage:               100 * 1_000_000_000,
			NFSIsolated:         BoolPtr(false),
			Protections:         Protections{EncryptionStatus: "unencrypted"},
			SambaRecycleEnabled: BoolPtr(false),
			Security:            "none",
			ACL:                 &DriveACLInfo{State: "rbac", Status: "idle"},
		},
		{
			ID:                  "d-media",
			Name:                "Media",
			Type:                "shared",
			Status:              "active",
			Usage:               65536,
			NFSIsolated:         BoolPtr(false),
			StoragePoolID:       "pool-1",
			DataSync:            "standard",
			RecordSize:          "128K",
			CompressionLevel:    "lz4",
			Deduplication:       "off",
			Protections:         Protections{EncryptionStatus: "unencrypted"},
			SambaRecycleEnabled: BoolPtr(false),
			Security:            "none",
			ACL:                 &DriveACLInfo{State: "rbac", Status: "idle"},
		},
		{
			ID:                  "d-isolated",
			Name:                "Isolated",
			Type:                "shared",
			Status:              "active",
			Usage:               65536,
			NFSIsolated:         BoolPtr(true),
			Protections:         Protections{EncryptionStatus: "unencrypted"},
			SambaRecycleEnabled: BoolPtr(false),
			Security:            "none",
			ACL:                 &DriveACLInfo{State: "rbac", Status: "idle"},
		},
	}
}

// DefaultNFSSettings returns the baseline NFS client exports matching upstream client tests.
func DefaultNFSSettings() NFSSettings {
	return NFSSettings{
		Connections: []NFSConnection{
			{
				Client:       "192.0.2.20",
				SharedDrives: []NFSSharedDrive{{ID: "d-backups", Permission: "rw"}},
			},
			{
				Client: "192.0.2.10",
				SharedDrives: []NFSSharedDrive{
					{ID: "d-media", Permission: "rw"},
					{ID: "d-isolated", Permission: "rw", NoRootSquash: true},
				},
			},
		},
	}
}

// DefaultDeviceInfo returns the real-shape UNAS Pro 6.0.20 / Drive 4.6.4 metadata.
func DefaultDeviceInfo() DeviceInfo {
	return DeviceInfo{
		Model:           "UNASPRO",
		Name:            "UNAS Pro",
		FirmwareVersion: "6.0.20",
		Version:         "4.6.4",
		Status:          "STATE_RUNNING",
		StartupTime:     "2026-12-13T03:31:40Z",
		FabricID:        "",
		FabricName:      "",
		SFPAggregation:  false,
		CPU: CPUInfo{
			CurrentLoad: 0.02,
			Temperature: 54,
		},
		Memory: MemoryInfo{
			Available: 6663680,
			Free:      3270976,
			Total:     8265408,
		},
		NetworkInterfaces: []NetworkInterface{
			{
				Interface:     "ethernet",
				InterfaceName: "enp0s1",
				Connected:     false,
				LinkSpeed:     "",
				MaxSpeed:      "GbE",
			},
			{
				Interface:     "sfp+",
				InterfaceName: "enp0s2",
				Connected:     true,
				LinkSpeed:     "10 GbE",
				MaxSpeed:      "10 GbE",
				Address:       "192.0.2.10",
				MAC:           "02:00:00:00:00:01",
			},
		},
		USBs: nil,
	}
}

// DefaultOSSystemInfo returns the real-shape UniFi OS GET /api/system payload.
func DefaultOSSystemInfo() OSSystemInfo {
	return OSSystemInfo{
		Name:        "UNAS Pro",
		DeviceState: "setup",
		MAC:         "02:00:00:00:00:01",
		Hardware: OSSystemHardware{
			Shortname: "UNASPRO",
			Name:      "UNAS Pro",
			SerialNo:  "SIM-UNAS-0001",
			UUID:      "55555555-5555-4555-8555-555555555555",
		},
		CloudConnected:      true,
		IsSingleUser:        false,
		IsSSOEnabled:        true,
		RemoteAccessEnabled: false,
	}
}

// DefaultStorageOverview returns the real-shape UNAS Pro 6.0.20 / Drive 4.6.4
// storage inventory: 1 pool ("pool-1", configured raid5 / active raid1 across
// 2 populated 8TB HDD bays and 5 empty bays).
func DefaultStorageOverview() StorageOverview {
	const (
		raidGroupID = "10000001:20000002:30000003:40000004"
		diskSize    = int64(8001563222016)
		poolCap     = int64(7992834523136)
		poolUsage   = int64(2164391936)
	)
	emptyBay := func(slot string) StorageDisk {
		return StorageDisk{
			SlotID:              slot,
			State:               "empty",
			IncompatibleReasons: []string{},
			RiskReasons:         []string{},
		}
	}
	return StorageOverview{
		CacheSlots: []any{},
		Expansions: nil,
		Pools: []StoragePool{
			{
				ID:                 "pool-1",
				Number:             1,
				Status:             "fullyOperational",
				DataStatus:         "fullyOperational",
				InitializingStatus: "successful",
				Type:               "none",
				Capacity:           poolCap,
				Usage:              poolUsage,
				PreferLevel:        "raid5",
				ActiveRAIDGroupID:  raidGroupID,
				RAIDGroups: []RAIDGroup{
					{
						ID:                  raidGroupID,
						Number:              1,
						ConfigLevel:         "raid5",
						CurrentLevel:        "raid1",
						CurrentProtection:   1,
						ExpectedProtection:  1,
						Estimate:            0,
						Progress:            0,
						IsSSDCache:          false,
						RecommendedDiskSize: diskSize,
						RemnantReason:       "",
					},
				},
				DataScrubbing: &DataScrubbing{
					Status:      "idle",
					Estimate:    nil,
					LastTaskRun: nil,
					NextRun:     nil,
					Schedule:    DataScrubbingSchedule{Enabled: false},
				},
			},
		},
		Disks: []StorageDisk{
			{
				SlotID:              "1",
				State:               "optimal",
				Type:                "HDD",
				Model:               "ST8000VN004-3CP101",
				Serial:              "SIM-HDD-SERIAL-0001",
				Firmware:            "SC60",
				Size:                diskSize,
				PoolID:              "pool-1",
				RAIDGroupID:         raidGroupID,
				HealthScore:         5,
				Temperature:         47,
				RPM:                 7200,
				PowerOnHours:        130,
				ATA:                 "ACS-4",
				SATA:                "SATA 3.3",
				SectorFormat:        "512E",
				SMARTTestSupported:  true,
				ReadErrorRate:       216398975,
				IncompatibleReasons: []string{},
				RiskReasons:         []string{},
			},
			{
				SlotID:              "2",
				State:               "optimal",
				Type:                "HDD",
				Model:               "ST8000VN004-3CP101",
				Serial:              "SIM-HDD-SERIAL-0002",
				Firmware:            "SC60",
				Size:                diskSize,
				PoolID:              "pool-1",
				RAIDGroupID:         raidGroupID,
				HealthScore:         5,
				Temperature:         46,
				RPM:                 7200,
				PowerOnHours:        130,
				ATA:                 "ACS-4",
				SATA:                "SATA 3.3",
				SectorFormat:        "512E",
				SMARTTestSupported:  true,
				ReadErrorRate:       216145984,
				IncompatibleReasons: []string{},
				RiskReasons:         []string{},
			},
			emptyBay("3"),
			emptyBay("4"),
			emptyBay("5"),
			emptyBay("6"),
			emptyBay("7"),
		},
	}
}

// DefaultUsers returns baseline synthetic UniFi OS users matching the real
// /proxy/users/api/v2/users payload shape.
func DefaultUsers() []IdentityUser {
	return []IdentityUser{
		{
			UniqueID:          "44444444-4444-4444-8444-444444444444",
			SSOUUID:           "33333333-3333-4333-8333-333333333333",
			Username:          "owner",
			FirstName:         "Console",
			LastName:          "Owner",
			FullName:          "Console Owner",
			Email:             "owner@example.invalid",
			Status:            "ACTIVE",
			UserStatus:        "ACTIVE",
			OnlyLocalAccount:  false,
			LocalAccountExist: true,
			Roles: []IdentityRole{
				{
					UniqueID:   "22222222-2222-4222-8222-222222222222",
					Name:       "Owner",
					SystemRole: true,
					Level:      1,
					CreateTime: "2025-05-17T00:00:00Z",
					UpdateTime: "2025-05-17T00:00:00Z",
				},
			},
			Permissions: map[string][]string{
				"drive.management":       {"admin"},
				"system.management.user": {"admin"},
			},
			Groups: []string{},
		},
		{
			UniqueID:          "66666666-6666-4666-8666-666666666666",
			Username:          "alice",
			FirstName:         "Alice",
			LastName:          "Example",
			FullName:          "Alice Example",
			Email:             "alice@example.invalid",
			Status:            "ACTIVE",
			UserStatus:        "ACTIVE",
			OnlyLocalAccount:  true,
			LocalAccountExist: true,
			Roles: []IdentityRole{
				{
					UniqueID:   "88888888-8888-4888-8888-888888888888",
					Name:       "Member",
					SystemRole: false,
					Level:      10,
				},
			},
			Permissions: map[string][]string{
				"drive.management": {"viewer"},
			},
			Groups: []string{"77777777-7777-4777-8777-777777777777"},
		},
	}
}

// DefaultGroups returns baseline synthetic UniFi OS user groups matching
// /proxy/users/api/v2/user_groups.
func DefaultGroups() []IdentityGroup {
	return []IdentityGroup{
		{
			UniqueID:      "77777777-7777-4777-8777-777777777777",
			Name:          "engineering",
			MemberUserIDs: []string{"66666666-6666-4666-8666-666666666666"},
		},
	}
}

// DefaultBlacklist returns a representative baseline of reserved share names
// returned by GET /proxy/drive/api/v1/blacklist on UNAS Pro.
func DefaultBlacklist() []string {
	return []string{
		"adm",
		"backup",
		"home",
		"homes",
		"nobody",
		"personal-drive",
		"root",
		"sambashare",
		"unifi-drive",
		"users",
	}
}

// DefaultDriveGroups returns baseline synthetic Drive-scoped groups matching
// GET /proxy/drive/api/v1/groups.
func DefaultDriveGroups() []DriveGroupInventory {
	return []DriveGroupInventory{
		{
			ID:      "99999999-9999-4999-8999-999999999999",
			Name:    "Drive Manager",
			Type:    "default",
			UserIDs: []string{"44444444-4444-4444-8444-444444444444"},
		},
	}
}

// DefaultServicesState returns the real-shape Drive 4.6.4 global service flags
// observed on UNAS Pro (UniFi OS 6.0.20 / Drive 4.6.4).
func DefaultServicesState() ServicesState {
	return ServicesState{
		SMBEnabled:                      true,
		SMBPersonalRecycleEnabled:       true,
		SMBPersonalRecycleStatus:        "optimal",
		TimeMachineEnabled:              true,
		NFSEnabled:                      false,
		FileSharingInfoEnabled:          true,
		FileSharingEnabled:              true,
		FileSharingNonAdminGuestUploads: false,
		FileSharingLinks:                []FileSharingLink{},
		ACLEnabled:                      false,
		ACLDefaultOn:                    false,
	}
}

// DefaultDriveSystemInfo returns the real-shape UNAS Pro 6.0.20 / Drive 4.6.4
// payload for GET /proxy/drive/api/v1/systems/info.
func DefaultDriveSystemInfo() DriveSystemInfo {
	var info DriveSystemInfo
	info.Console.Model = "UNASPRO"
	info.Console.Name = "UNAS Pro"
	info.Console.Timezone = "UTC"
	info.FirmwareVersion = "6.0.20"
	info.Version = "4.6.4"
	info.HasInternet = true
	info.RemoteAccessEnabled = true
	info.SSHEnabled = false
	info.Features.AdvancedACL.Management = FeatureSupport{Supported: true}
	info.Features.Drive.CompressionLevel = FeatureSupport{Supported: false}
	info.Features.Drive.DataSync = FeatureSupport{Supported: false}
	info.Features.Drive.Deduplication = FeatureSupport{Supported: false}
	info.Features.Drive.RecordSize = FeatureSupport{Supported: false}
	info.Features.Drive.WORM = FeatureSupport{Supported: false}
	info.Features.FileSharing.GuestUpload = FeatureSupport{Supported: true}
	info.Features.FileSharing.UserNotification = FeatureSupport{Supported: true}
	info.Features.ISCSI.LUNAndHostGroupManagement = FeatureSupport{Supported: false, UnsupportedCode: "E_UNIFI_OS_OUTDATED"}
	info.Features.StorageEncryption.Firmware = FeatureSupport{Supported: true}
	info.ModelSpecs.Encryption = true
	info.ModelSpecs.Storage.FileSystem = "Btrfs"
	info.ModelSpecs.Storage.DisplayableRAIDLevels = []string{"raid1", "raid5", "raid6", "raid10"}
	info.ModelSpecs.Storage.PreferRAIDLevels = []string{"raid5", "raid6", "raid10"}
	info.ModelSpecs.Storage.GlobalHotSpare = true
	info.ModelSpecs.Storage.MultiplePools = true
	info.ModelSpecs.Storage.SlotCount = 7
	info.ModelSpecs.Storage.SSDCache = false
	info.ModelSpecs.Storage.SSDDisk = true
	return info
}
