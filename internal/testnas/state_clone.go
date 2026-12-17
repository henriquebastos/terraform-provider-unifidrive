package testnas

import (
	"encoding/json"
	"slices"
)

func cloneDrive(d Drive) Drive {
	if d.NFSIsolated != nil {
		v := *d.NFSIsolated
		d.NFSIsolated = &v
	}
	if d.Protections.SnapshotEnabled != nil {
		v := *d.Protections.SnapshotEnabled
		d.Protections.SnapshotEnabled = &v
	}
	if d.Protections.RemoteBackupEnabled != nil {
		v := *d.Protections.RemoteBackupEnabled
		d.Protections.RemoteBackupEnabled = &v
	}
	if d.SambaRecycleEnabled != nil {
		v := *d.SambaRecycleEnabled
		d.SambaRecycleEnabled = &v
	}
	if d.EncryptionMigrating != nil {
		v := *d.EncryptionMigrating
		d.EncryptionMigrating = &v
	}
	if d.ACL != nil {
		a := *d.ACL
		d.ACL = &a
	}
	d.Members = slices.Clone(d.Members)
	d.Groups = slices.Clone(d.Groups)
	if d.Snapshot != nil {
		sc := *d.Snapshot
		sc.Records = slices.Clone(d.Snapshot.Records)
		d.Snapshot = &sc
	}
	return d
}

func cloneDriveGroups(in []DriveGroupInventory) []DriveGroupInventory {
	out := make([]DriveGroupInventory, len(in))
	for i, g := range in {
		g.UserIDs = slices.Clone(g.UserIDs)
		out[i] = g
	}
	return out
}

func cloneServicesState(in ServicesState) ServicesState {
	out := in
	out.FileSharingLinks = make([]FileSharingLink, len(in.FileSharingLinks))
	for i, l := range in.FileSharingLinks {
		if l.AccessLimit != nil {
			v := *l.AccessLimit
			l.AccessLimit = &v
		}
		out.FileSharingLinks[i] = l
	}
	return out
}

func cloneDriveSystemInfo(in DriveSystemInfo) DriveSystemInfo {
	out := in
	out.ModelSpecs.Storage.DisplayableRAIDLevels = slices.Clone(in.ModelSpecs.Storage.DisplayableRAIDLevels)
	out.ModelSpecs.Storage.PreferRAIDLevels = slices.Clone(in.ModelSpecs.Storage.PreferRAIDLevels)
	return out
}

func cloneDrives(in []Drive) []Drive {
	out := make([]Drive, len(in))
	for i, d := range in {
		out[i] = cloneDrive(d)
	}
	return out
}

func cloneNFS(in NFSSettings) NFSSettings {
	if in.Connections == nil {
		return NFSSettings{}
	}
	out := NFSSettings{Connections: make([]NFSConnection, len(in.Connections))}
	for i, c := range in.Connections {
		conn := NFSConnection{
			Client:       c.Client,
			Async:        c.Async,
			SharedDrives: slices.Clone(c.SharedDrives),
		}
		if conn.SharedDrives == nil {
			conn.SharedDrives = []NFSSharedDrive{}
		}
		out.Connections[i] = conn
	}
	return out
}

func cloneDeviceInfo(in DeviceInfo) DeviceInfo {
	out := in
	out.NetworkInterfaces = slices.Clone(in.NetworkInterfaces)
	out.USBs = cloneAny(in.USBs)
	return out
}

func cloneStorageOverview(in StorageOverview) StorageOverview {
	out := StorageOverview{
		CacheSlots: cloneSliceAny(in.CacheSlots),
		Expansions: cloneAny(in.Expansions),
		Pools:      make([]StoragePool, len(in.Pools)),
		Disks:      make([]StorageDisk, len(in.Disks)),
	}
	if in.CacheSlots == nil {
		out.CacheSlots = []any{}
	}
	for i, p := range in.Pools {
		p.RAIDGroups = slices.Clone(p.RAIDGroups)
		if p.DataScrubbing != nil {
			ds := *p.DataScrubbing
			ds.Estimate = cloneAny(ds.Estimate)
			ds.LastTaskRun = cloneAny(ds.LastTaskRun)
			ds.NextRun = cloneAny(ds.NextRun)
			p.DataScrubbing = &ds
		}
		out.Pools[i] = p
	}
	for i, d := range in.Disks {
		d.IncompatibleReasons = slices.Clone(d.IncompatibleReasons)
		d.RiskReasons = slices.Clone(d.RiskReasons)
		out.Disks[i] = d
	}
	return out
}

func cloneUsers(in []IdentityUser) []IdentityUser {
	out := make([]IdentityUser, len(in))
	for i, u := range in {
		u.Roles = slices.Clone(u.Roles)
		u.Groups = slices.Clone(u.Groups)
		if u.Permissions != nil {
			perms := make(map[string][]string, len(u.Permissions))
			for k, vals := range u.Permissions {
				perms[k] = slices.Clone(vals)
			}
			u.Permissions = perms
		}
		out[i] = u
	}
	return out
}

func cloneGroups(in []IdentityGroup) []IdentityGroup {
	out := make([]IdentityGroup, len(in))
	for i, g := range in {
		g.MemberUserIDs = slices.Clone(g.MemberUserIDs)
		out[i] = g
	}
	return out
}

func cloneAny(v any) any {
	if v == nil {
		return nil
	}
	switch typed := v.(type) {
	case bool, string,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64,
		float32, float64:
		return typed
	case map[string]any:
		return cloneMapAny(typed)
	case []any:
		return cloneSliceAny(typed)
	case []string:
		return slices.Clone(typed)
	default:
		// Deep-copy arbitrary JSON-encodable maps, slices, structs, or pointers
		// so post-construction caller mutation cannot race with HTTP encoding.
		b, err := json.Marshal(v)
		if err != nil {
			return v
		}
		var out any
		if err := json.Unmarshal(b, &out); err != nil {
			return v
		}
		return out
	}
}

func cloneMapAny(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = cloneAny(v)
	}
	return out
}

func cloneSliceAny(in []any) []any {
	if in == nil {
		return nil
	}
	out := make([]any, len(in))
	for i, v := range in {
		out[i] = cloneAny(v)
	}
	return out
}

func cloneCreatePayloads(in []map[string]any) []map[string]any {
	out := make([]map[string]any, len(in))
	for i, m := range in {
		out[i] = cloneMapAny(m)
	}
	return out
}
