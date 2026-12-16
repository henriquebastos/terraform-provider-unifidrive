package client

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
)

// DriveDigest returns a deterministic SHA-256 digest of a Drive's state for
// optimistic concurrency / TOCTOU precondition checks.
func DriveDigest(d Drive) string {
	type canonicalDrive struct {
		ID               string      `json:"id"`
		Name             string      `json:"name"`
		Type             string      `json:"type"`
		Status           string      `json:"status"`
		Quota            int64       `json:"quota"`
		NFSIsolated      *bool       `json:"nfsIsolated"`
		Protections      Protections `json:"protections"`
		StoragePoolID    string      `json:"storagePoolId"`
		DataSync         string      `json:"dataSync"`
		RecordSize       string      `json:"recordSize"`
		CompressionLevel string      `json:"compressionLevel"`
		Deduplication    string      `json:"deduplication"`
	}
	return canonicalSHA256(canonicalDrive{
		ID:               d.ID,
		Name:             d.Name,
		Type:             d.Type,
		Status:           d.Status,
		Quota:            d.Quota,
		NFSIsolated:      d.NFSIsolated,
		Protections:      d.Protections,
		StoragePoolID:    d.StoragePoolID,
		DataSync:         d.DataSync,
		RecordSize:       d.RecordSize,
		CompressionLevel: d.CompressionLevel,
		Deduplication:    d.Deduplication,
	})
}

// NFSDigest returns a deterministic SHA-256 digest of NFSSettings, sorting
// connections and shared drives so identical NAS configurations always yield
// the same digest regardless of wire ordering or volatile read-only fields.
func NFSDigest(n NFSSettings) string {
	type canonicalShare struct {
		ID           string `json:"id"`
		Permission   string `json:"permission"`
		NoRootSquash bool   `json:"noRootSquash"`
	}
	type canonicalConn struct {
		Client       string           `json:"client"`
		Async        bool             `json:"async"`
		SharedDrives []canonicalShare `json:"sharedDrives"`
	}

	conns := make([]canonicalConn, 0, len(n.Connections))
	for _, c := range n.Connections {
		shares := make([]canonicalShare, 0, len(c.SharedDrives))
		for _, sd := range c.SharedDrives {
			shares = append(shares, canonicalShare{
				ID:           strings.TrimSpace(sd.ID),
				Permission:   strings.TrimSpace(sd.Permission),
				NoRootSquash: sd.NoRootSquash,
			})
		}
		sort.Slice(shares, func(i, j int) bool {
			if shares[i].ID != shares[j].ID {
				return shares[i].ID < shares[j].ID
			}
			if shares[i].Permission != shares[j].Permission {
				return shares[i].Permission < shares[j].Permission
			}
			return !shares[i].NoRootSquash && shares[j].NoRootSquash
		})
		conns = append(conns, canonicalConn{
			Client:       normalize(c.Client),
			Async:        c.Async,
			SharedDrives: shares,
		})
	}
	sort.Slice(conns, func(i, j int) bool {
		if conns[i].Client != conns[j].Client {
			return conns[i].Client < conns[j].Client
		}
		return !conns[i].Async && conns[j].Async
	})
	return canonicalSHA256(struct {
		Connections []canonicalConn `json:"connections"`
	}{Connections: conns})
}

func canonicalSHA256(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic("unifidrive: canonical digest marshal failed: " + err.Error())
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}
