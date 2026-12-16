package client

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

func loadGoldenFixture(t *testing.T, name string) string {
	t.Helper()
	p := filepath.Join("..", "..", "testdata", "fixtures", "unas-pro-6.0.20-drive-4.6.4", "api-key", "fixtures", name)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read golden fixture %s: %v", p, err)
	}
	return string(b)
}

func TestGetDeviceInfoGoldenFixtureAndAuthModes(t *testing.T) {
	fixture := loadGoldenFixture(t, "v2_device_info.json")
	srv := testnas.New(t)
	srv.InjectRawBody("/proxy/drive/api/v2/systems/device-info", http.StatusOK, fixture)

	apiClient, err := New(Config{URL: srv.URL(), APIKey: testnas.DefaultAPIKey, CAPEM: srv.CAPEM()})
	if err != nil {
		t.Fatal(err)
	}
	sessionClient := newTestClient(t, srv, testnas.DefaultPassword)

	for _, tc := range []struct {
		name string
		c    *Client
	}{
		{"api_key", apiClient},
		{"session", sessionClient},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info, err := tc.c.GetDeviceInfo(context.Background())
			if err != nil {
				t.Fatalf("GetDeviceInfo: %v", err)
			}
			if info.Model != "UNASPRO" || info.Name != "UNAS Pro" || info.FirmwareVersion != "6.0.20" || info.Version != "4.6.4" {
				t.Fatalf("unexpected device identity: %+v", info)
			}
			if info.Status != "STATE_RUNNING" || info.StartupTime != "2026-12-13T03:31:40Z" || info.SFPAggregation {
				t.Fatalf("unexpected status/timing: %+v", info)
			}
			if info.CPU.CurrentLoad != 0.02 || info.CPU.Temperature != 54 {
				t.Fatalf("unexpected CPU: %+v", info.CPU)
			}
			if info.Memory.Total != 8265408 || info.Memory.Available != 6663680 || info.Memory.Free != 3270976 {
				t.Fatalf("unexpected Memory: %+v", info.Memory)
			}
			if len(info.NetworkInterfaces) != 2 {
				t.Fatalf("expected 2 network interfaces, got %d", len(info.NetworkInterfaces))
			}
			if info.NetworkInterfaces[0].InterfaceName != "enp0s1" || info.NetworkInterfaces[0].Connected {
				t.Fatalf("unexpected NIC[0]: %+v", info.NetworkInterfaces[0])
			}
			if info.NetworkInterfaces[1].Interface != "sfp+" || !info.NetworkInterfaces[1].Connected || info.NetworkInterfaces[1].LinkSpeed != "10 GbE" {
				t.Fatalf("unexpected NIC[1]: %+v", info.NetworkInterfaces[1])
			}
		})
	}
}

func TestGetDeviceInfoContractDrift(t *testing.T) {
	srv := testnas.New(t)
	srv.InjectRawBody("/proxy/drive/api/v2/systems/device-info", http.StatusOK, `{"name":"UNAS Pro"}`)

	c, err := New(Config{URL: srv.URL(), APIKey: testnas.DefaultAPIKey, CAPEM: srv.CAPEM()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetDeviceInfo(context.Background()); !IsKind(err, KindContractDrift) {
		t.Fatalf("expected KindContractDrift for incomplete device-info, got %v", err)
	}
}

func TestGetOSSystemBothAuthModesAndRawJSON(t *testing.T) {
	srv := testnas.New(t)
	// Include a top-level "type" key to verify callRaw does not misinterpret it
	// as a Drive {type, err, data} envelope.
	srv.InjectRawBody("/api/system", http.StatusOK, `{
		"type": "UNASPRO",
		"name": "UNAS Pro",
		"deviceState": "setup",
		"mac": "02:00:00:00:00:01",
		"cloudConnected": true,
		"isSingleUser": false,
		"isSsoEnabled": true,
		"remoteAccessEnabled": false,
		"hardware": {
			"shortname": "UNASPRO",
			"name": "UNAS Pro"
		}
	}`)

	apiClient, err := New(Config{URL: srv.URL(), APIKey: testnas.DefaultAPIKey, CAPEM: srv.CAPEM()})
	if err != nil {
		t.Fatal(err)
	}
	sessionClient := newTestClient(t, srv, testnas.DefaultPassword)

	for _, c := range []*Client{apiClient, sessionClient} {
		sys, err := c.GetOSSystem(context.Background())
		if err != nil {
			t.Fatalf("GetOSSystem (%s): %v", c.AuthMode(), err)
		}
		if sys.Name != "UNAS Pro" || sys.DeviceState != "setup" || sys.Hardware.Shortname != "UNASPRO" || !sys.IsSSOEnabled {
			t.Fatalf("unexpected OSSystemInfo: %+v", sys)
		}
	}

	// Empty JSON object fails closed with KindContractDrift.
	srv.InjectRawBody("/api/system", http.StatusOK, `{}`)
	if _, err := apiClient.GetOSSystem(context.Background()); !IsKind(err, KindContractDrift) {
		t.Fatalf("expected KindContractDrift for empty /api/system, got %v", err)
	}
}

func TestProbeCapabilitiesSingleFlightCachingAndHonestMatrix(t *testing.T) {
	srv := testnas.New(t)
	apiClient, err := New(Config{URL: srv.URL(), APIKey: testnas.DefaultAPIKey, CAPEM: srv.CAPEM()})
	if err != nil {
		t.Fatal(err)
	}

	// Concurrent calls must deduplicate into exactly ONE device-info GET and
	// NEVER issue speculative 403/500 probes against v1 routes.
	const callers = 16
	var wg sync.WaitGroup
	results := make([]Capabilities, callers)
	errs := make([]error, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = apiClient.ProbeCapabilities(context.Background())
		}(i)
	}
	wg.Wait()

	for i, e := range errs {
		if e != nil {
			t.Fatalf("caller %d failed: %v", i, e)
		}
	}
	if reqs := srv.Requests(); len(reqs) != 1 || reqs[0].Path != "/proxy/drive/api/v2/systems/device-info" {
		t.Fatalf("expected exactly 1 device-info request, got %+v", reqs)
	}

	caps := results[0]
	if caps.AuthMode != AuthModeAPIKey || caps.Model != "UNASPRO" || caps.FirmwareVersion != "6.0.20" || caps.DriveVersion != "4.6.4" {
		t.Fatalf("unexpected capabilities header: %+v", caps)
	}
	wantAPIKey := map[string]CapabilityStatus{
		"system_info":    CapabilityObservable,
		"storage_pools":  CapabilityObservable,
		"identities":     CapabilityObservable,
		"blacklist":      CapabilityObservable,
		"drives":         CapabilityRequiresSessionAuth,
		"shared_drives":  CapabilityRequiresSessionAuth,
		"nfs":            CapabilityRequiresSessionAuth,
		"smb":            CapabilityRequiresSessionAuth,
		"snapshots":      CapabilityRequiresSessionAuth,
		"access_control": CapabilityRequiresSessionAuth,
	}
	if len(caps.Domains) != len(wantAPIKey) {
		t.Fatalf("domain count = %d, want %d: %+v", len(caps.Domains), len(wantAPIKey), caps.Domains)
	}
	for domain, want := range wantAPIKey {
		if got := caps.Domains[domain].Status; got != want {
			t.Errorf("api_key domain %q = %q, want %q", domain, got, want)
		}
	}

	// Mutating returned map must not corrupt cached capabilities, and subsequent
	// calls must hit the cache with zero additional HTTP requests.
	caps.Domains["drives"] = DomainCapability{Status: CapabilityManageable}
	caps2, err := apiClient.ProbeCapabilities(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if caps2.Domains["drives"].Status != CapabilityRequiresSessionAuth {
		t.Fatalf("cache was mutated by caller: %+v", caps2.Domains["drives"])
	}
	if len(srv.Requests()) != 1 {
		t.Fatalf("expected cached ProbeCapabilities to make 0 extra HTTP requests, total=%d", len(srv.Requests()))
	}

	// Session mode capabilities distinguish observable, manageable, and unverified.
	sessionClient := newTestClient(t, srv, testnas.DefaultPassword)
	sCaps, err := sessionClient.ProbeCapabilities(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	wantSession := map[string]CapabilityStatus{
		"system_info":    CapabilityObservable,
		"storage_pools":  CapabilityObservable,
		"identities":     CapabilityObservable,
		"blacklist":      CapabilityObservable,
		"drives":         CapabilityObservable,
		"shared_drives":  CapabilityManageable,
		"nfs":            CapabilityManageable,
		"smb":            CapabilityUnverified,
		"snapshots":      CapabilityUnverified,
		"access_control": CapabilityUnverified,
	}
	for domain, want := range wantSession {
		if got := sCaps.Domains[domain].Status; got != want {
			t.Errorf("session domain %q = %q, want %q", domain, got, want)
		}
	}
}

func TestProbeCapabilitiesDoesNotCacheErrors(t *testing.T) {
	srv := testnas.New(t)
	srv.InjectStatus("/proxy/drive/api/v2/systems/device-info", http.StatusServiceUnavailable)

	c, err := New(Config{URL: srv.URL(), APIKey: testnas.DefaultAPIKey, CAPEM: srv.CAPEM()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ProbeCapabilities(context.Background()); !IsKind(err, KindUnavailable) {
		t.Fatalf("expected KindUnavailable on 503, got %v", err)
	}

	srv.ClearFaults()
	caps, err := c.ProbeCapabilities(context.Background())
	if err != nil {
		t.Fatalf("expected retry after transient 503 to succeed, got %v", err)
	}
	if caps.Model != "UNASPRO" {
		t.Fatalf("unexpected recovered capabilities: %+v", caps)
	}
}
