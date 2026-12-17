package client

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

func loadSessionFixture(t *testing.T, rel string) string {
	t.Helper()
	p := filepath.Join("..", "..", "testdata", "fixtures", "unas-pro-6.0.20-drive-4.6.4", "session", rel)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read session golden fixture %s: %v", p, err)
	}
	return string(b)
}

func TestGetDriveSystemInfoGoldenFixtureAndAuthModes(t *testing.T) {
	t.Parallel()
	fixture := loadSessionFixture(t, filepath.Join("extra", "v1_systems_info.json"))
	srv := testnas.New(t)
	srv.InjectRawBody("/proxy/drive/api/v1/systems/info", http.StatusOK, fixture)

	sessionClient := newTestClient(t, srv, testnas.DefaultPassword)
	info, err := sessionClient.GetDriveSystemInfo(context.Background())
	if err != nil {
		t.Fatalf("GetDriveSystemInfo: %v", err)
	}
	if info.FileSystem != "Btrfs" || info.ModelSpecs.Storage.FileSystem != "Btrfs" {
		t.Fatalf("expected Btrfs filesystem, got %q / %q", info.FileSystem, info.ModelSpecs.Storage.FileSystem)
	}
	if info.Version != "4.6.4" || info.FirmwareVersion != "6.0.20" || info.Console.Model != "UNASPRO" {
		t.Fatalf("unexpected version/console metadata: %+v", info)
	}
	if !info.Features.AdvancedACL.Management.Supported {
		t.Fatal("expected advancedACL.management.supported = true")
	}
	if !info.Features.StorageEncryption.Firmware.Supported {
		t.Fatal("expected storageEncryption.firmware.supported = true")
	}
	if !info.Features.FileSharing.GuestUpload.Supported {
		t.Fatal("expected fileSharing.guestUpload.supported = true")
	}
	if info.Features.Drive.CompressionLevel.Supported ||
		info.Features.Drive.DataSync.Supported ||
		info.Features.Drive.Deduplication.Supported ||
		info.Features.Drive.RecordSize.Supported ||
		info.Features.Drive.WORM.Supported {
		t.Fatalf("expected ZFS-only drive features to be false on Btrfs UNAS Pro: %+v", info.Features.Drive)
	}
	if info.Features.ISCSI.LUNAndHostGroupManagement.Supported || info.Features.ISCSI.LUNAndHostGroupManagement.UnsupportedCode != "E_UNIFI_OS_OUTDATED" {
		t.Fatalf("unexpected iSCSI feature flag: %+v", info.Features.ISCSI)
	}

	// API key mode is rejected with KindAuthModeUnsupported (session-only route).
	apiClient, err := New(Config{URL: srv.URL(), APIKey: testnas.DefaultAPIKey, CAPEM: srv.CAPEM()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := apiClient.GetDriveSystemInfo(context.Background()); !IsKind(err, KindAuthModeUnsupported) {
		t.Fatalf("expected KindAuthModeUnsupported under api_key, got %v", err)
	}

	// Contract drift: missing required fileSystem or version fails closed.
	srv.InjectRawBody("/proxy/drive/api/v1/systems/info", http.StatusOK, `{"type":"single","err":null,"data":{"version":"4.6.4","modelSpecs":{"storage":{}}}}`)
	if _, err := sessionClient.GetDriveSystemInfo(context.Background()); !IsKind(err, KindContractDrift) {
		t.Fatalf("expected KindContractDrift when fileSystem missing, got %v", err)
	}
}

func TestGetDeviceInfoGoldenFixtureAndAuthModes(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

	// Empty, name-only, or error-shaped JSON objects fail closed with KindContractDrift.
	for _, tc := range []struct {
		name string
		body string
	}{
		{"empty", `{}`},
		{"name_only_error", `{"name":"Error"}`},
		{"error_shaped", `{"code":500,"message":"internal error"}`},
		{"device_state_without_identity", `{"deviceState":"setup"}`},
	} {
		srv.InjectRawBody("/api/system", http.StatusOK, tc.body)
		if _, err := apiClient.GetOSSystem(context.Background()); !IsKind(err, KindContractDrift) {
			t.Fatalf("%s: expected KindContractDrift for %s, got %v", tc.name, tc.body, err)
		}
	}
}

func TestProbeCapabilitiesSingleFlightCachingAndHonestMatrix(t *testing.T) {
	t.Parallel()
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
		"smb":            CapabilityObservable,
		"snapshots":      CapabilityManageable,
		"access_control": CapabilityManageable,
	}
	for domain, want := range wantSession {
		if got := sCaps.Domains[domain].Status; got != want {
			t.Errorf("session domain %q = %q, want %q", domain, got, want)
		}
	}
}

func TestProbeCapabilitiesDoesNotCacheErrors(t *testing.T) {
	t.Parallel()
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

func TestProbeCapabilitiesSingleFlightContextDecouplingAndTimeoutSharing(t *testing.T) {
	t.Parallel()
	fixture := loadGoldenFixture(t, "v2_device_info.json")

	// 1. Leader cancel (both normal cancel and custom cancel cause) does NOT abort
	//    the shared probe for concurrent waiters; only 1 HTTP request is sent.
	for _, useCause := range []bool{false, true} {
		name := "leader_cancel"
		if useCause {
			name = "leader_custom_cancel_cause"
		}
		t.Run(name, func(t *testing.T) {
			var hits atomic.Int32
			started := make(chan struct{})
			release := make(chan struct{})
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if hits.Add(1) == 1 {
					close(started)
				}
				<-release
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, fixture)
			}))
			t.Cleanup(srv.Close)

			c, err := New(Config{URL: srv.URL, APIKey: "k", InsecureSkipVerify: true})
			if err != nil {
				t.Fatal(err)
			}

			var (
				leaderCtx context.Context
				cancelFn  func()
			)
			if useCause {
				var cancelCause context.CancelCauseFunc
				leaderCtx, cancelCause = context.WithCancelCause(context.Background())
				cancelFn = func() { cancelCause(errors.New("custom caller abort")) }
			} else {
				leaderCtx, cancelFn = context.WithCancel(context.Background())
			}

			leaderDone := make(chan error, 1)
			go func() {
				_, e := c.ProbeCapabilities(leaderCtx)
				leaderDone <- e
			}()
			<-started

			waiterDone := make(chan error, 1)
			var waiterCaps Capabilities
			go func() {
				var e error
				waiterCaps, e = c.ProbeCapabilities(context.Background())
				waiterDone <- e
			}()
			// Give waiter a brief moment to attach to the in-flight call.
			time.Sleep(15 * time.Millisecond)

			cancelFn()
			if err := <-leaderDone; !errors.Is(err, context.Canceled) {
				t.Fatalf("expected leader context.Canceled, got %v", err)
			}

			close(release)
			if err := <-waiterDone; err != nil {
				t.Fatalf("waiter should have succeeded after leader canceled, got %v", err)
			}
			if waiterCaps.Model != "UNASPRO" {
				t.Fatalf("unexpected waiter caps: %+v", waiterCaps)
			}
			if hits.Load() != 1 {
				t.Fatalf("expected exactly 1 HTTP request, got %d", hits.Load())
			}
		})
	}

	// 2. Waiter cancel unblocks immediately while leader completes and caches.
	t.Run("waiter_cancel", func(t *testing.T) {
		var hits atomic.Int32
		started := make(chan struct{})
		release := make(chan struct{})
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hits.Add(1) == 1 {
				close(started)
			}
			<-release
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, fixture)
		}))
		t.Cleanup(srv.Close)

		c, err := New(Config{URL: srv.URL, APIKey: "k", InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}

		leaderDone := make(chan error, 1)
		go func() {
			_, e := c.ProbeCapabilities(context.Background())
			leaderDone <- e
		}()
		<-started

		waiterCtx, cancelWaiter := context.WithCancel(context.Background())
		waiterDone := make(chan error, 1)
		go func() {
			_, e := c.ProbeCapabilities(waiterCtx)
			waiterDone <- e
		}()
		time.Sleep(15 * time.Millisecond)

		cancelWaiter()
		if err := <-waiterDone; !errors.Is(err, context.Canceled) {
			t.Fatalf("expected waiter context.Canceled, got %v", err)
		}

		close(release)
		if err := <-leaderDone; err != nil {
			t.Fatalf("leader should have succeeded, got %v", err)
		}
		if hits.Load() != 1 {
			t.Fatalf("expected exactly 1 HTTP request, got %d", hits.Load())
		}
	})

	// 3. Transport timeout is shared across concurrent waiters with zero sequential retries.
	t.Run("transport_timeout_shared_no_retry_storm", func(t *testing.T) {
		var hits atomic.Int32
		block := make(chan struct{})
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			select {
			case <-block:
			case <-r.Context().Done():
			}
		}))
		t.Cleanup(func() {
			close(block)
			srv.Close()
		})

		c, err := New(Config{URL: srv.URL, APIKey: "k", InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		// Shorten client HTTP timeout inside package test to exercise transport timeout quickly.
		c.http.Timeout = 80 * time.Millisecond

		const callers = 6
		errs := make([]error, callers)
		var wg sync.WaitGroup
		for i := 0; i < callers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				_, errs[idx] = c.ProbeCapabilities(context.Background())
			}(i)
		}
		wg.Wait()

		for i, e := range errs {
			if !IsKind(e, KindUnavailable) {
				t.Fatalf("caller %d: expected KindUnavailable on transport timeout, got %v", i, e)
			}
		}
		if hits.Load() != 1 {
			t.Fatalf("expected exactly 1 shared HTTP request on timeout (no retry storm), got %d", hits.Load())
		}
	})
}
