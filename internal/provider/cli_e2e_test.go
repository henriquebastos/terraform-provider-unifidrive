package provider

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/testnas"
)

type cliHarness struct {
	t            *testing.T
	cliBin       string
	providerHost string
	workDir      string
	tfrcPath     string
}

func newCLIHarness(t *testing.T) *cliHarness {
	t.Helper()
	cliBin, providerHost := resolveCLIBinary(t)

	binDir := t.TempDir()
	providerBin := filepath.Join(binDir, "terraform-provider-unifidrive")
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	buildCmd := exec.Command("go", "build", "-o", providerBin, repoRoot)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build provider binary: %v\n%s", err, out)
	}

	workDir := t.TempDir()
	tfrcPath := filepath.Join(workDir, "cli.tfrc")
	tfrc := fmt.Sprintf(`provider_installation {
  dev_overrides {
    "registry.opentofu.org/henriquebastos/unifidrive" = %q
    "registry.terraform.io/henriquebastos/unifidrive" = %q
  }
  direct {}
}
`, binDir, binDir)
	if err := os.WriteFile(tfrcPath, []byte(tfrc), 0o600); err != nil {
		t.Fatalf("write tfrc: %v", err)
	}
	return &cliHarness{
		t:            t,
		cliBin:       cliBin,
		providerHost: providerHost,
		workDir:      workDir,
		tfrcPath:     tfrcPath,
	}
}

func resolveCLIBinary(t *testing.T) (binPath, providerHost string) {
	t.Helper()
	binPath = os.Getenv("TF_ACC_TERRAFORM_PATH")
	if binPath == "" {
		if p, err := exec.LookPath("tofu"); err == nil {
			binPath = p
		} else if p, err := exec.LookPath("terraform"); err == nil {
			binPath = p
		} else {
			t.Skip("neither tofu nor terraform found in PATH or TF_ACC_TERRAFORM_PATH")
		}
	}
	providerHost = os.Getenv("TF_ACC_PROVIDER_HOST")
	if providerHost == "" {
		if strings.Contains(strings.ToLower(filepath.Base(binPath)), "tofu") {
			providerHost = "registry.opentofu.org"
		} else {
			providerHost = "registry.terraform.io"
		}
	}
	return binPath, providerHost
}

func (h *cliHarness) writeMainTF(srv *testnas.Server, body string) {
	h.t.Helper()
	content := `terraform {
  required_providers {
    unifidrive = {
      source = "henriquebastos/unifidrive"
    }
  }
}
` + providerConfig(srv) + "\n" + body + "\n"
	if err := os.WriteFile(filepath.Join(h.workDir, "main.tf"), []byte(content), 0o600); err != nil {
		h.t.Fatalf("write main.tf: %v", err)
	}
}

func shouldStripCLIEnv(kv string) bool {
	key, _, _ := strings.Cut(kv, "=")
	switch key {
	case "TF_CLI_CONFIG_FILE",
		"TF_REATTACH_PROVIDERS",
		"TF_CLI_ARGS",
		"TF_WORKSPACE",
		"TF_DATA_DIR",
		"TF_IN_AUTOMATION",
		"TF_PLUGIN_CACHE_DIR",
		"CHECKPOINT_DISABLE":
		return true
	}
	return strings.HasPrefix(key, "UNIFIDRIVE_") ||
		strings.HasPrefix(key, "TF_CLI_ARGS_") ||
		strings.HasPrefix(key, "TF_LOG")
}

func (h *cliHarness) run(args ...string) (string, int) {
	h.t.Helper()
	cmd := exec.Command(h.cliBin, args...) //nolint:gosec // G204: E2E test harness executes configured tofu/terraform binary
	cmd.Dir = h.workDir
	var env []string
	for _, kv := range os.Environ() {
		if shouldStripCLIEnv(kv) {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"TF_CLI_CONFIG_FILE="+h.tfrcPath,
		"TF_IN_AUTOMATION=1",
		"CHECKPOINT_DISABLE=1",
	)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return string(out), exitErr.ExitCode()
	}
	h.t.Fatalf("exec %s %v: %v\n%s", h.cliBin, args, err, out)
	return "", -1
}

func (h *cliHarness) mustRun(args ...string) string {
	h.t.Helper()
	out, code := h.run(args...)
	if code != 0 {
		h.t.Fatalf("%s %v failed (exit %d):\n%s", h.cliBin, args, code, out)
	}
	return out
}

const upstreamV0StateJSON = `{
  "version": 4,
  "terraform_version": "1.11.0",
  "serial": 3,
  "lineage": "11111111-2222-3333-4444-555555555555",
  "outputs": {},
  "resources": [
    {
      "mode": "managed",
      "type": "unifidrive_shared_drive",
      "name": "media",
      "provider": "provider[\"registry.terraform.io/kdtheory/unifidrive\"]",
      "instances": [
        {
          "schema_version": 0,
          "attributes": {
            "allow_rename": false,
            "encryption_status": "unencrypted",
            "id": "d-media",
            "name": "Media",
            "nfs_isolated": false,
            "quota": 0,
            "status": "active",
            "storage_pool_id": "pool-1",
            "type": "shared"
          }
        }
      ]
    },
    {
      "mode": "managed",
      "type": "unifidrive_nfs_clients",
      "name": "all",
      "provider": "provider[\"registry.terraform.io/kdtheory/unifidrive\"]",
      "instances": [
        {
          "schema_version": 0,
          "attributes": {
            "id": "nfs",
            "clients": [
              {
                "async": true,
                "client": "192.0.2.10",
                "shares": {
                  "d-backups": "ro",
                  "d-media": "rw"
                }
              },
              {
                "async": false,
                "client": "192.0.2.20",
                "shares": {
                  "d-backups": "rw"
                }
              }
            ]
          }
        }
      ]
    }
  ]
}`

func TestCLIToctouPreconditionAbort(t *testing.T) {
	t.Run("shared_drive_rename", func(t *testing.T) {
		srv := startNAS(t)
		h := newCLIHarness(t)

		h.writeMainTF(srv, hclDrive("Media"))
		h.mustRun("import", "unifidrive_shared_drive.media", "d-media")

		h.writeMainTF(srv, hclDriveRenamable("Media_renamed"))
		h.mustRun("plan", "-out=tfplan")

		// Mutate the drive on the NAS after plan and before apply.
		if !srv.MutateDrive("d-media", func(d *testnas.Drive) { d.Quota = 999 }) {
			t.Fatal("failed to mutate d-media")
		}

		since := len(srv.Requests())
		out, code := h.run("apply", "tfplan")
		if code == 0 {
			t.Fatalf("expected TOCTOU precondition failure, got exit 0:\n%s", out)
		}
		if !strings.Contains(out, "precondition failed") || !strings.Contains(out, "changed on the NAS since plan") {
			t.Fatalf("expected precondition failed diagnostic, got:\n%s", out)
		}
		assertNoMutatingHTTPRequests(t, srv, since)
		if len(srv.Renames()) != 0 {
			t.Fatalf("NAS was mutated despite TOCTOU abort: renames=%v", srv.Renames())
		}
	})

	t.Run("nfs_clients_update", func(t *testing.T) {
		srv := startNAS(t)
		h := newCLIHarness(t)

		h.writeMainTF(srv, hclInitialState)
		h.mustRun("import", "unifidrive_nfs_clients.all", "nfs")

		h.writeMainTF(srv, `
resource "unifidrive_nfs_clients" "all" {
  clients = [
    { client = "192.0.2.10", async = true, shares = { "d-media" = "rw", "d-backups" = "ro" } },
    { client = "192.0.2.20", shares = { "d-backups" = "ro" } },
  ]
}
`)
		h.mustRun("plan", "-out=tfplan")

		// Mutate NFS on the NAS after plan and before apply.
		srv.MutateNFS(func(n *testnas.NFSSettings) {
			n.Connections[1].Async = true
		})

		since := len(srv.Requests())
		out, code := h.run("apply", "tfplan")
		if code == 0 {
			t.Fatalf("expected TOCTOU precondition failure, got exit 0:\n%s", out)
		}
		if !strings.Contains(out, "precondition failed") || !strings.Contains(out, "changed on the NAS since plan") {
			t.Fatalf("expected precondition failed diagnostic, got:\n%s", out)
		}
		assertNoMutatingHTTPRequests(t, srv, since)
		if len(srv.Patches()) != 0 {
			t.Fatalf("NAS NFS was mutated despite TOCTOU abort: patches=%d", len(srv.Patches()))
		}
	})
}

func TestCLIUpstreamStateUpgrade(t *testing.T) {
	t.Run("normal_refresh_zero_diff_and_populated_observations", func(t *testing.T) {
		srv := startNAS(t)
		h := newCLIHarness(t)

		if err := os.WriteFile(filepath.Join(h.workDir, "terraform.tfstate"), []byte(upstreamV0StateJSON), 0o600); err != nil {
			t.Fatalf("write upstream state: %v", err)
		}

		h.writeMainTF(srv, hclDrive("Media")+"\n"+hclInitialState)
		h.mustRun("state", "replace-provider", "-auto-approve",
			"registry.terraform.io/kdtheory/unifidrive",
			h.providerHost+"/henriquebastos/unifidrive",
		)

		since := len(srv.Requests())
		out, code := h.run("plan", "-detailed-exitcode", "-out=upgrade.tfplan")
		if code != 0 {
			t.Fatalf("expected zero-diff plan (exit 0) after upstream v0 upgrade, got exit %d:\n%s", code, out)
		}
		assertNoMutatingHTTPRequests(t, srv, since)

		// Verify BOTH resources were refreshed with their new Wave 1 observations populated.
		planJSON := h.mustRun("show", "-json", "upgrade.tfplan")
		var parsed struct {
			PriorState struct {
				Values struct {
					RootModule struct {
						Resources []struct {
							Address string         `json:"address"`
							Values  map[string]any `json:"values"`
						} `json:"resources"`
					} `json:"root_module"`
				} `json:"values"`
			} `json:"prior_state"`
		}
		if err := json.Unmarshal([]byte(planJSON), &parsed); err != nil {
			t.Fatalf("parse show -json: %v", err)
		}
		byAddr := map[string]map[string]any{}
		for _, r := range parsed.PriorState.Values.RootModule.Resources {
			byAddr[r.Address] = r.Values
		}
		media, ok := byAddr["unifidrive_shared_drive.media"]
		if !ok {
			t.Fatalf("missing unifidrive_shared_drive.media in refreshed prior_state: %v", byAddr)
		}
		if media["observed_quota_known"] != false || media["snapshot_enabled"] != false ||
			media["remote_backup_enabled"] != true || media["storage_pool_id"] != "pool-1" {
			t.Fatalf("unexpected refreshed shared_drive observations: %#v", media)
		}
		nfs, ok := byAddr["unifidrive_nfs_clients.all"]
		if !ok {
			t.Fatalf("missing unifidrive_nfs_clients.all in refreshed prior_state: %v", byAddr)
		}
		clients, _ := nfs["clients"].([]any)
		if len(clients) != 2 || nfs["allow_client_removal"] != nil {
			t.Fatalf("unexpected refreshed nfs_clients state: %#v", nfs)
		}
	})

	// Blocker #2: Legacy v0 state without prior private digest MUST NOT allow
	// plan -refresh=false -out=p -> external mutation -> apply p to overwrite the digest.
	t.Run("legacy_v0_refresh_false_update_aborts_before_mutation", func(t *testing.T) {
		srv := startNAS(t)
		h := newCLIHarness(t)

		if err := os.WriteFile(filepath.Join(h.workDir, "terraform.tfstate"), []byte(upstreamV0StateJSON), 0o600); err != nil {
			t.Fatalf("write upstream state: %v", err)
		}
		h.writeMainTF(srv, hclDriveRenamable("Media_renamed")+"\n"+`
resource "unifidrive_nfs_clients" "all" {
  clients = [
    { client = "192.0.2.10", async = true, shares = { "d-media" = "rw", "d-backups" = "ro" } },
    { client = "192.0.2.20", shares = { "d-backups" = "ro" } },
  ]
}
`)
		h.mustRun("state", "replace-provider", "-auto-approve",
			"registry.terraform.io/kdtheory/unifidrive",
			h.providerHost+"/henriquebastos/unifidrive",
		)

		since := len(srv.Requests())
		out, code := h.run("plan", "-refresh=false", "-out=unsafe.tfplan")
		if code == 0 {
			t.Fatalf("expected plan -refresh=false on legacy v0 state without digest to fail closed, got exit 0:\n%s", out)
		}
		if !strings.Contains(out, "Missing update precondition digest") {
			t.Fatalf("expected missing digest diagnostic, got:\n%s", out)
		}
		assertNoMutatingHTTPRequests(t, srv, since)

		// Now persist baseline digests with apply -refresh-only and prove a
		// subsequent separate plan -refresh=false succeeds AND still aborts on TOCTOU.
		h.mustRun("apply", "-refresh-only", "-auto-approve")
		h.mustRun("plan", "-refresh=false", "-out=safe.tfplan")
		if !srv.MutateDrive("d-media", func(d *testnas.Drive) { d.Quota = 1234 }) {
			t.Fatal("failed to mutate d-media")
		}
		srv.MutateNFS(func(n *testnas.NFSSettings) { n.Connections[1].Async = true })

		since = len(srv.Requests())
		out, code = h.run("apply", "safe.tfplan")
		if code == 0 {
			t.Fatalf("expected TOCTOU precondition failure after apply -refresh-only + plan -refresh=false, got exit 0:\n%s", out)
		}
		if !strings.Contains(out, "precondition failed") {
			t.Fatalf("expected precondition failed diagnostic, got:\n%s", out)
		}
		assertNoMutatingHTTPRequests(t, srv, since)
	})
}

func TestCLIDetailedExitCodeMissingDriveAndDetach(t *testing.T) {
	srv := startNAS(t)
	h := newCLIHarness(t)

	h.writeMainTF(srv, `
resource "unifidrive_shared_drive" "projects" {
  name = "projects"
}
`)
	h.mustRun("apply", "-auto-approve")

	// Immediately after apply, detailed-exitcode must be 0 (no diff).
	if out, code := h.run("plan", "-detailed-exitcode"); code != 0 {
		t.Fatalf("expected exit 0 after apply, got %d:\n%s", code, out)
	}

	// Vanished drive: plan must fail with exit 1 (NEVER exit 2 proposing empty recreate).
	if !srv.DropDrive("d-new-1") {
		t.Fatal("failed to drop d-new-1")
	}
	since := len(srv.Requests())
	out, code := h.run("plan", "-detailed-exitcode")
	if code != 1 {
		t.Fatalf("expected exit 1 on vanished drive (never exit 2), got %d:\n%s", code, out)
	}
	if !strings.Contains(out, "Shared drive not found on NAS") || !strings.Contains(out, "removed {") {
		t.Fatalf("expected fail-closed missing drive diagnostic, got:\n%s", out)
	}
	assertNoMutatingHTTPRequests(t, srv, since)

	// Replacement drive taking the same name under a new ID: must report IdentityMismatch.
	drives := srv.Drives()
	drives = append(drives, testnas.Drive{
		ID:            "d-replacement-99",
		Name:          "projects",
		Type:          "shared",
		Status:        "active",
		NFSIsolated:   testnas.BoolPtr(false),
		Quota:         -1,
		StoragePoolID: "pool-1",
		Protections:   testnas.Protections{EncryptionStatus: "unencrypted"},
	})
	srv.SetDrives(drives)

	since = len(srv.Requests())
	out, code = h.run("plan", "-detailed-exitcode")
	if code != 1 {
		t.Fatalf("expected exit 1 on identity mismatch, got %d:\n%s", code, out)
	}
	if !strings.Contains(out, "Shared drive identity mismatch") || !strings.Contains(out, "d-replacement-99") {
		t.Fatalf("expected identity mismatch diagnostic with conflicting ID, got:\n%s", out)
	}
	assertNoMutatingHTTPRequests(t, srv, since)

	// Snapshot full NAS state before detach.
	drivesBefore := srv.Drives()
	nfsBefore := srv.NFS()

	// Detach cleanly via removed { lifecycle { destroy = false } } with
	// -refresh=false (since Read is fail-closed) without deleting NAS data.
	h.writeMainTF(srv, `
removed {
  from = unifidrive_shared_drive.projects
  lifecycle {
    destroy = false
  }
}
`)
	since = len(srv.Requests())
	h.mustRun("apply", "-refresh=false", "-auto-approve")
	assertNoMutatingHTTPRequests(t, srv, since)

	// Verify complete NAS state (drives + NFS) is untouched and detached address is gone from state.
	if !reflect.DeepEqual(srv.Drives(), drivesBefore) {
		t.Fatalf("NAS drives changed during detach:\nbefore=%+v\nafter=%+v", drivesBefore, srv.Drives())
	}
	if !reflect.DeepEqual(srv.NFS(), nfsBefore) {
		t.Fatalf("NAS NFS changed during detach:\nbefore=%+v\nafter=%+v", nfsBefore, srv.NFS())
	}
	stateList := h.mustRun("state", "list")
	if strings.Contains(stateList, "unifidrive_shared_drive.projects") {
		t.Fatalf("expected detached resource removed from state, got state list:\n%s", stateList)
	}
	if out, code := h.run("plan", "-detailed-exitcode"); code != 0 {
		t.Fatalf("expected exit 0 after detach, got %d:\n%s", code, out)
	}
}

// TestCLIModelsJourney runs the full end-to-end "models" shared drive workflow
// using the real compiled provider binary and OpenTofu/Terraform CLI against
// internal/testnas:
//   - create `models` privately on explicit pool `pool-1` with quota 1000 GB
//   - grant automation user `editor` + consumers group `viewer`
//   - attach daily snapshot policy (`max_snapshots = 7`)
//   - revoke ONLY 1 grant preserving the other
//   - switch to authoritative `access_policy`, inject external UI grant -> plan exit 2
//   - reorder sets -> plan exit 0
//   - vanish `models` -> plan exit 1 (NEVER exit 2 proposing empty recreate)
func TestCLIModelsJourney(t *testing.T) {
	const (
		automationUserID = "66666666-6666-4666-8666-666666666666"
		ownerUserID      = "44444444-4444-4444-8444-444444444444"
		consumersGroupID = "77777777-7777-4777-8777-777777777777"
	)

	srv := startNAS(t)
	h := newCLIHarness(t)

	// 1. Create `models` privately on explicit pool with 1000 GB quota, 2 grants, and daily snapshot policy.
	h.writeMainTF(srv, fmt.Sprintf(`
resource "unifidrive_shared_drive" "models" {
  name            = "models"
  storage_pool_id = "pool-1"
  quota_policy = {
    limit_gb = 1000
  }
  recycle_bin = {
    enabled = false
  }
}

resource "unifidrive_shared_drive_access_grant" "automation" {
  shared_drive_id = unifidrive_shared_drive.models.id
  principal_type  = "user"
  principal_id    = %q
  role            = "editor"
}

resource "unifidrive_shared_drive_access_grant" "consumers" {
  shared_drive_id = unifidrive_shared_drive.models.id
  principal_type  = "group"
  principal_id    = %q
  role            = "viewer"
}

resource "unifidrive_shared_drive_snapshot_policy" "models" {
  shared_drive_id  = unifidrive_shared_drive.models.id
  schedule_enabled = true
  max_snapshots    = 7
  weekdays         = "*"
  first_run_time   = "02:00"
  last_run_time    = "04:00"
  interval_minutes = 0
}
`, automationUserID, consumersGroupID))

	h.mustRun("apply", "-auto-approve")

	if out, code := h.run("plan", "-detailed-exitcode"); code != 0 {
		t.Fatalf("expected exit 0 after initial models apply, got %d:\n%s", code, out)
	}

	var modelsID string
	for _, d := range srv.Drives() {
		if d.Name == "models" {
			modelsID = d.ID
			if d.Quota != 1000 {
				t.Fatalf("expected models quota=1000, got %d", d.Quota)
			}
			if len(d.Members) != 1 || d.Members[0].ID != automationUserID || d.Members[0].Role != "editor" {
				t.Fatalf("unexpected models members: %+v", d.Members)
			}
			if len(d.Groups) != 1 || d.Groups[0].ID != consumersGroupID || d.Groups[0].Role != "viewer" {
				t.Fatalf("unexpected models groups: %+v", d.Groups)
			}
			if d.Snapshot == nil || !d.Snapshot.Enabled || d.Snapshot.MaxCount != 7 || !d.Snapshot.Schedule.Enable {
				t.Fatalf("unexpected models snapshot config: %+v", d.Snapshot)
			}
		}
	}
	if modelsID == "" {
		t.Fatal("models shared drive not found in testnas after apply")
	}

	// 2. Revoke ONLY the consumers group grant while preserving the automation user grant!
	h.writeMainTF(srv, fmt.Sprintf(`
resource "unifidrive_shared_drive" "models" {
  name            = "models"
  storage_pool_id = "pool-1"
  quota_policy = {
    limit_gb = 1000
  }
  recycle_bin = {
    enabled = false
  }
}

resource "unifidrive_shared_drive_access_grant" "automation" {
  shared_drive_id = unifidrive_shared_drive.models.id
  principal_type  = "user"
  principal_id    = %q
  role            = "editor"
}

resource "unifidrive_shared_drive_snapshot_policy" "models" {
  shared_drive_id  = unifidrive_shared_drive.models.id
  schedule_enabled = true
  max_snapshots    = 7
  weekdays         = "*"
  first_run_time   = "02:00"
  last_run_time    = "04:00"
  interval_minutes = 0
}
`, automationUserID))
	h.mustRun("apply", "-auto-approve")

	for _, d := range srv.Drives() {
		if d.ID == modelsID {
			if len(d.Groups) != 0 {
				t.Fatalf("expected consumers group revoked, got groups=%+v", d.Groups)
			}
			if len(d.Members) != 1 || d.Members[0].ID != automationUserID {
				t.Fatalf("expected automation user grant preserved, got members=%+v", d.Members)
			}
		}
	}

	// 3. Move ACL management from surgical grant to authoritative access_policy
	//    via explicit import (since Create refuses to overwrite differing existing grants).
	h.mustRun("state", "rm", "unifidrive_shared_drive_access_grant.automation")
	h.writeMainTF(srv, fmt.Sprintf(`
resource "unifidrive_shared_drive" "models" {
  name            = "models"
  storage_pool_id = "pool-1"
  quota_policy = {
    limit_gb = 1000
  }
  recycle_bin = {
    enabled = false
  }
}

resource "unifidrive_shared_drive_access_policy" "models" {
  shared_drive_id           = unifidrive_shared_drive.models.id
  require_exclusivity_proof = true
  members = [
    { user_id = %q, role = "editor" },
    { user_id = %q, role = "admin" },
  ]
  groups = [
    { group_id = %q, role = "viewer" },
  ]
}

resource "unifidrive_shared_drive_snapshot_policy" "models" {
  shared_drive_id  = unifidrive_shared_drive.models.id
  schedule_enabled = true
  max_snapshots    = 7
  weekdays         = "*"
  first_run_time   = "02:00"
  last_run_time    = "04:00"
  interval_minutes = 0
}
`, automationUserID, ownerUserID, consumersGroupID))
	h.mustRun("import", "unifidrive_shared_drive_access_policy.models", modelsID)
	h.mustRun("apply", "-auto-approve")

	// 4. Inject an external UI grant directly in testnas -> plan -detailed-exitcode MUST return 2!
	srv.MutateDrive(modelsID, func(d *testnas.Drive) {
		d.Members = append(d.Members, testnas.DriveMember{ID: "u-external-ui", Role: "viewer"})
	})
	if out, code := h.run("plan", "-detailed-exitcode"); code != 2 {
		t.Fatalf("expected exit 2 (drift detected) after external UI grant injection, got %d:\n%s", code, out)
	}

	// Re-apply reconciles away external UI grant.
	h.mustRun("apply", "-auto-approve")

	// 5. Reorder members set -> plan -detailed-exitcode MUST return 0!
	h.writeMainTF(srv, fmt.Sprintf(`
resource "unifidrive_shared_drive" "models" {
  name            = "models"
  storage_pool_id = "pool-1"
  quota_policy = {
    limit_gb = 1000
  }
  recycle_bin = {
    enabled = false
  }
}

resource "unifidrive_shared_drive_access_policy" "models" {
  shared_drive_id           = unifidrive_shared_drive.models.id
  require_exclusivity_proof = true
  members = [
    { user_id = %q, role = "admin" },
    { user_id = %q, role = "editor" },
  ]
  groups = [
    { group_id = %q, role = "viewer" },
  ]
}

resource "unifidrive_shared_drive_snapshot_policy" "models" {
  shared_drive_id  = unifidrive_shared_drive.models.id
  schedule_enabled = true
  max_snapshots    = 7
  weekdays         = "*"
  first_run_time   = "02:00"
  last_run_time    = "04:00"
  interval_minutes = 0
}
`, ownerUserID, automationUserID, consumersGroupID))
	if out, code := h.run("plan", "-detailed-exitcode"); code != 0 {
		t.Fatalf("expected exit 0 after reordering members set, got %d:\n%s", code, out)
	}

	// 6. Vanish `models` on NAS -> plan -detailed-exitcode MUST return 1 (NEVER exit 2 proposing empty recreate)!
	if !srv.DropDrive(modelsID) {
		t.Fatalf("failed to drop %s", modelsID)
	}
	since := len(srv.Requests())
	out, code := h.run("plan", "-detailed-exitcode")
	if code != 1 {
		t.Fatalf("expected exit 1 on vanished models drive (never exit 2), got %d:\n%s", code, out)
	}
	if !strings.Contains(out, "Shared drive not found on NAS") {
		t.Fatalf("expected fail-closed missing drive diagnostic, got:\n%s", out)
	}
	assertNoMutatingHTTPRequests(t, srv, since)
	if deletes := srv.SnapshotSettingDeletes(); len(deletes) != 0 {
		t.Fatalf("destructive snapshot settings DELETE must never be called, got %v", deletes)
	}
}
