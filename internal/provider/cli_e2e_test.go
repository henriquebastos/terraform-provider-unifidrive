package provider

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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

func (h *cliHarness) run(args ...string) (string, int) {
	h.t.Helper()
	cmd := exec.Command(h.cliBin, args...)
	cmd.Dir = h.workDir
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "UNIFIDRIVE_") || strings.HasPrefix(kv, "TF_CLI_CONFIG_FILE=") {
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

		out, code := h.run("apply", "tfplan")
		if code == 0 {
			t.Fatalf("expected TOCTOU precondition failure, got exit 0:\n%s", out)
		}
		if !strings.Contains(out, "precondition failed") || !strings.Contains(out, "changed on the NAS since plan") {
			t.Fatalf("expected precondition failed diagnostic, got:\n%s", out)
		}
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

		out, code := h.run("apply", "tfplan")
		if code == 0 {
			t.Fatalf("expected TOCTOU precondition failure, got exit 0:\n%s", out)
		}
		if !strings.Contains(out, "precondition failed") || !strings.Contains(out, "changed on the NAS since plan") {
			t.Fatalf("expected precondition failed diagnostic, got:\n%s", out)
		}
		if len(srv.Patches()) != 0 {
			t.Fatalf("NAS NFS was mutated despite TOCTOU abort: patches=%d", len(srv.Patches()))
		}
	})
}

func TestCLIUpstreamStateUpgrade(t *testing.T) {
	srv := startNAS(t)
	h := newCLIHarness(t)

	// Authentic upstream v0 state generated by registry.terraform.io/kdtheory/unifidrive
	// (no observed_quota_*, no snapshot_enabled, no remote_backup_enabled, no allow_client_removal).
	upstreamV0State := `{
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
	if err := os.WriteFile(filepath.Join(h.workDir, "terraform.tfstate"), []byte(upstreamV0State), 0o600); err != nil {
		t.Fatalf("write upstream state: %v", err)
	}

	h.writeMainTF(srv, hclDrive("Media")+"\n"+hclInitialState)
	h.mustRun("state", "replace-provider", "-auto-approve",
		"registry.terraform.io/kdtheory/unifidrive",
		h.providerHost+"/henriquebastos/unifidrive",
	)

	out, code := h.run("plan", "-detailed-exitcode")
	if code != 0 {
		t.Fatalf("expected zero-diff plan (exit 0) after upstream v0 upgrade, got exit %d:\n%s", code, out)
	}
	if len(srv.Patches()) != 0 || len(srv.Renames()) != 0 || len(srv.CreatedNames()) != 0 {
		t.Fatalf("upgrade plan unexpectedly wrote to NAS: patches=%d renames=%v creates=%v",
			len(srv.Patches()), srv.Renames(), srv.CreatedNames())
	}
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
	out, code := h.run("plan", "-detailed-exitcode")
	if code != 1 {
		t.Fatalf("expected exit 1 on vanished drive (never exit 2), got %d:\n%s", code, out)
	}
	if !strings.Contains(out, "Shared drive not found on NAS") || !strings.Contains(out, "removed") {
		t.Fatalf("expected fail-closed missing drive diagnostic, got:\n%s", out)
	}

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

	out, code = h.run("plan", "-detailed-exitcode")
	if code != 1 {
		t.Fatalf("expected exit 1 on identity mismatch, got %d:\n%s", code, out)
	}
	if !strings.Contains(out, "Shared drive identity mismatch") || !strings.Contains(out, "d-replacement-99") {
		t.Fatalf("expected identity mismatch diagnostic with conflicting ID, got:\n%s", out)
	}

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
	h.mustRun("apply", "-refresh=false", "-auto-approve")

	// Verify replacement drive still exists untouched on the NAS and subsequent plan is clean.
	foundReplacement := false
	for _, d := range srv.Drives() {
		if d.ID == "d-replacement-99" && d.Name == "projects" {
			foundReplacement = true
		}
	}
	if !foundReplacement {
		t.Fatalf("detach modified or removed NAS drive d-replacement-99: %+v", srv.Drives())
	}
	if len(srv.OtherWrites()) != 0 {
		t.Fatalf("unexpected writes during detach: %v", srv.OtherWrites())
	}
	if out, code := h.run("plan", "-detailed-exitcode"); code != 0 {
		t.Fatalf("expected exit 0 after detach, got %d:\n%s", code, out)
	}
}
