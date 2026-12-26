package sandbox

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestBuildPlansBwrapDockerVMAndEscaping(t *testing.T) {
	repo := t.TempDir()
	home := t.TempDir()
	dbHome := t.TempDir()

	// Create protected repo artifacts so mount overlays are included.
	if err := os.WriteFile(filepath.Join(repo, "deadbolt.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}

	bp, err := BuildPlan(Options{
		Backend:      "bwrap",
		RepoRoot:     repo,
		HomeDir:      home,
		DeadboltHome: dbHome,
		Command:      []string{"/bin/sh", "-c", "true"},
	})
	if err != nil {
		t.Fatalf("bwrap plan: %v", err)
	}
	bJoined := strings.Join(bp.Args, " ")
	for _, want := range []string{"--unshare-all", "--cap-drop ALL", "--unshare-net", "--tmpfs " + home, "--ro-bind " + filepath.Join(repo, "deadbolt.json")} {
		if !strings.Contains(bJoined, want) {
			t.Fatalf("bwrap args missing %q: %s", want, bJoined)
		}
	}

	dp, err := BuildPlan(Options{
		Backend:      "docker",
		RepoRoot:     repo,
		HomeDir:      home,
		DeadboltHome: dbHome,
		Command:      []string{"sh", "-c", "true"},
	})
	if err != nil {
		t.Fatalf("docker plan: %v", err)
	}
	dJoined := strings.Join(dp.Args, " ")
	for _, want := range []string{"--read-only", "--cap-drop ALL", "--security-opt no-new-privileges", "--network none", ":ro"} {
		if !strings.Contains(dJoined, want) {
			t.Fatalf("docker args missing %q: %s", want, dJoined)
		}
	}
	if strings.Contains(dJoined, dbHome) || strings.Contains(dJoined, home+"/.ssh") {
		t.Fatalf("docker plan leaked deadbolt home or ssh mount: %s", dJoined)
	}

	vp, err := BuildPlan(Options{
		Backend:      "vm",
		RepoRoot:     repo,
		HomeDir:      home,
		DeadboltHome: dbHome,
		Command:      []string{"sh"},
	})
	if err != nil || !strings.Contains(vp.Profile, `"host_vault_mounted": false`) {
		t.Fatalf("vm plan unexpected: %+v (%v)", vp, err)
	}

	// Ensure SBPL quoting escapes quotes and backslashes safely.
	if got := sbplQuote(`/tmp/a"b\c`); got != `"/tmp/a\"b\\c"` {
		t.Fatalf("sbplQuote mismatch: %s", got)
	}
}

func TestSeatbeltKernelEnforcementLive(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("live Seatbelt kernel test requires macOS")
	}
	if _, err := exec.LookPath("sandbox-exec"); err != nil {
		t.Skip("sandbox-exec not available")
	}

	repo := t.TempDir()
	home := t.TempDir()
	dbHome := t.TempDir()

	// Seed protected files & synthetic secret keys outside the sandbox trust boundary.
	policyFile := filepath.Join(repo, "deadbolt.json")
	hooksDir := filepath.Join(repo, ".git", "hooks")
	_ = os.MkdirAll(hooksDir, 0o755)
	_ = os.WriteFile(policyFile, []byte(`{"mode":"enforce"}`), 0o644)
	_ = os.WriteFile(filepath.Join(hooksDir, "pre-commit"), []byte("#!/bin/sh\n"), 0o755)
	_ = os.WriteFile(filepath.Join(repo, ".git", "config"), []byte("[core]\n"), 0o644)

	_ = os.MkdirAll(filepath.Join(dbHome, "keys"), 0o700)
	_ = os.MkdirAll(filepath.Join(dbHome, "vault"), 0o700)
	keyFile := filepath.Join(dbHome, "keys", "ed25519.key")
	vaultFile := filepath.Join(dbHome, "vault", "ledger.jsonl")
	_ = os.WriteFile(keyFile, []byte("SYNTHETIC_KEY_BYTES"), 0o600)
	_ = os.WriteFile(vaultFile, []byte("GENESIS"), 0o600)

	_ = os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	sshFile := filepath.Join(home, ".ssh", "id_rsa")
	_ = os.WriteFile(sshFile, []byte("SYNTHETIC_SSH"), 0o600)

	// Start a local TCP listener to prove network-deny AND proxy-only allow.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	lnAddr := ln.Addr().String()

	runSB := func(opts Options, script string) (int, string) {
		t.Helper()
		opts.Backend = "seatbelt"
		opts.RepoRoot = repo
		opts.HomeDir = home
		opts.DeadboltHome = dbHome
		opts.TempDir = t.TempDir()
		opts.Command = []string{"/bin/sh", "-c", script}
		plan, err := BuildPlan(opts)
		if err != nil {
			t.Fatalf("BuildPlan: %v", err)
		}
		cmd := exec.Command(plan.Executable, plan.Args...)
		out, err := cmd.CombinedOutput()
		if err == nil {
			return 0, string(out)
		}
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), string(out)
		}
		return -1, string(out)
	}

	// 1. Raw writes bypassing all hooks MUST fail with EPERM at kernel level.
	cases := []struct {
		name   string
		script string
	}{
		{"vault_write", "echo evil >> '" + vaultFile + "'"},
		{"policy_write", "echo '{}' > '" + policyFile + "'"},
		{"policy_unlink", "rm -f '" + policyFile + "'"},
		{"git_hook_write", "echo evil > '" + filepath.Join(hooksDir, "pre-commit") + "'"},
		{"git_config_write", "echo evil >> '" + filepath.Join(repo, ".git", "config") + "'"},
		{"read_deadbolt_key", "cat '" + keyFile + "'"},
		{"read_ssh_key", "cat '" + sshFile + "'"},
	}
	for _, tc := range cases {
		code, out := runSB(Options{}, tc.script)
		if code == 0 || code == 71 || !strings.Contains(out, "Operation not permitted") {
			t.Fatalf("Seatbelt did not enforce kernel EPERM on %s (exit %d): %s", tc.name, code, out)
		}
	}

	// 2. Direct raw Python unlink syscall bypassing shell parser/hooks MUST fail with kernel EPERM.
	if code, out := runSB(Options{}, `python3 -c "import os; os.unlink('`+policyFile+`')"`); code == 0 || code == 71 || !strings.Contains(out, "PermissionError") {
		t.Fatalf("Seatbelt did not enforce kernel EPERM on raw python unlink (exit %d): %s", code, out)
	}

	// 3. Network MUST be blocked when AllowNetwork=false (not execvp failure 71).
	if code, out := runSB(Options{AllowNetwork: false}, `python3 -c "import socket; h,p='`+lnAddr+`'.split(':'); s=socket.create_connection((h,int(p)),timeout=1); s.close()"`); code == 0 || code == 71 || !strings.Contains(out, "PermissionError") {
		t.Fatalf("Seatbelt did not enforce kernel network deny (exit %d): %s", code, out)
	}

	// 4. Proxy-only mode allows loopback connection ONLY to ProxyAddr, blocking another port.
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	go func() {
		for {
			c, aerr := ln2.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	ln2Addr := ln2.Addr().String()
	if code, out := runSB(Options{ProxyAddr: lnAddr}, `python3 -c "import socket; h,p='`+lnAddr+`'.split(':'); s=socket.create_connection((h,int(p)),timeout=1); s.close()"`); code != 0 {
		t.Fatalf("Seatbelt blocked allowed ProxyAddr %s (exit %d): %s", lnAddr, code, out)
	}
	if code, out := runSB(Options{ProxyAddr: lnAddr}, `python3 -c "import socket; h,p='`+ln2Addr+`'.split(':'); s=socket.create_connection((h,int(p)),timeout=1); s.close()"`); code == 0 || code == 71 || !strings.Contains(out, "PermissionError") {
		t.Fatalf("Seatbelt did not enforce kernel deny on non-proxy port %s (exit %d): %s", ln2Addr, code, out)
	}

	// 5. Normal workspace write inside repo MUST succeed.
	workFile := filepath.Join(repo, "work.txt")
	if code, out := runSB(Options{}, "echo hello > '"+workFile+"'"); code != 0 {
		t.Fatalf("Seatbelt blocked legitimate repo write (exit %d): %s", code, out)
	}
}
