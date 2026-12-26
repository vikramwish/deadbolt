package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestWitnessVerifyAndBackupTamperDetection(t *testing.T) {
	home := t.TempDir()
	repo := t.TempDir()
	backupDir := filepath.Join(t.TempDir(), "backup")
	t.Setenv("DEADBOLT_HOME", home)
	t.Setenv("DEADBOLT_TRUSTED_KEY_ID", "")

	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.invalid",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.invalid",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %s: %v", args, out, err)
		}
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "app.txt"), []byte("data\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "init")

	var out, errBuf bytes.Buffer
	if code := run([]string{"init", "--repo", repo}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("init failed: %s", errBuf.String())
	}
	if code := run([]string{"seal", "--repo", repo}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("seal failed: %s", errBuf.String())
	}
	out.Reset()
	if code := run([]string{"key", "show"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("key show failed: %s", errBuf.String())
	}
	keyID := strings.TrimSpace(strings.Split(strings.Split(out.String(), "\n")[0], ":")[1])
	t.Setenv("DEADBOLT_TRUSTED_KEY_ID", keyID)

	if code := run([]string{"backup-all", "--repo", repo, "--out-dir", backupDir}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("backup-all failed: %s", errBuf.String())
	}

	// Clean witness verify with --require-pin, --backup-dir, and --anchor must PASS.
	out.Reset()
	errBuf.Reset()
	anchor := filepath.Join(backupDir, "ledger.anchor.json")
	if code := run([]string{"witness", "verify", "--repo", repo, "--backup-dir", backupDir, "--anchor", anchor, "--require-pin"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("witness verify failed (%d): %s %s", code, out.String(), errBuf.String())
	}

	// Tamper one backup artifact -> witness verify / backup-verify must exit 2.
	if err := os.WriteFile(anchor, []byte(`{"tampered":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run([]string{"backup-verify", backupDir}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on tampered backup artifact, got %d (%s)", code, out.String())
	}

	// Missing pin with --require-pin must fail with exit 2.
	t.Setenv("DEADBOLT_TRUSTED_KEY_ID", "")
	out.Reset()
	if code := run([]string{"witness", "verify", "--require-pin"}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 with --require-pin when unset, got %d (%s)", code, out.String())
	}
}
