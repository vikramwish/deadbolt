package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestBackupAllEncryptedAndFailClosedOnTamper(t *testing.T) {
	home := t.TempDir()
	repo := t.TempDir()
	outDir := filepath.Join(t.TempDir(), "backup")
	t.Setenv("DEADBOLT_HOME", home)
	t.Setenv("DEADBOLT_TRUSTED_KEY_ID", "")
	t.Setenv("DEADBOLT_BACKUP_PASSPHRASE", "backup-all-secret")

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
	wfDir := filepath.Join(repo, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	wf := filepath.Join(wfDir, "ci.yml")
	if err := os.WriteFile(wf, []byte("name: CI\n"), 0o644); err != nil {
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
	errBuf.Reset()
	if code := run([]string{"backup-all", "--repo", repo, "--out-dir", outDir, "--encrypt", "--json"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("backup-all failed (%d): %s %s", code, out.String(), errBuf.String())
	}
	var bm backupAllManifest
	if err := json.Unmarshal(out.Bytes(), &bm); err != nil {
		t.Fatalf("decode manifest: %v (%s)", err, out.String())
	}
	if !bm.Encrypted || len(bm.Artifacts) != 3 || bm.Signature == "" {
		t.Fatalf("expected 3 signed encrypted artifacts (bundle.dbenc, seal.json, ledger.anchor.json), got %+v", bm)
	}
	if _, err := os.Stat(filepath.Join(outDir, "BACKUP_MANIFEST.json")); err != nil {
		t.Fatalf("missing BACKUP_MANIFEST.json: %v", err)
	}

	// Tamper sealed workflow -> backup-all must refuse with exit 2.
	if err := os.WriteFile(wf, []byte("name: tampered\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	blockedDir := filepath.Join(t.TempDir(), "blocked")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"backup-all", "--repo", repo, "--out-dir", blockedDir}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 refusing backup-all on tampered seal, got %d (%s)", code, errBuf.String())
	}
}
