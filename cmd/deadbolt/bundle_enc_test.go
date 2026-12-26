package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestBundleEncryptDecryptCLI(t *testing.T) {
	home := t.TempDir()
	repo := t.TempDir()
	outDir := t.TempDir()
	t.Setenv("DEADBOLT_HOME", home)
	t.Setenv("DEADBOLT_TRUSTED_KEY_ID", "")
	t.Setenv("DEADBOLT_BACKUP_PASSPHRASE", "cli-backup-passphrase")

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
	if err := os.WriteFile(filepath.Join(repo, "hello.txt"), []byte("offline backup\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "init")

	var out, errBuf bytes.Buffer
	if code := run([]string{"init", "--repo", repo}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("init failed: %s", errBuf.String())
	}

	encPath := filepath.Join(outDir, "backup.bundle.dbenc")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"bundle", "--repo", repo, "--encrypt", "--out", encPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("bundle --encrypt failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Encrypted bundle written") {
		t.Fatalf("unexpected bundle output: %s", out.String())
	}

	// Wrong passphrase fails with exit code 2 and leaves no output file.
	badOut := filepath.Join(outDir, "bad.bundle")
	t.Setenv("DEADBOLT_BACKUP_PASSPHRASE", "wrong")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"bundle-decrypt", "--out", badOut, encPath}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on wrong passphrase, got %d (%s)", code, errBuf.String())
	}
	if _, err := os.Stat(badOut); !os.IsNotExist(err) {
		t.Fatal("wrong passphrase left output file")
	}

	// Passphrase file works cleanly.
	pwFile := filepath.Join(outDir, "pw.txt")
	if err := os.WriteFile(pwFile, []byte("cli-backup-passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEADBOLT_BACKUP_PASSPHRASE", "")
	decOut := filepath.Join(outDir, "plain.bundle")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"bundle-decrypt", "--out", decOut, "--passphrase-file", pwFile, encPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("bundle-decrypt failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Decrypted and verified") {
		t.Fatalf("unexpected decrypt output: %s", out.String())
	}
}
