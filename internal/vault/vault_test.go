package vault_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/crypto"
	"github.com/vikramwish/deadbolt/internal/vault"
)

func TestSnapshotAndRestoreSurvivesGitDeletion(t *testing.T) {
	home := t.TempDir()
	repo := t.TempDir()
	kr, err := crypto.LoadOrCreateKeyring(home)
	if err != nil {
		t.Fatal(err)
	}
	pol := config.Default(repo)
	v, err := vault.Open(home, pol, kr)
	if err != nil {
		t.Fatal(err)
	}

	// Create workspace files and a fake .git marker.
	mustWrite(t, filepath.Join(repo, "src", "main.go"), "package main\nfunc main() {}\n")
	mustWrite(t, filepath.Join(repo, "README.md"), "# Original\n")
	mustWrite(t, filepath.Join(repo, ".git", "HEAD"), "ref: refs/heads/main\n")
	mustWrite(t, filepath.Join(repo, "node_modules", "ignored.js"), "skip me\n")

	snap, err := v.Snapshot(repo, "before refactor")
	if err != nil {
		t.Fatalf("Snapshot failed: %v", err)
	}
	if snap.FileCount != 2 {
		t.Fatalf("expected 2 tracked files (ignoring .git and node_modules), got %d: %+v", snap.FileCount, snap.Files)
	}

	// Simulate catastrophic sabotage: wipe src/ and .git/, mutate README, add rogue file.
	if err := os.RemoveAll(filepath.Join(repo, "src")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(repo, ".git")); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(repo, "README.md"), "# Sabotaged\n")
	mustWrite(t, filepath.Join(repo, "evil.sh"), "bad\n")

	// Diff should detect deleted, modified, and added files.
	diff, err := v.Diff(repo, snap.ID)
	if err != nil {
		t.Fatalf("Diff failed: %v", err)
	}
	if len(diff.Deleted) != 1 || diff.Deleted[0] != "src/main.go" {
		t.Fatalf("unexpected deleted list: %+v", diff.Deleted)
	}
	if len(diff.Modified) != 1 || diff.Modified[0] != "README.md" {
		t.Fatalf("unexpected modified list: %+v", diff.Modified)
	}
	if len(diff.Added) != 1 || diff.Added[0] != "evil.sh" {
		t.Fatalf("unexpected added list: %+v", diff.Added)
	}

	// Dry-run restore must NOT modify workspace.
	dry, err := v.Restore(repo, snap.ID, true)
	if err != nil {
		t.Fatalf("dry-run Restore failed: %v", err)
	}
	if dry.PreRestoreSnapshotID != "" {
		t.Fatal("dry-run should not create a pre-restore snapshot")
	}
	if _, err := os.Stat(filepath.Join(repo, "src", "main.go")); !os.IsNotExist(err) {
		t.Fatal("dry-run restore should not recreate files")
	}

	// Real restore creates a safety pre-restore snapshot and restores original contents.
	res, err := v.Restore(repo, snap.ID, false)
	if err != nil {
		t.Fatalf("real Restore failed: %v", err)
	}
	if res.PreRestoreSnapshotID == "" {
		t.Fatal("expected real restore to create a pre-restore safety snapshot")
	}
	gotMain, err := os.ReadFile(filepath.Join(repo, "src", "main.go"))
	if err != nil || !strings.Contains(string(gotMain), "package main") {
		t.Fatalf("expected restored src/main.go, got err=%v content=%q", err, gotMain)
	}
	gotReadme, err := os.ReadFile(filepath.Join(repo, "README.md"))
	if err != nil || string(gotReadme) != "# Original\n" {
		t.Fatalf("expected restored README.md, got %q", gotReadme)
	}

	// Verify manifest signature integrity.
	snaps, err := v.List()
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(snaps) != 2 {
		t.Fatalf("expected 2 snapshots (original + pre-restore safety), got %d", len(snaps))
	}
}

func TestSnapshotIgnoresSymlinkEscapingRepo(t *testing.T) {
	home := t.TempDir()
	outside := t.TempDir()
	repo := t.TempDir()
	kr, err := crypto.LoadOrCreateKeyring(home)
	if err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(outside, "outside.txt")
	mustWrite(t, secretFile, "outside-data")
	mustWrite(t, filepath.Join(repo, "ok.txt"), "inside-data")
	if err := os.Symlink(secretFile, filepath.Join(repo, "escape_link")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	v, err := vault.Open(home, config.Default(repo), kr)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := v.Snapshot(repo, "symlink test")
	if err != nil {
		t.Fatalf("Snapshot failed: %v", err)
	}
	if snap.FileCount != 1 || snap.Files[0].Path != "ok.txt" {
		t.Fatalf("expected symlink escape to be skipped, got %+v", snap.Files)
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
