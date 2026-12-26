package vault_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/crypto"
	"github.com/vikramwish/deadbolt/internal/vault"
)

func TestDiffSnapshotsDetectsContentModeAddedAndDeleted(t *testing.T) {
	home := t.TempDir()
	repo := t.TempDir()
	kr, err := crypto.LoadOrCreateKeyring(home)
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.Open(home, config.Default(repo), kr)
	if err != nil {
		t.Fatal(err)
	}

	mustWrite(t, filepath.Join(repo, "same.txt"), "unchanged\n")
	mustWrite(t, filepath.Join(repo, "edit.txt"), "v1\n")
	mustWrite(t, filepath.Join(repo, "gone.txt"), "bye\n")
	modeFile := filepath.Join(repo, "mode.sh")
	mustWrite(t, modeFile, "#!/bin/sh\n")
	_ = os.Chmod(modeFile, 0o644)

	s1, err := v.Snapshot(repo, "s1")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)

	mustWrite(t, filepath.Join(repo, "edit.txt"), "v2\n")
	_ = os.Remove(filepath.Join(repo, "gone.txt"))
	mustWrite(t, filepath.Join(repo, "added.txt"), "new\n")
	_ = os.Chmod(modeFile, 0o755)

	s2, err := v.Snapshot(repo, "s2")
	if err != nil {
		t.Fatal(err)
	}

	d, err := v.DiffSnapshots(s1.ID, s2.ID)
	if err != nil {
		t.Fatalf("DiffSnapshots failed: %v", err)
	}
	if !slices.Equal(d.Added, []string{"added.txt"}) {
		t.Fatalf("unexpected Added: %+v", d.Added)
	}
	if !slices.Equal(d.Deleted, []string{"gone.txt"}) {
		t.Fatalf("unexpected Deleted: %+v", d.Deleted)
	}
	if !slices.Equal(d.Modified, []string{"edit.txt", "mode.sh"}) {
		t.Fatalf("unexpected Modified: %+v", d.Modified)
	}
}
