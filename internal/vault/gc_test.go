package vault_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/crypto"
	"github.com/vikramwish/deadbolt/internal/vault"
)

func TestVaultPruneRetainsReferencedBlobsAndListDeepCatchesBitRot(t *testing.T) {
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

	mustWrite(t, filepath.Join(repo, "keep.txt"), "SHARED-ACROSS-ALL\n")
	mustWrite(t, filepath.Join(repo, "old.txt"), "ONLY-IN-SNAP-1\n")
	s1, err := v.Snapshot(repo, "s1")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)

	if err := os.Remove(filepath.Join(repo, "old.txt")); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(repo, "new.txt"), "ONLY-IN-SNAP-2\n")
	s2, err := v.Snapshot(repo, "s2")
	if err != nil {
		t.Fatal(err)
	}

	// Dry-run must not delete s1 or any blob.
	dry, err := v.Prune(1, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(dry.PrunedSnapshots) != 1 || dry.PrunedSnapshots[0] != s1.ID || dry.RemovedBlobs != 1 {
		t.Fatalf("unexpected dry-run prune result: %+v", dry)
	}
	if _, err := v.Load(s1.ID); err != nil {
		t.Fatal("dry-run prune must not delete s1 manifest")
	}

	// Real prune deletes s1 + old.txt blob, keeps s2 + shared keep.txt + new.txt blobs.
	real, err := v.Prune(1, false)
	if err != nil {
		t.Fatal(err)
	}
	if real.KeptSnapshots != 1 || real.RemovedBlobs != 1 {
		t.Fatalf("unexpected prune result: %+v", real)
	}

	// Restoring s2 into a fresh destination must succeed with exact content.
	dest := t.TempDir()
	if _, err := v.RestoreTo(dest, s2.ID, false); err != nil {
		t.Fatalf("restore s2 after prune failed: %v", err)
	}
	gotKeep, _ := os.ReadFile(filepath.Join(dest, "keep.txt"))
	if string(gotKeep) != "SHARED-ACROSS-ALL\n" {
		t.Fatalf("shared blob was mistakenly pruned: %q", gotKeep)
	}

	// Same-length bit-rot must be caught by ListDeep!
	var newHash string
	for _, f := range s2.Files {
		if f.Path == "new.txt" {
			newHash = f.SHA256
		}
	}
	bp := filepath.Join(v.Root(), "objects", newHash[:2], newHash)
	_ = os.Chmod(bp, 0o600)
	_ = os.WriteFile(bp, []byte("ONLY-IN-SNAP-!\n"), 0o400)
	snaps, issues, err := v.ListDeep()
	if err != nil {
		t.Fatal(err)
	}
	if len(snaps) != 0 || len(issues) != 1 {
		t.Fatalf("expected ListDeep to flag bit-rot, got snaps=%d issues=%v", len(snaps), issues)
	}
	// Prune must refuse to run when any snapshot has an integrity issue.
	if _, err := v.Prune(1, false); err == nil {
		t.Fatal("expected Prune to refuse running while snapshot has integrity issues")
	}
}
