package integrity_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/crypto"
	"github.com/vikramwish/deadbolt/internal/integrity"
)

func TestCreateSealDeduplicatesOverlappingGlobs(t *testing.T) {
	home := t.TempDir()
	repo := t.TempDir()
	kr, err := crypto.LoadOrCreateKeyring(home)
	if err != nil {
		t.Fatal(err)
	}
	pol := config.Default(repo)
	pol.SealGlobs = []string{"go.mod", "*.mod", "go.mod"}
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module dedup\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := integrity.CreateSeal(home, repo, pol, kr)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Files) != 1 {
		t.Fatalf("expected exactly 1 deduplicated sealed file, got %d: %+v", len(m.Files), m.Files)
	}
}
