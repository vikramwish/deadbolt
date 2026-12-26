package crypto_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vikramwish/deadbolt/internal/crypto"
)

func TestKeyringGenerateLoadSignVerify(t *testing.T) {
	dir := t.TempDir()

	kr1, err := crypto.LoadOrCreateKeyring(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateKeyring create failed: %v", err)
	}
	if kr1.KeyID == "" {
		t.Fatal("expected non-empty KeyID")
	}

	privPath := filepath.Join(dir, "keys", "ed25519.key")
	info, err := os.Stat(privPath)
	if err != nil {
		t.Fatalf("stat private key failed: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected private key perm 0600, got %04o", perm)
	}

	// Reload should yield the identical key ID and public key.
	kr2, err := crypto.LoadOrCreateKeyring(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateKeyring reload failed: %v", err)
	}
	if kr2.KeyID != kr1.KeyID {
		t.Fatalf("expected identical KeyID %q, got %q", kr1.KeyID, kr2.KeyID)
	}

	digest := crypto.SHA256Hex([]byte("deadbolt-integrity-payload"))
	sig := kr1.SignHex(digest)
	if !kr2.VerifyHex(digest, sig) {
		t.Fatal("expected valid Ed25519 signature verification")
	}
	if kr2.VerifyHex(digest+"0", sig) {
		t.Fatal("expected tampered digest verification to fail")
	}
	if kr2.VerifyHex(digest, sig+"ff") {
		t.Fatal("expected tampered signature verification to fail")
	}
}

func TestCanonicalRepoIDDeterministic(t *testing.T) {
	id1 := crypto.RepoID("/Users/dev/project")
	id2 := crypto.RepoID("/Users/dev/project")
	id3 := crypto.RepoID("/Users/dev/other")
	if id1 != id2 {
		t.Fatalf("expected deterministic RepoID, got %s vs %s", id1, id2)
	}
	if id1 == id3 {
		t.Fatalf("expected distinct RepoIDs for distinct paths")
	}
	if len(id1) != 16 {
		t.Fatalf("expected 16-char RepoID, got %d (%s)", len(id1), id1)
	}
}
