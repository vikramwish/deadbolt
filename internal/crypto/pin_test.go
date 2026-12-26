package crypto_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vikramwish/deadbolt/internal/crypto"
)

func TestLoadKeyringErrorsAndTrustedKeyPin(t *testing.T) {
	empty := t.TempDir()
	if _, err := crypto.LoadKeyring(empty); err == nil {
		t.Fatal("expected LoadKeyring to fail on missing key")
	}

	badDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(badDir, "keys"), 0o700)
	_ = os.WriteFile(filepath.Join(badDir, "keys", "ed25519.key"), []byte("not-hex!\n"), 0o600)
	if _, err := crypto.LoadKeyring(badDir); err == nil {
		t.Fatal("expected LoadKeyring to fail on invalid hex")
	}

	_ = os.WriteFile(filepath.Join(badDir, "keys", "ed25519.key"), []byte("deadbeef\n"), 0o600)
	if _, err := crypto.LoadKeyring(badDir); err == nil {
		t.Fatal("expected LoadKeyring to fail on wrong key length")
	}

	home := t.TempDir()
	kr, err := crypto.LoadOrCreateKeyring(home)
	if err != nil {
		t.Fatal(err)
	}
	// No env pin set -> passes.
	t.Setenv(crypto.TrustedKeyEnv, "")
	if err := crypto.CheckTrustedKeyPin(kr); err != nil {
		t.Fatalf("unexpected error with empty pin: %v", err)
	}
	// Matching pin -> passes.
	t.Setenv(crypto.TrustedKeyEnv, kr.KeyID)
	if err := crypto.CheckTrustedKeyPin(kr); err != nil {
		t.Fatalf("unexpected error with matching pin: %v", err)
	}
	// Mismatched pin -> rejects replacement keyring!
	t.Setenv(crypto.TrustedKeyEnv, "0000000000000000")
	if err := crypto.CheckTrustedKeyPin(kr); err == nil {
		t.Fatal("expected CheckTrustedKeyPin to reject mismatched keyring")
	}
}
