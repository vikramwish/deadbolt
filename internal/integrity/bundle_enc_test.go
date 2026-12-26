package integrity

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/vikramwish/deadbolt/internal/crypto"
)

func TestEncryptedBundleRoundTripAndFailClosed(t *testing.T) {
	home := t.TempDir()
	repo := t.TempDir()
	outDir := t.TempDir()

	kr, err := crypto.LoadOrCreateKeyring(home)
	if err != nil {
		t.Fatal(err)
	}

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
	if err := os.WriteFile(filepath.Join(repo, "secret-code.txt"), []byte("precious intellectual property\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "initial")

	encPath := filepath.Join(outDir, "repo.bundle.dbenc")
	m, err := CreateEncryptedBundle(repo, encPath, "super-strong-passphrase", crypto.MinPBKDF2Iterations, kr)
	if err != nil {
		t.Fatalf("CreateEncryptedBundle: %v", err)
	}
	encBytes, err := os.ReadFile(encPath)
	if err != nil {
		t.Fatal(err)
	}
	// Ensure neither manifest fields nor git bundle header leak in plaintext.
	if bytes.Contains(encBytes, []byte("# v2 git bundle")) || bytes.Contains(encBytes, []byte(m.HeadSHA)) {
		t.Fatal("encrypted bundle leaked plaintext header or commit SHA")
	}

	// Wrong passphrase must fail without creating outBundle.
	badOut := filepath.Join(outDir, "bad.bundle")
	if _, err := DecryptAndVerifyBundle(encPath, badOut, "wrong-passphrase", kr); err == nil {
		t.Fatal("expected error for wrong passphrase")
	}
	if _, err := os.Stat(badOut); !os.IsNotExist(err) {
		t.Fatal("failed decryption must not leave plaintext output")
	}

	// Foreign keyring must fail verification without creating outBundle.
	otherHome := t.TempDir()
	otherKR, err := crypto.LoadOrCreateKeyring(otherHome)
	if err != nil {
		t.Fatal(err)
	}
	foreignOut := filepath.Join(outDir, "foreign.bundle")
	if _, err := DecryptAndVerifyBundle(encPath, foreignOut, "super-strong-passphrase", otherKR); err == nil {
		t.Fatal("expected error when verifying decrypted bundle with foreign keyring")
	}
	if _, err := os.Stat(foreignOut); !os.IsNotExist(err) {
		t.Fatal("failed key verification must not leave plaintext output")
	}

	// Valid decrypt + verify writes bundle and manifest, then clones cleanly.
	decOut := filepath.Join(outDir, "restored.bundle")
	gotM, err := DecryptAndVerifyBundle(encPath, decOut, "super-strong-passphrase", kr)
	if err != nil {
		t.Fatalf("DecryptAndVerifyBundle: %v", err)
	}
	if gotM.SHA256 != m.SHA256 || gotM.HeadSHA != m.HeadSHA {
		t.Fatalf("manifest mismatch: got %+v want %+v", gotM, m)
	}
	if ok, reason, err := VerifyBundle(decOut, kr); err != nil || !ok {
		t.Fatalf("VerifyBundle on decrypted output failed: ok=%v reason=%q err=%v", ok, reason, err)
	}
}
