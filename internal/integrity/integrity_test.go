package integrity_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/crypto"
	"github.com/vikramwish/deadbolt/internal/integrity"
)

func TestSealAndVerifyDetectsTamperingMissingAndAdded(t *testing.T) {
	home := t.TempDir()
	repo := t.TempDir()
	kr, err := crypto.LoadOrCreateKeyring(home)
	if err != nil {
		t.Fatal(err)
	}
	pol := config.Default(repo)

	wfDir := filepath.Join(repo, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ciFile := filepath.Join(wfDir, "ci.yml")
	if err := os.WriteFile(ciFile, []byte("name: CI\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/test\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	manifest, err := integrity.CreateSeal(home, repo, pol, kr)
	if err != nil {
		t.Fatalf("CreateSeal failed: %v", err)
	}
	if len(manifest.Files) != 2 {
		t.Fatalf("expected 2 sealed files, got %d", len(manifest.Files))
	}

	okRep, err := integrity.VerifySeal(home, repo, pol, kr)
	if err != nil {
		t.Fatalf("VerifySeal error: %v", err)
	}
	if !okRep.Valid {
		t.Fatalf("expected valid seal, got %+v", okRep)
	}

	// Tamper 1 byte in ci.yml, remove go.mod, add rogue workflow.
	if err := os.WriteFile(ciFile, []byte("name: C!\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(repo, "go.mod")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wfDir, "evil.yml"), []byte("name: evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	badRep, err := integrity.VerifySeal(home, repo, pol, kr)
	if err != nil {
		t.Fatalf("VerifySeal error: %v", err)
	}
	if badRep.Valid {
		t.Fatal("expected invalid seal after tampering")
	}
	if len(badRep.Modified) != 1 || badRep.Modified[0].Path != ".github/workflows/ci.yml" {
		t.Fatalf("unexpected Modified: %+v", badRep.Modified)
	}
	if len(badRep.Missing) != 1 || badRep.Missing[0] != "go.mod" {
		t.Fatalf("unexpected Missing: %+v", badRep.Missing)
	}
	if len(badRep.Added) != 1 || badRep.Added[0] != ".github/workflows/evil.yml" {
		t.Fatalf("unexpected Added: %+v", badRep.Added)
	}
}

func TestRemoteCheckDetectsForcePushHistoryRewrite(t *testing.T) {
	home := t.TempDir()
	base := t.TempDir()
	bare := filepath.Join(base, "origin.git")
	work := filepath.Join(base, "work")
	kr, err := crypto.LoadOrCreateKeyring(home)
	if err != nil {
		t.Fatal(err)
	}

	runGit(t, base, "init", "--bare", "-b", "main", bare)
	runGit(t, base, "clone", bare, work)
	runGit(t, work, "config", "user.email", "test@example.com")
	runGit(t, work, "config", "user.name", "Test User")
	if err := os.WriteFile(filepath.Join(work, "a.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, work, "add", ".")
	runGit(t, work, "commit", "-m", "initial")
	runGit(t, work, "push", "-u", "origin", "main")

	pol := config.Default(work)
	rep1, err := integrity.CheckRemote(home, work, pol, kr, "origin", false)
	if err != nil {
		t.Fatalf("CheckRemote #1 failed: %v", err)
	}
	if rep1.Status != integrity.RemoteRecorded {
		t.Fatalf("expected RECORDED, got %+v", rep1)
	}

	// Fast-forward commit -> OK.
	if err := os.WriteFile(filepath.Join(work, "a.txt"), []byte("v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, work, "add", ".")
	runGit(t, work, "commit", "-m", "ff")
	runGit(t, work, "push", "origin", "main")

	rep2, err := integrity.CheckRemote(home, work, pol, kr, "origin", false)
	if err != nil {
		t.Fatalf("CheckRemote #2 failed: %v", err)
	}
	if rep2.Status != integrity.RemoteOK {
		t.Fatalf("expected OK on fast-forward, got %+v", rep2)
	}

	// Simulate malicious upstream force-push from a second clone.
	attacker := filepath.Join(base, "attacker")
	runGit(t, base, "clone", bare, attacker)
	runGit(t, attacker, "config", "user.email", "evil@example.com")
	runGit(t, attacker, "config", "user.name", "Evil")
	runGit(t, attacker, "checkout", "--orphan", "rewrite")
	if err := os.WriteFile(filepath.Join(attacker, "a.txt"), []byte("rewritten\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, attacker, "add", ".")
	runGit(t, attacker, "commit", "-m", "rewrite history")
	runGit(t, attacker, "push", "--force", "origin", "rewrite:main")

	rep3, err := integrity.CheckRemote(home, work, pol, kr, "origin", true)
	if err != nil {
		t.Fatalf("CheckRemote #3 failed: %v", err)
	}
	if rep3.Status != integrity.RemoteHistoryRewrite {
		t.Fatalf("expected HISTORY_REWRITE after force push, got %+v", rep3)
	}
}

func TestBundleCreateAndVerify(t *testing.T) {
	home := t.TempDir()
	repo := t.TempDir()
	kr, err := crypto.LoadOrCreateKeyring(home)
	if err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "init", "-b", "main")
	runGit(t, repo, "config", "user.email", "test@example.com")
	runGit(t, repo, "config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(repo, "code.go"), []byte("package p\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "seed")

	out := filepath.Join(t.TempDir(), "backup.bundle")
	manifest, err := integrity.CreateBundle(repo, out, kr)
	if err != nil {
		t.Fatalf("CreateBundle failed: %v", err)
	}
	if manifest.SHA256 == "" || manifest.Signature == "" {
		t.Fatalf("expected signed bundle manifest, got %+v", manifest)
	}

	ok, reason, err := integrity.VerifyBundle(out, kr)
	if err != nil || !ok {
		t.Fatalf("expected valid bundle, got ok=%v reason=%q err=%v", ok, reason, err)
	}

	// Corrupt 1 byte of the bundle file.
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 0xff
	if err := os.WriteFile(out, data, 0o644); err != nil {
		t.Fatal(err)
	}
	ok, reason, err = integrity.VerifyBundle(out, kr)
	if err != nil {
		t.Fatalf("unexpected io err: %v", err)
	}
	if ok || !strings.Contains(reason, "SHA-256") {
		t.Fatalf("expected SHA-256 mismatch failure, got ok=%v reason=%q", ok, reason)
	}

	// Malformed short SHA-256 in manifest must fail cleanly without slice-bounds panic.
	if err := os.WriteFile(out+".manifest.json", []byte(`{"bundle_file":"backup.bundle","sha256":"abc"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	ok, reason, err = integrity.VerifyBundle(out, kr)
	if err != nil || ok || !strings.Contains(reason, "SHA-256") {
		t.Fatalf("expected clean mismatch on short manifest SHA, got ok=%v reason=%q err=%v", ok, reason, err)
	}
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
}
