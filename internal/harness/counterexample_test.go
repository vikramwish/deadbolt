package harness_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/crypto"
	"github.com/vikramwish/deadbolt/internal/integrity"
	"github.com/vikramwish/deadbolt/internal/ledger"
	"github.com/vikramwish/deadbolt/internal/vault"
)

// TestSmallestFalseSuccessRepro demonstrates the smallest end-to-end false-success
// sequence against the baseline Deadbolt implementation before fixes:
// protect a unique file -> degrade/remove one expected layer -> mutate live state ->
// restart via fresh CLI binary -> inspect what survived and what Deadbolt reported.
func TestSmallestFalseSuccessRepro(t *testing.T) {
	bin := buildCLI(t)
	home := t.TempDir()
	repo := t.TempDir()
	env := append(os.Environ(), "DEADBOLT_HOME="+home)

	runGit(t, repo, "init", "-b", "main")
	runGit(t, repo, "config", "user.email", "test@example.com")
	runGit(t, repo, "config", "user.name", "Test")

	const uniqueBody = "UNIQUE-RESEARCH-ARTIFACT-7f9a2b4c\n"
	uniquePath := filepath.Join(repo, "work.txt")
	mustWriteFile(t, uniquePath, uniqueBody, 0o644)
	mustWriteFile(t, filepath.Join(repo, ".github", "workflows", "ci.yml"), "name: CI\n", 0o644)
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "initial protected work")

	// 1. Protect the repo: init, snapshot, seal, install git hooks, seal again so hook is covered.
	mustCLI(t, bin, repo, env, "init", "--repo", repo)
	mustCLI(t, bin, repo, env, "install", "--repo", repo, "--git-hooks")
	mustCLI(t, bin, repo, env, "seal", "--repo", repo)
	snapOut := mustCLI(t, bin, repo, env, "snapshot", "--repo", repo, "--reason", "protect work.txt", "--json")
	var snap vault.Manifest
	if err := json.Unmarshal([]byte(snapOut), &snap); err != nil {
		t.Fatalf("parse snapshot json: %v (%s)", err, snapOut)
	}

	// 2. Degrade Layer 3 (seal/hook integrity): strip execute bit on pre-commit hook.
	hookPath := filepath.Join(repo, ".git", "hooks", "pre-commit")
	if err := os.Chmod(hookPath, 0o644); err != nil {
		t.Fatal(err)
	}
	verifyOut, verifyCode := runCLI(t, bin, repo, env, "verify", "--repo", repo)
	t.Logf("after chmod -x pre-commit: exit=%d output=%q", verifyCode, strings.TrimSpace(verifyOut))
	if verifyCode == 0 {
		t.Log("FALSE_SUCCESS_CONFIRMED [INV-SEAL-MODE]: verify reported healthy after pre-commit execute bit was removed")
	}

	// 3. Degrade Layer 4 (ledger key_id swap): keep bad signature, change key_id to unknown.
	pol, err := config.Load(filepath.Join(repo, config.PolicyFile), repo)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := crypto.LoadOrCreateKeyring(home)
	if err != nil {
		t.Fatal(err)
	}
	lstore, err := ledger.Open(home, pol.RepoID, kr)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := lstore.Read()
	if err != nil || len(entries) == 0 {
		t.Fatalf("read ledger failed: %v (len=%d)", err, len(entries))
	}
	entries[0].KeyID = "0000attacker0000"
	entries[0].Summary = "REWRITTEN-WITHOUT-KEY"
	entries[0].EntryHash = ledger.ComputeHash(entries[0])
	// Re-chain downstream hashes without possessing the real Ed25519 private key.
	for i := 1; i < len(entries); i++ {
		entries[i].PrevHash = entries[i-1].EntryHash
		entries[i].EntryHash = ledger.ComputeHash(entries[i])
	}
	var rewritten bytes.Buffer
	for _, e := range entries {
		b, _ := json.Marshal(e)
		rewritten.Write(b)
		rewritten.WriteByte('\n')
	}
	if err := os.WriteFile(lstore.Path(), rewritten.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	lvOut, lvCode := runCLI(t, bin, repo, env, "ledger-verify", "--repo", repo)
	t.Logf("after key_id swap + ledger rewrite: exit=%d output=%q", lvCode, strings.TrimSpace(lvOut))
	if lvCode == 0 {
		t.Log("FALSE_SUCCESS_CONFIRMED [INV-KEY-PIN]: ledger-verify reported INTACT on unknown key_id and forged chain")
	}

	// 4. Mutate live state: destroy work.txt, restart (fresh process), attempt restore to verify survivability.
	if err := os.Remove(uniquePath); err != nil {
		t.Fatal(err)
	}
	// Note: baseline Deadbolt restore works in-place only (no fresh --dest flag).
	restoreOut, restoreCode := runCLI(t, bin, repo, env, "restore", "--repo", repo, "--yes", snap.ID)
	t.Logf("after live wipe + restart + restore: exit=%d output=%q", restoreCode, strings.TrimSpace(restoreOut))
	got, err := os.ReadFile(uniquePath)
	if err != nil {
		t.Fatalf("unique file did not survive restore: %v", err)
	}
	if string(got) != uniqueBody {
		t.Fatalf("byte mismatch after restore: got %q want %q", string(got), uniqueBody)
	}

	// 5. Also check missing blob visibility: delete blob from vault, then call `snapshots`.
	var workRec vault.FileRecord
	for _, f := range snap.Files {
		if f.Path == "work.txt" {
			workRec = f
		}
	}
	blobPath := filepath.Join(config.VaultDir(home, pol.RepoID), "objects", workRec.SHA256[:2], workRec.SHA256)
	if err := os.Remove(blobPath); err != nil {
		t.Fatal(err)
	}
	listOut, listCode := runCLI(t, bin, repo, env, "snapshots", "--repo", repo)
	t.Logf("after deleting vault blob for work.txt: snapshots exit=%d output=%q", listCode, strings.TrimSpace(listOut))
	if listCode == 0 && strings.Contains(listOut, snap.ID) {
		t.Log("FALSE_SUCCESS_CONFIRMED [INV-VAULT-BLOB]: snapshots listed checkpoint as healthy after its blob was deleted")
	}

	// 6. Check seal key_id swap: change key_id in seal.json to unknown value.
	sealPath := filepath.Join(config.VaultDir(home, pol.RepoID), "seal.json")
	sm, err := integrity.LoadSeal(home, pol.RepoID)
	if err != nil || sm == nil {
		t.Fatalf("load seal: %v", err)
	}
	sm.KeyID = "0000attacker0000"
	sm.Signature = "deadbeef"
	sb, _ := json.MarshalIndent(sm, "", "  ")
	if err := os.WriteFile(sealPath, sb, 0o600); err != nil {
		t.Fatal(err)
	}
	// Restore hook mode first so only key_id swap is tested.
	_ = os.Chmod(hookPath, 0o755)
	svOut, svCode := runCLI(t, bin, repo, env, "verify", "--repo", repo)
	t.Logf("after seal key_id swap: exit=%d output=%q", svCode, strings.TrimSpace(svOut))
	if svCode == 0 {
		t.Log("FALSE_SUCCESS_CONFIRMED [INV-SEAL-KEY]: verify reported healthy with forged key_id and invalid signature")
	}

	// Restore fails once blob is missing even though snapshots listed it.
	if err := os.Remove(uniquePath); err != nil {
		t.Fatal(err)
	}
	failRestoreOut, failRestoreCode := runCLI(t, bin, repo, env, "restore", "--repo", repo, "--yes", snap.ID)
	t.Logf("restore with missing blob: exit=%d output=%q", failRestoreCode, strings.TrimSpace(failRestoreOut))
}

func buildCLI(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "deadbolt")
	cmd := exec.Command("go", "build", "-o", bin, "../../cmd/deadbolt")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build deadbolt: %v\n%s", err, out)
	}
	return bin
}

func runCLI(t *testing.T, bin, dir string, env []string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	cmd.Env = env
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			t.Fatalf("run %v: %v", args, err)
		}
	}
	return buf.String(), code
}

func mustCLI(t *testing.T, bin, dir string, env []string, args ...string) string {
	t.Helper()
	out, code := runCLI(t, bin, dir, env, args...)
	if code != 0 {
		t.Fatalf("cli %v exited %d:\n%s", args, code, out)
	}
	return out
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func mustWriteFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}
