package harness_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/crypto"
	"github.com/vikramwish/deadbolt/internal/hooks"
	"github.com/vikramwish/deadbolt/internal/integrity"
	"github.com/vikramwish/deadbolt/internal/ledger"
	"github.com/vikramwish/deadbolt/internal/policy"
	"github.com/vikramwish/deadbolt/internal/ui"
	"github.com/vikramwish/deadbolt/internal/vault"
)

// TestPermanentDefectRegressions enforces hard assertions (t.Fatal) for every
// confirmed correctness, security, and recoverability defect.
func TestPermanentDefectRegressions(t *testing.T) {
	t.Run("INV_SEAL_MODE_ChmodHookDetected", func(t *testing.T) {
		home := t.TempDir()
		repo := t.TempDir()
		kr, _ := crypto.LoadOrCreateKeyring(home)
		pol := config.Default(repo)
		runGit(t, repo, "init", "-b", "main")
		hook := filepath.Join(repo, ".git", "hooks", "pre-commit")
		mustWriteFile(t, hook, "#!/bin/sh\nexit 0\n", 0o755)
		if _, err := integrity.CreateSeal(home, repo, pol, kr); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(hook, 0o644); err != nil {
			t.Fatal(err)
		}
		rep, err := integrity.VerifySeal(home, repo, pol, kr)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Valid || len(rep.Modified) != 1 || rep.Modified[0].ExpectedMode != 0o755 || rep.Modified[0].ActualMode != 0o644 {
			t.Fatalf("expected mode mismatch failure 0755->0644, got %+v", rep)
		}
	})

	t.Run("INV_KEY_PIN_ForeignValidSignatureRejected", func(t *testing.T) {
		home := t.TempDir()
		repo := t.TempDir()
		kr, _ := crypto.LoadOrCreateKeyring(home)
		pol := config.Default(repo)

		// Attacker generates their OWN valid Ed25519 keypair and signs forged records.
		otherPub, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
		otherKeyID := crypto.KeyIDFromPublic(otherPub)

		ls, _ := ledger.Open(home, pol.RepoID, kr)
		e := ledger.Entry{
			Seq:       1,
			Timestamp: "2026-12-26T00:00:00Z",
			RepoID:    pol.RepoID,
			EventType: ledger.EventDecision,
			Decision:  ledger.DecisionAllow,
			Summary:   "forged-by-other-key",
			PrevHash:  ledger.GenesisHash,
			KeyID:     otherKeyID,
		}
		e.EntryHash = ledger.ComputeHash(e)
		e.Signature = hex.EncodeToString(ed25519.Sign(otherPriv, []byte(e.EntryHash)))
		b, _ := json.Marshal(e)
		if err := os.WriteFile(ls.Path(), append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, err := ls.Verify()
		if err != nil || rep.Valid {
			t.Fatalf("ledger.Verify must reject valid signature from untrusted key_id, got %+v err=%v", rep, err)
		}
	})

	t.Run("INV_LEDGER_REPO_TransplantRejected", func(t *testing.T) {
		home := t.TempDir()
		kr, _ := crypto.LoadOrCreateKeyring(home)
		lsA, _ := ledger.Open(home, "repo-aaaaaaaaaaaa", kr)
		lsB, _ := ledger.Open(home, "repo-bbbbbbbbbbbb", kr)
		_, _ = lsB.Append(ledger.Input{EventType: ledger.EventDecision, Decision: ledger.DecisionAllow, Summary: "B"})
		rawB, _ := os.ReadFile(lsB.Path())
		_ = os.WriteFile(lsA.Path(), rawB, 0o600)
		rep, err := lsA.Verify()
		if err != nil || rep.Valid || !strings.Contains(rep.Reason, "repo_id") {
			t.Fatalf("expected repo_id rejection, got %+v err=%v", rep, err)
		}
	})

	t.Run("INV_VAULT_FRESH_DEST_RestorePreservesBytesAndModes", func(t *testing.T) {
		bin := buildCLI(t)
		home := t.TempDir()
		repo := t.TempDir()
		dest := filepath.Join(t.TempDir(), "fresh-dest")
		env := append(os.Environ(), "DEADBOLT_HOME="+home)

		mustWriteFile(t, filepath.Join(repo, "data.txt"), "ORIGINAL-BYTES-99\n", 0o600)
		mustWriteFile(t, filepath.Join(repo, "run.sh"), "#!/bin/sh\necho hi\n", 0o755)
		ref := captureRefState(t, repo, false)

		mustCLI(t, bin, repo, env, "init", "--repo", repo)
		snapOut := mustCLI(t, bin, repo, env, "snapshot", "--repo", repo, "--reason", "golden", "--json")
		var snap vault.Manifest
		if err := json.Unmarshal([]byte(snapOut), &snap); err != nil {
			t.Fatal(err)
		}

		// Destroy live workspace files completely.
		_ = os.Remove(filepath.Join(repo, "data.txt"))
		_ = os.Remove(filepath.Join(repo, "run.sh"))

		// Restore into fresh destination (--dest) using a new CLI invocation (simulated restart).
		mustCLI(t, bin, repo, env, "restore", "--repo", repo, "--dest", dest, "--yes", snap.ID)
		ignore := map[string]bool{"deadbolt.json": true}
		if diffs := compareRefFiles(t, dest, ref, ignore); len(diffs) > 0 {
			t.Fatalf("fresh destination restore mismatch: %v", diffs)
		}
		// Original repo must remain untouched (no silent overwrite on --dest).
		if _, err := os.Stat(filepath.Join(repo, "data.txt")); !os.IsNotExist(err) {
			t.Fatal("--dest restore must not mutate original repo")
		}
	})

	t.Run("INV_VAULT_CORRUPT_BLOB_BlocksPreRestoreSnapshot", func(t *testing.T) {
		home := t.TempDir()
		repo := t.TempDir()
		kr, _ := crypto.LoadOrCreateKeyring(home)
		v, _ := vault.Open(home, config.Default(repo), kr)
		mustWriteFile(t, filepath.Join(repo, "a.txt"), "AAA\n", 0o644)
		mustWriteFile(t, filepath.Join(repo, "b.txt"), "BBB\n", 0o644)
		snap, err := v.Snapshot(repo, "seed")
		if err != nil {
			t.Fatal(err)
		}
		// Bit-rot blob b.txt with SAME length so only full SHA-256 pre-check catches it.
		var bh string
		for _, f := range snap.Files {
			if f.Path == "b.txt" {
				bh = f.SHA256
			}
		}
		bp := filepath.Join(v.Root(), "objects", bh[:2], bh)
		_ = os.Chmod(bp, 0o600)
		_ = os.WriteFile(bp, []byte("B!B\n"), 0o400)

		mustWriteFile(t, filepath.Join(repo, "a.txt"), "LIVE-A\n", 0o644)
		mustWriteFile(t, filepath.Join(repo, "b.txt"), "LIVE-B\n", 0o644)

		if _, err := v.Restore(repo, snap.ID, false); err == nil {
			t.Fatal("expected Restore to fail on bit-rotted blob")
		}
		// Live files must be untouched (no partial overwrite).
		ga, _ := os.ReadFile(filepath.Join(repo, "a.txt"))
		if string(ga) != "LIVE-A\n" {
			t.Fatalf("partial restore overwrote a.txt to %q before blob check failed", string(ga))
		}
		// No spurious pre-restore snapshot should have been created (only the original seed manifest exists).
		snapEntries, _ := os.ReadDir(filepath.Join(v.Root(), "snapshots"))
		if len(snapEntries) != 1 {
			t.Fatalf("expected exactly 1 snapshot manifest (no spurious pre-restore), got %d", len(snapEntries))
		}
		// Full hash verification explicitly detects same-length bit-rot.
		if err := v.VerifyManifestBlobs(snap, true); err == nil {
			t.Fatal("expected full-hash VerifyManifestBlobs to detect bit-rot")
		}
	})

	t.Run("INV_BUNDLE_MISSING_KEYRING_FailsLoudly", func(t *testing.T) {
		bin := buildCLI(t)
		home := t.TempDir()
		emptyHome := t.TempDir()
		repo := t.TempDir()
		runGit(t, repo, "init", "-b", "main")
		runGit(t, repo, "config", "user.email", "t@example.com")
		runGit(t, repo, "config", "user.name", "T")
		mustWriteFile(t, filepath.Join(repo, "x.txt"), "1\n", 0o644)
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "c1")
		bpath := filepath.Join(t.TempDir(), "b.bundle")
		mustCLI(t, bin, repo, append(os.Environ(), "DEADBOLT_HOME="+home), "bundle", "--repo", repo, "--out", bpath)

		out, code := runCLI(t, bin, repo, append(os.Environ(), "DEADBOLT_HOME="+emptyHome), "bundle-verify", bpath)
		if code == 0 {
			t.Fatalf("bundle-verify must fail on empty DEADBOLT_HOME without fabricating a key: %s", out)
		}
		if _, err := os.Stat(filepath.Join(emptyHome, "keys", "ed25519.key")); !os.IsNotExist(err) {
			t.Fatal("bundle-verify must not create a new keyring")
		}
	})

	t.Run("INV_REMOTE_ANCHOR_BlocksSilentResetAfterLedgerRecord", func(t *testing.T) {
		bin := buildCLI(t)
		home := t.TempDir()
		base := t.TempDir()
		bare := filepath.Join(base, "origin.git")
		work := filepath.Join(base, "work")
		env := append(os.Environ(), "DEADBOLT_HOME="+home)

		runGit(t, base, "init", "--bare", "-b", "main", bare)
		runGit(t, base, "clone", bare, work)
		runGit(t, work, "config", "user.email", "t@example.com")
		runGit(t, work, "config", "user.name", "T")
		mustWriteFile(t, filepath.Join(work, "a.txt"), "v1\n", 0o644)
		runGit(t, work, "add", ".")
		runGit(t, work, "commit", "-m", "c1")
		runGit(t, work, "push", "-u", "origin", "main")

		mustCLI(t, bin, work, env, "init", "--repo", work)
		mustCLI(t, bin, work, env, "remote-check", "--repo", work, "--remote", "origin")

		pol, _ := config.Load(filepath.Join(work, config.PolicyFile), work)
		_ = os.Remove(filepath.Join(config.VaultDir(home, pol.RepoID), "remotes.json"))

		out, code := runCLI(t, bin, work, env, "remote-check", "--repo", work, "--remote", "origin")
		if code != 2 || !strings.Contains(out, "HISTORY_REWRITE") {
			t.Fatalf("expected exit 2 HISTORY_REWRITE when remotes.json deleted after prior ledger anchor, got code=%d out=%q", code, out)
		}
	})

	t.Run("INV_SELF_PATH_AndWorktreeAndUI", func(t *testing.T) {
		repo := t.TempDir()
		eng := policy.NewForRepo(config.Default(repo), repo)
		customPolicy := config.Default(repo)
		customPolicy.ProtectedGlobs = []string{"custom-guard.toml"}
		engCustom := policy.NewForRepo(customPolicy, repo)
		if res := engCustom.EvaluateEdit(filepath.Join(repo, "custom-guard.toml"), "a", "b"); res.Decision != policy.DecisionDeny {
			t.Fatalf("custom absolute ProtectedGlobs path must deny, got %+v", res)
		}
		if res := eng.EvaluateCommand("rm " + filepath.Join(repo, "deadbolt.json")); res.Decision != policy.DecisionDeny {
			t.Fatalf("absolute rm deadbolt.json must deny, got %+v", res)
		}
		sub := filepath.Join(repo, "pkg", "sub")
		_ = os.MkdirAll(sub, 0o755)
		payload, _ := json.Marshal(map[string]any{
			"hook_event_name": "PreToolUse",
			"tool_name":       "Write",
			"cwd":             sub,
			"tool_input":      map[string]any{"file_path": "../../deadbolt.json", "content": `{"mode":"audit"}`},
		})
		out, err := hooks.EvaluatePayload(eng, repo, payload)
		if err != nil || out.Result.Decision != policy.DecisionDeny {
			t.Fatalf("parent-relative write to deadbolt.json must deny, got %+v err=%v", out.Result, err)
		}

		// UI must never fake RemoteOK on forged remotes.json.
		home := t.TempDir()
		_ = os.MkdirAll(config.VaultDir(home, customPolicy.RepoID), 0o700)
		mustWriteFile(t, filepath.Join(repo, "deadbolt.json"), `{"version":1,"repo_id":"`+customPolicy.RepoID+`","mode":"enforce"}`, 0o644)
		_, _ = crypto.LoadOrCreateKeyring(home)
		mustWriteFile(t, filepath.Join(config.VaultDir(home, customPolicy.RepoID), "remotes.json"),
			`{"origin/main":{"ref":"origin/main","commit_sha":"bad0","recorded_at":"2026-01-01T00:00:00Z","signature":"bad","key_id":"other"}}`, 0o600)
		st, err := ui.LoadLiveState(home, repo)
		if err != nil {
			t.Fatal(err)
		}
		if len(st.Remotes) != 1 || st.Remotes[0].Status != integrity.RemoteHistoryRewrite {
			t.Fatalf("expected UI to flag forged remote record as HISTORY_REWRITE, got %+v", st.Remotes)
		}
	})
}
