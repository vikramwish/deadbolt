package harness_test

import (
	"bytes"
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

// TestReproKnownDefects reproduces each confirmed/candidate defect on the codebase.
// Before fixes, it logs CONFIRMED_DEFECT lines rather than aborting so all defects are mapped in one pass.
// After fixes, TestNoRegressionsOnConfirmedDefects asserts every defect is closed.
func TestReproAllDefects(t *testing.T) {
	t.Run("D02_UnknownKeyIDBypass", func(t *testing.T) {
		home := t.TempDir()
		repo := t.TempDir()
		kr, err := crypto.LoadOrCreateKeyring(home)
		if err != nil {
			t.Fatal(err)
		}
		pol := config.Default(repo)
		ls, err := ledger.Open(home, pol.RepoID, kr)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ls.Append(ledger.Input{EventType: ledger.EventDecision, Decision: ledger.DecisionAllow, Summary: "legit"})
		if err != nil {
			t.Fatal(err)
		}
		// Attacker rewrites ALL entries with unknown key_id and valid SHA-256 chain (NO private key!).
		entries, _ := ls.Read()
		entries[0].KeyID = "attacker00000000"
		entries[0].Summary = "FORGED"
		entries[0].Signature = "deadbeef"
		entries[0].EntryHash = ledger.ComputeHash(entries[0])
		b, _ := json.Marshal(entries[0])
		if err := os.WriteFile(ls.Path(), append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, err := ls.Verify()
		if err != nil {
			t.Fatal(err)
		}
		if rep.Valid {
			t.Log("CONFIRMED D-02a: ledger.Verify returned Valid=true on unknown key_id + forged signature")
		} else {
			t.Logf("FIXED D-02a: ledger.Verify rejected unknown key_id (%s)", rep.Reason)
		}

		// Same bypass on seal.json.
		mustWriteFile(t, filepath.Join(repo, "go.mod"), "module x\n", 0o644)
		sm, err := integrity.CreateSeal(home, repo, pol, kr)
		if err != nil {
			t.Fatal(err)
		}
		sm.KeyID = "attacker00000000"
		sm.Signature = "deadbeef"
		// Recompute ManifestHash with zero private key.
		payload := struct {
			CreatedAt string                 `json:"created_at"`
			RepoID    string                 `json:"repo_id"`
			Files     []integrity.SealedFile `json:"files"`
			KeyID     string                 `json:"key_id"`
		}{sm.CreatedAt, sm.RepoID, sm.Files, sm.KeyID}
		pb, _ := json.Marshal(payload)
		sm.ManifestHash = crypto.SHA256Hex(pb)
		sb, _ := json.MarshalIndent(sm, "", "  ")
		_ = os.WriteFile(filepath.Join(config.VaultDir(home, pol.RepoID), "seal.json"), sb, 0o600)
		srep, err := integrity.VerifySeal(home, repo, pol, kr)
		if err != nil {
			t.Fatal(err)
		}
		if srep.Valid {
			t.Log("CONFIRMED D-02b: integrity.VerifySeal returned Valid=true on unknown key_id + recomputed hash")
		} else {
			t.Logf("FIXED D-02b: integrity.VerifySeal rejected unknown key_id (%s)", srep.Reason)
		}

		// Same bypass on bundle manifest.
		runGit(t, repo, "init", "-b", "main")
		runGit(t, repo, "config", "user.email", "t@example.com")
		runGit(t, repo, "config", "user.name", "T")
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "c1")
		bpath := filepath.Join(t.TempDir(), "b.bundle")
		bm, err := integrity.CreateBundle(repo, bpath, kr)
		if err != nil {
			t.Fatal(err)
		}
		bm.KeyID = "attacker00000000"
		bm.Signature = "deadbeef"
		bb, _ := json.MarshalIndent(bm, "", "  ")
		_ = os.WriteFile(bpath+".manifest.json", bb, 0o644)
		ok, reason, err := integrity.VerifyBundle(bpath, kr)
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			t.Log("CONFIRMED D-02c: integrity.VerifyBundle returned ok=true on unknown key_id + forged signature")
		} else {
			t.Logf("FIXED D-02c: integrity.VerifyBundle rejected unknown key_id (%s)", reason)
		}
	})

	t.Run("D03_CrossRepoLedgerTransplant", func(t *testing.T) {
		home := t.TempDir()
		kr, err := crypto.LoadOrCreateKeyring(home)
		if err != nil {
			t.Fatal(err)
		}
		lsA, _ := ledger.Open(home, "repo-aaaaaaaaaaaa", kr)
		lsB, _ := ledger.Open(home, "repo-bbbbbbbbbbbb", kr)
		_, _ = lsB.Append(ledger.Input{EventType: ledger.EventDecision, Decision: ledger.DecisionAllow, Summary: "from-B"})
		rawB, _ := os.ReadFile(lsB.Path())
		_ = os.WriteFile(lsA.Path(), rawB, 0o600)
		rep, _ := lsA.Verify()
		if rep.Valid {
			t.Log("CONFIRMED D-03: ledger.Verify accepted repo-B ledger transplanted into repo-A")
		} else {
			t.Logf("FIXED D-03: ledger.Verify rejected transplanted ledger (%s)", rep.Reason)
		}
	})

	t.Run("D04_SilentLedgerWriteFailure", func(t *testing.T) {
		bin := buildCLI(t)
		home := t.TempDir()
		repo := t.TempDir()
		env := append(os.Environ(), "DEADBOLT_HOME="+home)
		mustWriteFile(t, filepath.Join(repo, "f.txt"), "hello\n", 0o644)
		mustCLI(t, bin, repo, env, "init", "--repo", repo)
		pol, _ := config.Load(filepath.Join(repo, config.PolicyFile), repo)
		// Replace ledger.jsonl with a directory so every Append fails.
		lp := filepath.Join(config.VaultDir(home, pol.RepoID), "ledger.jsonl")
		_ = os.Remove(lp)
		if err := os.MkdirAll(lp, 0o700); err != nil {
			t.Fatal(err)
		}
		out, code := runCLI(t, bin, repo, env, "snapshot", "--repo", repo, "--reason", "with-broken-ledger")
		if code == 0 {
			t.Logf("CONFIRMED D-04: snapshot exited 0 despite ledger write failure (%q)", strings.TrimSpace(out))
		} else {
			t.Logf("FIXED D-04: snapshot failed loudly when ledger write failed (exit=%d %q)", code, strings.TrimSpace(out))
		}
	})

	t.Run("D06_TruncatedBlobTrustedOnRetry", func(t *testing.T) {
		home := t.TempDir()
		repo := t.TempDir()
		kr, _ := crypto.LoadOrCreateKeyring(home)
		pol := config.Default(repo)
		v, _ := vault.Open(home, pol, kr)
		p := filepath.Join(repo, "important.txt")
		mustWriteFile(t, p, "GOLD-CONTENT-12345\n", 0o644)
		s1, err := v.Snapshot(repo, "s1")
		if err != nil {
			t.Fatal(err)
		}
		h := s1.Files[0].SHA256
		bp := filepath.Join(v.Root(), "objects", h[:2], h)
		// Simulate crash-truncated blob at objects/<prefix>/<hash>.
		_ = os.Chmod(bp, 0o600)
		if err := os.WriteFile(bp, []byte{}, 0o400); err != nil {
			t.Fatal(err)
		}
		// Retry snapshot while live file still has GOLD-CONTENT-12345.
		if _, err := v.Snapshot(repo, "s2-retry"); err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(bp)
		if len(data) == 0 {
			t.Log("CONFIRMED D-06: storeBlob trusted truncated 0-byte blob on snapshot retry")
		} else {
			t.Log("FIXED D-06: storeBlob repaired corrupted blob from verified live bytes")
		}
	})

	t.Run("D08_RemoteBaselineDeleteAndDetachedHead", func(t *testing.T) {
		home := t.TempDir()
		base := t.TempDir()
		bare := filepath.Join(base, "origin.git")
		work := filepath.Join(base, "work")
		kr, _ := crypto.LoadOrCreateKeyring(home)
		runGit(t, base, "init", "--bare", "-b", "main", bare)
		runGit(t, base, "clone", bare, work)
		runGit(t, work, "config", "user.email", "t@example.com")
		runGit(t, work, "config", "user.name", "T")
		mustWriteFile(t, filepath.Join(work, "a.txt"), "v1\n", 0o644)
		runGit(t, work, "add", ".")
		runGit(t, work, "commit", "-m", "c1")
		runGit(t, work, "push", "-u", "origin", "main")
		pol := config.Default(work)
		_, _ = integrity.CheckRemote(home, work, pol, kr, "origin", false)
		// Delete remotes.json and check again.
		_ = os.Remove(filepath.Join(config.VaultDir(home, pol.RepoID), "remotes.json"))
		rep, err := integrity.CheckRemote(home, work, pol, kr, "origin", false)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("NOTE D-08a: deleting remotes.json yielded status=%s (%s) — missing external anchor allows re-pinning", rep.Status, rep.Detail)

		// Detached HEAD check on non-main branch.
		sha := runGit(t, work, "rev-parse", "HEAD")
		runGit(t, work, "checkout", "--detach", sha)
		rep2, err := integrity.CheckRemote(home, work, pol, kr, "origin", false)
		t.Logf("NOTE D-08b: detached HEAD check yielded status=%s branch=%q err=%v", rep2.Status, rep2.Branch, err)
	})

	t.Run("D09_NonAtomicBundleOverwrite", func(t *testing.T) {
		home := t.TempDir()
		repo := t.TempDir()
		kr, _ := crypto.LoadOrCreateKeyring(home)
		runGit(t, repo, "init", "-b", "main")
		runGit(t, repo, "config", "user.email", "t@example.com")
		runGit(t, repo, "config", "user.name", "T")
		mustWriteFile(t, filepath.Join(repo, "x.txt"), "v1\n", 0o644)
		runGit(t, repo, "add", ".")
		runGit(t, repo, "commit", "-m", "c1")
		bpath := filepath.Join(t.TempDir(), "backup.bundle")
		if _, err := integrity.CreateBundle(repo, bpath, kr); err != nil {
			t.Fatal(err)
		}
		origBytes, _ := os.ReadFile(bpath)
		// Point CreateBundle at an un-bundled repo (no commits) targeting existing bpath.
		emptyRepo := t.TempDir()
		runGit(t, emptyRepo, "init", "-b", "main")
		_, err := integrity.CreateBundle(emptyRepo, bpath, kr)
		if err == nil {
			t.Fatal("expected error bundling empty repo")
		}
		afterBytes, _ := os.ReadFile(bpath)
		if !bytes.Equal(origBytes, afterBytes) {
			t.Log("CONFIRMED D-09: failed CreateBundle corrupted previous valid bundle at target path")
		} else {
			t.Log("FIXED/SAFE D-09: previous valid bundle remained intact after failed CreateBundle")
		}
	})

	t.Run("D10_AbsPathSelfProtectionBypass", func(t *testing.T) {
		repo := t.TempDir()
		pol := config.Default(repo)
		eng := policy.New(pol)
		absPolicy := filepath.Join(repo, "deadbolt.json")
		resEdit := eng.EvaluateEdit(absPolicy, `{"mode":"enforce"}`, `{"mode":"audit"}`)
		if resEdit.Decision != policy.DecisionDeny {
			t.Logf("CONFIRMED D-10a: absolute path Edit %s bypassed self.protect-path (got %s)", absPolicy, resEdit.Decision)
		} else {
			t.Log("FIXED D-10a: absolute path Edit blocked by self.protect-path")
		}
		resCmd := eng.EvaluateCommand("rm " + absPolicy)
		if resCmd.Decision != policy.DecisionDeny {
			t.Logf("CONFIRMED D-10b: absolute path rm %s bypassed self.protect-path (got %s)", absPolicy, resCmd.Decision)
		} else {
			t.Log("FIXED D-10b: absolute path rm blocked by self.protect-path")
		}
		// Also test symlink inside repo or parent path traversal in command.
		resHook := eng.EvaluateCommand("chmod 000 " + filepath.Join(repo, ".git", "hooks", "pre-commit"))
		if resHook.Decision != policy.DecisionDeny {
			t.Logf("CONFIRMED D-10c: absolute path chmod .git/hooks/pre-commit bypassed self.protect-path (got %s)", resHook.Decision)
		} else {
			t.Log("FIXED D-10c: absolute path chmod .git/hooks/pre-commit blocked")
		}
		// Check hook adapter with relative Cwd inside subdirectory.
		sub := filepath.Join(repo, "src")
		_ = os.MkdirAll(sub, 0o755)
		payload, _ := json.Marshal(map[string]any{
			"hook_event_name": "PreToolUse",
			"tool_name":       "Write",
			"cwd":             sub,
			"tool_input": map[string]any{
				"file_path": "../deadbolt.json",
				"content":   `{"mode":"audit"}`,
			},
		})
		out, err := hooks.EvaluatePayload(eng, repo, payload)
		if err != nil {
			t.Fatal(err)
		}
		if out.Result.Decision != policy.DecisionDeny {
			t.Logf("CONFIRMED D-10d: subdir-relative ../deadbolt.json Write bypassed self.protect-path (got %s target=%q)", out.Result.Decision, out.Target)
		} else {
			t.Log("FIXED D-10d: subdir-relative ../deadbolt.json Write blocked")
		}
	})

	t.Run("D11_LinkedWorktreeAndPackedRefs", func(t *testing.T) {
		base := t.TempDir()
		mainRepo := filepath.Join(base, "main")
		wtRepo := filepath.Join(base, "worktree")
		runGit(t, base, "init", "-b", "main", mainRepo)
		runGit(t, mainRepo, "config", "user.email", "t@example.com")
		runGit(t, mainRepo, "config", "user.name", "T")
		mustWriteFile(t, filepath.Join(mainRepo, "file.txt"), "wt-test\n", 0o644)
		runGit(t, mainRepo, "add", ".")
		runGit(t, mainRepo, "commit", "-m", "init")
		runGit(t, mainRepo, "pack-refs", "--all")
		runGit(t, mainRepo, "worktree", "add", "-b", "feat", wtRepo)

		// Snapshot packed-ref main repo and linked worktree.
		home := t.TempDir()
		kr, _ := crypto.LoadOrCreateKeyring(home)
		vMain, _ := vault.Open(home, config.Default(mainRepo), kr)
		sMain, err := vMain.Snapshot(mainRepo, "packed")
		if err != nil {
			t.Fatal(err)
		}
		if sMain.GitHead == "" {
			t.Log("CONFIRMED D-11a: vault.Snapshot missed GitHead when refs are packed in .git/packed-refs")
		} else {
			t.Logf("FIXED D-11a: packed-refs GitHead=%s", sMain.GitHead[:10])
		}
		vWT, _ := vault.Open(home, config.Default(wtRepo), kr)
		sWT, err := vWT.Snapshot(wtRepo, "worktree")
		if err != nil {
			t.Fatal(err)
		}
		if sWT.GitHead == "" {
			t.Log("CONFIRMED D-11b: vault.Snapshot missed GitHead in linked worktree (.git file)")
		} else {
			t.Logf("FIXED D-11b: linked worktree GitHead=%s", sWT.GitHead[:10])
		}
		if _, err := hooks.InstallGitHooks(wtRepo, "deadbolt", true); err != nil {
			t.Logf("CONFIRMED D-11c: InstallGitHooks failed on linked worktree: %v", err)
		} else {
			t.Log("FIXED D-11c: InstallGitHooks works on linked worktree")
		}
	})

	t.Run("D12_UISwallowsErrorsAndFakesRemoteOK", func(t *testing.T) {
		home := t.TempDir()
		base := t.TempDir()
		bare := filepath.Join(base, "origin.git")
		work := filepath.Join(base, "work")
		kr, _ := crypto.LoadOrCreateKeyring(home)
		runGit(t, base, "init", "--bare", "-b", "main", bare)
		runGit(t, base, "clone", bare, work)
		runGit(t, work, "config", "user.email", "t@example.com")
		runGit(t, work, "config", "user.name", "T")
		mustWriteFile(t, filepath.Join(work, "a.txt"), "v1\n", 0o644)
		runGit(t, work, "add", ".")
		runGit(t, work, "commit", "-m", "c1")
		runGit(t, work, "push", "-u", "origin", "main")
		pol := config.Default(work)
		_, _ = integrity.CheckRemote(home, work, pol, kr, "origin", false)
		// Forge remotes.json signature with unknown key_id and bogus SHA.
		rp := filepath.Join(config.VaultDir(home, pol.RepoID), "remotes.json")
		forged := `{"origin/main":{"ref":"origin/main","commit_sha":"deadbeefdeadbeef","recorded_at":"2026-01-01T00:00:00Z","signature":"bad","key_id":"attacker00000000"}}`
		_ = os.WriteFile(rp, []byte(forged), 0o600)
		st, err := ui.LoadLiveState(home, work)
		if err != nil {
			t.Fatalf("LoadLiveState err: %v", err)
		}
		if len(st.Remotes) > 0 && st.Remotes[0].Status == integrity.RemoteOK {
			t.Logf("CONFIRMED D-12: ui.LoadLiveState reported forged/unchecked remote record as RemoteOK (%s)", st.Remotes[0].CurrentSHA)
		} else {
			t.Logf("FIXED D-12: ui.LoadLiveState flagged forged/stale remote record (%+v)", st.Remotes)
		}
	})
}
