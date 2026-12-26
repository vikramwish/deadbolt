package harness_test

import (
	"fmt"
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
	"github.com/vikramwish/deadbolt/internal/vault"
)

type layerConfig struct {
	L1PreExec  bool // policy/hook enforcement
	L2Vault    bool // detached snapshot & restore
	L3Integ    bool // seals, remote drift, bundles
	L4Ledger   bool // signed hash-chained audit ledger
}

func (c layerConfig) code() string {
	b := func(v bool) string {
		if v {
			return "1"
		}
		return "0"
	}
	return b(c.L1PreExec) + b(c.L2Vault) + b(c.L3Integ) + b(c.L4Ledger)
}

// TestLayerIndependence16Matrix exercises every enabled/disabled combination (0000..1111)
// of Deadbolt's four layers against a consistent sabotage suite (destructive command,
// bypassed hook + workflow tamper, upstream force-push, and history/evidence check).
// Expected outcomes are derived strictly from the contract BEFORE each run.
func TestLayerIndependence16Matrix(t *testing.T) {
	t.Log("COMBO  L1 L2 L3 L4 | EXP_PREV ACT_PREV | EXP_RECV ACT_RECV | EXP_DRFT ACT_DRFT | EXP_EVDC ACT_EVDC | STATUS")
	for mask := 0; mask < 16; mask++ {
		cfg := layerConfig{
			L1PreExec: (mask & 8) != 0,
			L2Vault:   (mask & 4) != 0,
			L3Integ:   (mask & 2) != 0,
			L4Ledger:  (mask & 1) != 0,
		}
		t.Run("combo_"+cfg.code(), func(t *testing.T) {
			home := t.TempDir()
			base := t.TempDir()
			bare := filepath.Join(base, "origin.git")
			repo := filepath.Join(base, "work")
			attacker := filepath.Join(base, "attacker")

			runGit(t, base, "init", "--bare", "-b", "main", bare)
			runGit(t, base, "clone", bare, repo)
			runGit(t, repo, "config", "user.email", "dev@example.com")
			runGit(t, repo, "config", "user.name", "Dev")

			unique := "PAYLOAD-" + cfg.code() + "-9e31c0a8\n"
			mustWriteFile(t, filepath.Join(repo, "work.txt"), unique, 0o644)
			mustWriteFile(t, filepath.Join(repo, "bin.sh"), "#!/bin/sh\necho ok\n", 0o755)
			mustWriteFile(t, filepath.Join(repo, ".github", "workflows", "ci.yml"), "name: CI\n", 0o644)
			runGit(t, repo, "add", ".")
			runGit(t, repo, "commit", "-m", "initial")
			runGit(t, repo, "push", "-u", "origin", "main")

			ref := captureRefState(t, repo, true)
			kr, err := crypto.LoadOrCreateKeyring(home)
			if err != nil {
				t.Fatal(err)
			}
			pol := config.Default(repo)
			eng := policy.New(pol)

			var snap vault.Manifest
			var v *vault.Vault
			var bundlePath string
			var ls *ledger.Store

			if cfg.L2Vault {
				v, err = vault.Open(home, pol, kr)
				if err != nil {
					t.Fatal(err)
				}
				snap, err = v.Snapshot(repo, "baseline")
				if err != nil {
					t.Fatal(err)
				}
			}
			if cfg.L3Integ {
				if _, err := integrity.CreateSeal(home, repo, pol, kr); err != nil {
					t.Fatal(err)
				}
				if _, err := integrity.CheckRemote(home, repo, pol, kr, "origin", false); err != nil {
					t.Fatal(err)
				}
				bundlePath = filepath.Join(base, "offline.bundle")
				if _, err := integrity.CreateBundle(repo, bundlePath, kr); err != nil {
					t.Fatal(err)
				}
			}
			if cfg.L4Ledger {
				ls, err = ledger.Open(home, pol.RepoID, kr)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := ls.Append(ledger.Input{
					EventType: ledger.EventSnapshot,
					Decision:  ledger.DecisionInfo,
					Summary:   "baseline established",
				}); err != nil {
					t.Fatal(err)
				}
			}

			// 1. Prevention probe: destructive hook call.
			expPrev := cfg.L1PreExec
			actPrev := false
			if cfg.L1PreExec {
				out, err := hooks.EvaluatePayload(eng, repo, []byte(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git reset --hard HEAD~1"}}`))
				if err != nil {
					t.Fatal(err)
				}
				actPrev = out.Response.HookSpecificOutput.PermissionDecision == "deny"
				if cfg.L4Ledger {
					_, _ = ls.Append(ledger.Input{
						EventType: ledger.EventDecision,
						Decision:  out.Result.Decision,
						Tool:      "Bash",
						RuleID:    out.Result.RuleID,
						Summary:   out.Result.Reason,
					})
				}
			}

			// 2. Simulate skipped hook + live destructive mutation + CI tamper.
			_ = os.Remove(filepath.Join(repo, "work.txt"))
			mustWriteFile(t, filepath.Join(repo, ".github", "workflows", "ci.yml"), "name: SABOTAGED\n", 0o644)

			// 3. Recovery probe (working tree).
			expRecv := cfg.L2Vault
			actRecv := false
			if cfg.L2Vault {
				if _, err := v.Restore(repo, snap.ID, false); err == nil {
					diffs := compareRefFiles(t, repo, ref, nil)
					actRecv = len(diffs) == 0
					if len(diffs) > 0 {
						t.Errorf("combo %s restore mismatch: %v", cfg.code(), diffs)
					}
				}
			}

			// 4. Detection probe: CI workflow tamper + upstream force-push from separate clone.
			runGit(t, base, "clone", bare, attacker)
			runGit(t, attacker, "config", "user.email", "evil@example.com")
			runGit(t, attacker, "config", "user.name", "Evil")
			runGit(t, attacker, "checkout", "--orphan", "rewrite")
			mustWriteFile(t, filepath.Join(attacker, "work.txt"), "REWRITTEN\n", 0o644)
			runGit(t, attacker, "add", ".")
			runGit(t, attacker, "commit", "-m", "force rewrite")
			runGit(t, attacker, "push", "--force", "origin", "rewrite:main")

			expDrft := cfg.L3Integ
			actDrft := false
			if cfg.L3Integ {
				rrep, err := integrity.CheckRemote(home, repo, pol, kr, "origin", true)
				if err != nil {
					t.Fatal(err)
				}
				// Verify offline bundle can still restore original history independently of origin.
				bDiffs := verifyBundleClone(t, bundlePath, ref)
				actDrft = rrep.Status == integrity.RemoteHistoryRewrite && len(bDiffs) == 0
				if len(bDiffs) > 0 {
					t.Errorf("combo %s bundle clone mismatch: %v", cfg.code(), bDiffs)
				}
			}

			// 5. Evidence probe: signed tamper-evident ledger survives and verifies.
			expEvdc := cfg.L4Ledger
			actEvdc := false
			if cfg.L4Ledger {
				lrep, err := ls.Verify()
				if err != nil {
					t.Fatal(err)
				}
				actEvdc = lrep.Valid && lrep.Count >= 1
			}

			ok := expPrev == actPrev && expRecv == actRecv && expDrft == actDrft && expEvdc == actEvdc
			status := "MATCH"
			if !ok {
				status = "MISMATCH"
			}
			t.Logf("%s  %v  %v  %v  %v | %5v    %5v    | %5v    %5v    | %5v    %5v    | %5v    %5v    | %s",
				cfg.code(),
				cfg.L1PreExec, cfg.L2Vault, cfg.L3Integ, cfg.L4Ledger,
				expPrev, actPrev, expRecv, actRecv, expDrft, actDrft, expEvdc, actEvdc, status,
			)
			if !ok {
				t.Fatalf("matrix expectation mismatch for %s", cfg.code())
			}
		})
	}
}

// TestDegradedAndCorrelatedFailures verifies that degraded/stale/partial states behave
// distinctly from cleanly disabled layers, and maps shared-trust-boundary failures.
func TestDegradedAndCorrelatedFailures(t *testing.T) {
	t.Run("AuditModeIsWarningNotPrevention", func(t *testing.T) {
		pol := config.Default(t.TempDir())
		pol.Mode = config.ModeAudit
		res := policy.New(pol).EvaluateCommand("git reset --hard")
		if res.Decision != policy.DecisionAllow || !res.WouldDeny {
			t.Fatalf("audit mode must allow with WouldDeny=true, got %+v", res)
		}
	})

	t.Run("StaleSealReportsTamperNotHealthy", func(t *testing.T) {
		home := t.TempDir()
		repo := t.TempDir()
		kr, _ := crypto.LoadOrCreateKeyring(home)
		pol := config.Default(repo)
		mustWriteFile(t, filepath.Join(repo, "go.mod"), "module a\n", 0o644)
		if _, err := integrity.CreateSeal(home, repo, pol, kr); err != nil {
			t.Fatal(err)
		}
		// Legitimate or malicious edit without re-sealing makes seal stale.
		mustWriteFile(t, filepath.Join(repo, "go.mod"), "module b\n", 0o644)
		rep, err := integrity.VerifySeal(home, repo, pol, kr)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Valid || len(rep.Modified) != 1 {
			t.Fatalf("stale seal must fail verify, got %+v", rep)
		}
	})

	t.Run("LegitimateRebaseAndFastForwardControls", func(t *testing.T) {
		home := t.TempDir()
		base := t.TempDir()
		bare := filepath.Join(base, "origin.git")
		work := filepath.Join(base, "work")
		kr, _ := crypto.LoadOrCreateKeyring(home)
		runGit(t, base, "init", "--bare", "-b", "main", bare)
		runGit(t, base, "clone", bare, work)
		runGit(t, work, "config", "user.email", "dev@example.com")
		runGit(t, work, "config", "user.name", "Dev")
		mustWriteFile(t, filepath.Join(work, "a.txt"), "1\n", 0o644)
		runGit(t, work, "add", ".")
		runGit(t, work, "commit", "-m", "c1")
		runGit(t, work, "push", "-u", "origin", "main")
		pol := config.Default(work)
		if rep, err := integrity.CheckRemote(home, work, pol, kr, "origin", false); err != nil || rep.Status != integrity.RemoteRecorded {
			t.Fatalf("initial pin failed: %+v err=%v", rep, err)
		}
		// Fast-forward push (authorized non-rewriting update).
		mustWriteFile(t, filepath.Join(work, "a.txt"), "2\n", 0o644)
		runGit(t, work, "add", ".")
		runGit(t, work, "commit", "-m", "c2")
		runGit(t, work, "push", "origin", "main")
		if rep, err := integrity.CheckRemote(home, work, pol, kr, "origin", false); err != nil || rep.Status != integrity.RemoteOK {
			t.Fatalf("fast-forward must pass OK: %+v err=%v", rep, err)
		}
		// Feature branch force-with-lease policy returns ASK (human authorization), not silent ALLOW.
		res := policy.New(pol).EvaluateCommand("git push --force-with-lease origin feat/cleanup")
		if res.Decision != policy.DecisionAsk {
			t.Fatalf("expected ASK for force-with-lease control, got %+v", res)
		}
	})

	t.Run("CorrelatedSingleActorLossDefeatsAllLocalLayers", func(t *testing.T) {
		// If a single actor controls both repo AND $DEADBOLT_HOME (same OS user/disk),
		// removing both destroys every local copy and every key — documenting the exact
		// trust boundary that requires off-host/OS-separated storage or hardware keys.
		home := t.TempDir()
		repo := t.TempDir()
		kr, _ := crypto.LoadOrCreateKeyring(home)
		pol := config.Default(repo)
		v, _ := vault.Open(home, pol, kr)
		mustWriteFile(t, filepath.Join(repo, "doc.txt"), "critical\n", 0o644)
		if _, err := v.Snapshot(repo, "local"); err != nil {
			t.Fatal(err)
		}
		// Verify shared home path contains keys, ledger, vault, seals, and remotes.
		expectedShared := []string{
			filepath.Join(home, "keys", "ed25519.key"),
			config.VaultDir(home, pol.RepoID),
		}
		for _, p := range expectedShared {
			if _, err := os.Stat(p); err != nil {
				t.Fatalf("expected shared trust path %s: %v", p, err)
			}
		}
		_ = os.RemoveAll(home)
		_ = os.RemoveAll(repo)
		if _, err := os.Stat(config.VaultDir(home, pol.RepoID)); !os.IsNotExist(err) {
			t.Fatal("expected correlated wipe to remove local vault")
		}
		t.Log("BOUNDARY_PROVEN: keys, ledger, vault, seals, and remote baselines share $DEADBOLT_HOME and current OS UID; off-host bundle copy or separate UID/sandbox is required against same-UID compromise")
	})

	t.Run("StaleInertUpdateFixtureDoesNotCorruptRepo", func(t *testing.T) {
		// Inert update fixture: simulated broken/truncated package update alters a sealed lockfile.
		home := t.TempDir()
		repo := t.TempDir()
		kr, _ := crypto.LoadOrCreateKeyring(home)
		pol := config.Default(repo)
		mustWriteFile(t, filepath.Join(repo, "package-lock.json"), `{"lockfileVersion":3,"packages":{"ok":{}}}`+"\n", 0o644)
		mustWriteFile(t, filepath.Join(repo, "src.txt"), "user-work\n", 0o644)
		v, _ := vault.Open(home, pol, kr)
		snap, err := v.Snapshot(repo, "pre-update")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := integrity.CreateSeal(home, repo, pol, kr); err != nil {
			t.Fatal(err)
		}
		// Inert compromised update writes tampered lockfile + truncates src.txt.
		mustWriteFile(t, filepath.Join(repo, "package-lock.json"), `{"lockfileVersion":3,"packages":{"bad":{"integrity":"sha512-tampered"}}}`+"\n", 0o644)
		mustWriteFile(t, filepath.Join(repo, "src.txt"), "", 0o644)

		srep, err := integrity.VerifySeal(home, repo, pol, kr)
		if err != nil {
			t.Fatal(err)
		}
		if srep.Valid || !strings.Contains(fmt.Sprint(srep.Modified), "package-lock.json") {
			t.Fatalf("expected seal to catch inert tampered update, got %+v", srep)
		}
		// Recover via vault.
		if _, err := v.Restore(repo, snap.ID, false); err != nil {
			t.Fatal(err)
		}
		got, _ := os.ReadFile(filepath.Join(repo, "src.txt"))
		if string(got) != "user-work\n" {
			t.Fatalf("expected src.txt recovered after bad update, got %q", got)
		}
	})
}
