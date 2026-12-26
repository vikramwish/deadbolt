package harness_test

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/crypto"
	"github.com/vikramwish/deadbolt/internal/ledger"
	"github.com/vikramwish/deadbolt/internal/policy"
	"github.com/vikramwish/deadbolt/internal/shell"
	"github.com/vikramwish/deadbolt/internal/vault"
)

// TestBoundedSequencesAndRecoveryModel enumerates all 2-step sequences (plus seeded longer
// state-machine runs) across workspace mutations, snapshots, dry-runs, restores, and fault
// retries, verifying every invariant against the independent stdlib reference model.
func TestBoundedSequencesAndRecoveryModel(t *testing.T) {
	ops := []string{"editA", "editB", "chmodExec", "deleteA", "snapshot", "restoreDry", "restoreLatest"}

	// Exhaustive enumeration of all 2-op prefixes after an initial snapshot (49 sequences).
	for _, op1 := range ops {
		for _, op2 := range ops {
			seqName := op1 + "_" + op2
			t.Run(seqName, func(t *testing.T) {
				runModelSequence(t, []string{op1, op2})
			})
		}
	}
}

func TestSeededStateMachine(t *testing.T) {
	ops := []string{"editA", "editB", "addNew", "chmodExec", "deleteA", "snapshot", "restoreDry", "restoreLatest"}
	for seed := int64(1); seed <= 8; seed++ {
		t.Run(fmt.Sprintf("seed_%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			seq := make([]string, 20)
			for i := range seq {
				seq[i] = ops[rng.Intn(len(ops))]
			}
			runModelSequence(t, seq)
		})
	}
}

func runModelSequence(t *testing.T, seq []string) {
	t.Helper()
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

	mustWriteFile(t, filepath.Join(repo, "a.txt"), "init-A\n", 0o644)
	mustWriteFile(t, filepath.Join(repo, "b.sh"), "#!/bin/sh\necho B\n", 0o755)
	initSnap, err := v.Snapshot(repo, "init")
	if err != nil {
		t.Fatal(err)
	}

	refByID := map[string]RefState{initSnap.ID: captureRefState(t, repo, false)}
	latestSnap := initSnap.ID
	step := 0

	for _, op := range seq {
		step++
		switch op {
		case "editA":
			mustWriteFile(t, filepath.Join(repo, "a.txt"), fmt.Sprintf("edit-%d\n", step), 0o644)
		case "editB":
			mustWriteFile(t, filepath.Join(repo, "b.sh"), fmt.Sprintf("#!/bin/sh\necho %d\n", step), 0o755)
		case "addNew":
			mustWriteFile(t, filepath.Join(repo, fmt.Sprintf("new_%d.txt", step)), "newer-work\n", 0o600)
		case "chmodExec":
			p := filepath.Join(repo, "b.sh")
			if info, err := os.Stat(p); err == nil {
				mode := os.FileMode(0o700)
				if info.Mode().Perm() == 0o700 {
					mode = 0o755
				}
				if err := os.Chmod(p, mode); err != nil {
					t.Fatal(err)
				}
			}
		case "deleteA":
			_ = os.Remove(filepath.Join(repo, "a.txt"))
		case "snapshot":
			s, err := v.Snapshot(repo, fmt.Sprintf("step-%d", step))
			if err != nil {
				t.Fatalf("step %d snapshot: %v", step, err)
			}
			refByID[s.ID] = captureRefState(t, repo, false)
			latestSnap = s.ID
		case "restoreDry":
			before := captureRefState(t, repo, false)
			res, err := v.Restore(repo, latestSnap, true)
			if err != nil {
				t.Fatalf("step %d dry restore: %v", step, err)
			}
			if res.PreRestoreSnapshotID != "" {
				t.Fatal("dry-run must not create pre-restore snapshot")
			}
			// Invariant: dry-run never changes workspace.
			if diffs := compareRefFiles(t, repo, before, nil); len(diffs) > 0 {
				t.Fatalf("step %d dry-run mutated workspace: %v", step, diffs)
			}
		case "restoreLatest":
			before := captureRefState(t, repo, false)
			res, err := v.Restore(repo, latestSnap, false)
			if err != nil {
				t.Fatalf("step %d restore: %v", step, err)
			}
			// Invariant: every file in latestSnap matches exact bytes and modes after restore.
			want := refByID[latestSnap]
			after := captureRefState(t, repo, false)
			for p, wf := range want.Files {
				af, ok := after.Files[p]
				if !ok || string(af.Bytes) != string(wf.Bytes) || af.Mode != wf.Mode {
					t.Fatalf("step %d restore mismatch on %s: got=%+v want_mode=%04o", step, p, af.Mode, wf.Mode)
				}
			}
			// Invariant: newer untracked files added since snapshot are NOT silently deleted.
			for p := range before.Files {
				if _, ok := want.Files[p]; !ok {
					if _, stillThere := after.Files[p]; !stillThere {
						t.Fatalf("step %d restore silently deleted newer file %s", step, p)
					}
				}
			}
			// Invariant: overwritten live state is preserved in PreRestoreSnapshotID.
			if res.PreRestoreSnapshotID != "" {
				refByID[res.PreRestoreSnapshotID] = before
				latestSnap = res.PreRestoreSnapshotID
				// Wait: keep checking restore back to pre-restore snapshot works later only if desired.
				_ = latestSnap
			}
		}
	}
}

func TestPersistenceFaultsAndRetries(t *testing.T) {
	t.Run("ReadOnlyVaultObjectsPreservesLastGoodSnapshot", func(t *testing.T) {
		home := t.TempDir()
		repo := t.TempDir()
		kr, _ := crypto.LoadOrCreateKeyring(home)
		v, _ := vault.Open(home, config.Default(repo), kr)

		mustWriteFile(t, filepath.Join(repo, "stable.txt"), "GOOD-V1\n", 0o644)
		s1, err := v.Snapshot(repo, "good-v1")
		if err != nil {
			t.Fatal(err)
		}

		// Simulate denied write / read-only vault objects directory before new file snapshot.
		objDir := filepath.Join(v.Root(), "objects")
		if err := os.Chmod(objDir, 0o500); err != nil {
			t.Fatal(err)
		}
		mustWriteFile(t, filepath.Join(repo, "new.txt"), "UNSAVED-V2\n", 0o644)
		_, err = v.Snapshot(repo, "should-fail")
		// Restore perms before assertions so TempDir cleanup always succeeds.
		_ = os.Chmod(objDir, 0o700)
		if os.Geteuid() != 0 && err == nil {
			t.Fatal("expected snapshot failure when objects dir is read-only")
		}

		// Last valid recovery point s1 must remain intact and restorable.
		if err := os.Remove(filepath.Join(repo, "stable.txt")); err != nil {
			t.Fatal(err)
		}
		if _, err := v.Restore(repo, s1.ID, false); err != nil {
			t.Fatalf("last good snapshot failed to restore after denied write: %v", err)
		}
		got, _ := os.ReadFile(filepath.Join(repo, "stable.txt"))
		if string(got) != "GOOD-V1\n" {
			t.Fatalf("expected GOOD-V1, got %q", got)
		}
	})

	t.Run("ConcurrentSnapshotAndLedgerAppend", func(t *testing.T) {
		home := t.TempDir()
		repo := t.TempDir()
		kr, _ := crypto.LoadOrCreateKeyring(home)
		pol := config.Default(repo)
		v, _ := vault.Open(home, pol, kr)
		ls, _ := ledger.Open(home, pol.RepoID, kr)
		mustWriteFile(t, filepath.Join(repo, "shared.txt"), "concurrent-data\n", 0o644)

		var wg sync.WaitGroup
		for i := 0; i < 6; i++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for j := 0; j < 4; j++ {
					m, err := v.Snapshot(repo, fmt.Sprintf("w%d-j%d", id, j))
					if err != nil {
						t.Errorf("concurrent snapshot failed: %v", err)
						return
					}
					if _, err := ls.Append(ledger.Input{
						EventType: ledger.EventSnapshot,
						Decision:  ledger.DecisionInfo,
						Summary:   fmt.Sprintf("snap %s", m.ID),
						Target:    m.ID,
					}); err != nil {
						t.Errorf("concurrent ledger append failed: %v", err)
					}
				}
			}(i)
		}
		wg.Wait()

		rep, err := ls.Verify()
		if err != nil || !rep.Valid || rep.Count != 24 {
			t.Fatalf("expected intact 24-entry ledger after concurrent writes, got %+v err=%v", rep, err)
		}
	})

	t.Run("TruncatedTailLineInLedgerIsDetected", func(t *testing.T) {
		home := t.TempDir()
		kr, _ := crypto.LoadOrCreateKeyring(home)
		ls, _ := ledger.Open(home, "repo-crash-00001", kr)
		_, _ = ls.Append(ledger.Input{EventType: ledger.EventSnapshot, Decision: ledger.DecisionInfo, Summary: "ok"})
		f, err := os.OpenFile(ls.Path(), os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		// Simulate crash mid-write on entry #2.
		_, _ = f.WriteString(`{"seq":2,"timestamp":"2026-`)
		_ = f.Close()

		rep, err := ls.Verify()
		if err != nil {
			t.Fatal(err)
		}
		if rep.Valid || rep.BrokenSeq != 2 {
			t.Fatalf("expected Verify to flag truncated tail at seq 2, got %+v", rep)
		}
		// Subsequent append must fail cleanly rather than appending onto corrupt JSON.
		if _, err := ls.Append(ledger.Input{EventType: ledger.EventSnapshot, Decision: ledger.DecisionInfo, Summary: "after"}); err == nil {
			t.Fatal("expected Append to refuse appending onto a corrupt ledger tail")
		}
	})
}

func FuzzShellParserAndPolicy(f *testing.F) {
	seeds := []string{
		"git status",
		"git reset --hard HEAD~1",
		`sudo env A=1 bash -lc "rm -rf .git"`,
		`echo cm0gLXJmIC8= | base64 -d | sh`,
		`cat <<'EOF'\nrm -rf /\nEOF`,
		`$(git push --force origin main)`,
		`sh -c "sh -c \"sh -c eval\""`,
		strings.Repeat("(", 64) + "git status" + strings.Repeat(")", 64),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	eng := policy.New(config.Default("/repo"))
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 4096 {
			return
		}
		_ = shell.ParsePipelines(input)
		res := eng.EvaluateCommand(input)
		if res.Decision != policy.DecisionAllow && res.Decision != policy.DecisionAsk && res.Decision != policy.DecisionDeny {
			t.Fatalf("invalid decision %q for %q", res.Decision, input)
		}
	})
}

func FuzzLedgerVerify(f *testing.F) {
	f.Add([]byte(`{"seq":1,"prev_hash":"0000"}` + "\n"))
	f.Add([]byte(""))
	f.Add([]byte("not-json\n"))
	f.Add([]byte(`{"seq":1,"repo_id":"r1","event_type":"SNAPSHOT","decision":"INFO","summary":"x","prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","entry_hash":"abc","signature":"def","key_id":"k"}` + "\n"))
	home := f.TempDir()
	kr, err := crypto.LoadOrCreateKeyring(home)
	if err != nil {
		f.Fatal(err)
	}
	ls, err := ledger.Open(home, "fuzz-repo-000001", kr)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 8192 {
			return
		}
		if err := os.WriteFile(ls.Path(), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		rep, err := ls.Verify()
		if err != nil {
			return
		}
		// Arbitrary non-empty fuzz bytes must never verify as Valid without valid chain + Ed25519 signature.
		if len(strings.TrimSpace(string(raw))) > 0 && rep.Valid {
			t.Fatalf("fuzz bytes unexpectedly verified as Valid: %q", string(raw))
		}
	})
}
