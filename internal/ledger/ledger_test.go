package ledger_test

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/vikramwish/deadbolt/internal/crypto"
	"github.com/vikramwish/deadbolt/internal/ledger"
)

func TestLedgerAppendVerifyAndTamperDetection(t *testing.T) {
	home := t.TempDir()
	kr, err := crypto.LoadOrCreateKeyring(home)
	if err != nil {
		t.Fatal(err)
	}
	store, err := ledger.Open(home, "repo-test", kr)
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 5; i++ {
		if _, err := store.Append(ledger.Input{
			EventType: ledger.EventDecision,
			Decision:  ledger.DecisionDeny,
			Tool:      "Bash",
			RuleID:    "git.force-push",
			Severity:  "critical",
			Summary:   fmt.Sprintf("blocked attempt %d", i),
			Target:    "git push --force origin main",
		}); err != nil {
			t.Fatalf("Append %d failed: %v", i, err)
		}
	}

	report, err := store.Verify()
	if err != nil {
		t.Fatalf("Verify error: %v", err)
	}
	if !report.Valid || report.Count != 5 {
		t.Fatalf("expected valid ledger of 5 entries, got %+v", report)
	}

	// Tamper with entry #2 (0-indexed line 2 -> seq 3).
	raw, err := os.ReadFile(store.Path())
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), "blocked attempt 2", "allowed attempt 2", 1)
	if err := os.WriteFile(store.Path(), []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}

	bad, err := store.Verify()
	if err != nil {
		t.Fatalf("Verify returned unexpected io err: %v", err)
	}
	if bad.Valid {
		t.Fatal("expected tampered ledger to fail verification")
	}
	if bad.BrokenSeq != 3 {
		t.Fatalf("expected BrokenSeq 3, got %d (%s)", bad.BrokenSeq, bad.Reason)
	}
}

func TestLedgerDeletionBreaksChain(t *testing.T) {
	home := t.TempDir()
	kr, err := crypto.LoadOrCreateKeyring(home)
	if err != nil {
		t.Fatal(err)
	}
	store, err := ledger.Open(home, "repo-del", kr)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if _, err := store.Append(ledger.Input{
			EventType: ledger.EventSnapshot,
			Decision:  ledger.DecisionInfo,
			Summary:   fmt.Sprintf("snap %d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}

	raw, err := os.ReadFile(store.Path())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	// Drop line 1 (seq 2).
	remaining := append([]string{lines[0]}, lines[2:]...)
	if err := os.WriteFile(store.Path(), []byte(strings.Join(remaining, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	report, err := store.Verify()
	if err != nil {
		t.Fatal(err)
	}
	if report.Valid {
		t.Fatal("expected line deletion to fail chain verification")
	}
}

func TestLedgerConcurrentAppendsStayIntact(t *testing.T) {
	home := t.TempDir()
	kr, err := crypto.LoadOrCreateKeyring(home)
	if err != nil {
		t.Fatal(err)
	}
	store, err := ledger.Open(home, "repo-conc", kr)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	const workers = 12
	const perWorker = 5
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				if _, err := store.Append(ledger.Input{
					EventType: ledger.EventDecision,
					Decision:  ledger.DecisionAllow,
					Tool:      "Bash",
					Summary:   fmt.Sprintf("w%d-i%d", id, i),
				}); err != nil {
					t.Errorf("concurrent Append failed: %v", err)
				}
			}
		}(w)
	}
	wg.Wait()

	report, err := store.Verify()
	if err != nil {
		t.Fatal(err)
	}
	if !report.Valid || report.Count != workers*perWorker {
		t.Fatalf("expected valid ledger with %d entries, got %+v", workers*perWorker, report)
	}
}

func TestLedgerAppendBatchVerifiesIdentically(t *testing.T) {
	home := t.TempDir()
	kr, err := crypto.LoadOrCreateKeyring(home)
	if err != nil {
		t.Fatal(err)
	}
	store, err := ledger.Open(home, "repo-batch", kr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Append(ledger.Input{EventType: ledger.EventSnapshot, Decision: ledger.DecisionInfo, Summary: "seed"}); err != nil {
		t.Fatal(err)
	}
	batch := make([]ledger.Input, 50)
	for i := range batch {
		batch[i] = ledger.Input{
			EventType: ledger.EventDecision,
			Decision:  ledger.DecisionAllow,
			Tool:      "Bash",
			Summary:   fmt.Sprintf("batch-%d", i),
		}
	}
	entries, err := store.AppendBatch(batch)
	if err != nil {
		t.Fatalf("AppendBatch failed: %v", err)
	}
	if len(entries) != 50 || entries[0].Seq != 2 || entries[49].Seq != 51 {
		t.Fatalf("unexpected batch sequence range: len=%d first=%d last=%d", len(entries), entries[0].Seq, entries[49].Seq)
	}
	rep, err := store.Verify()
	if err != nil || !rep.Valid || rep.Count != 51 {
		t.Fatalf("expected intact 51-entry ledger after AppendBatch, got %+v err=%v", rep, err)
	}
}
