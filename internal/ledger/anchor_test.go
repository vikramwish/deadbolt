package ledger_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vikramwish/deadbolt/internal/crypto"
	"github.com/vikramwish/deadbolt/internal/ledger"
)

func TestLedgerAnchorDetectsDeletionTruncationAndOffVaultVerify(t *testing.T) {
	home := t.TempDir()
	kr, err := crypto.LoadOrCreateKeyring(home)
	if err != nil {
		t.Fatal(err)
	}
	store, err := ledger.Open(home, "repo-anchor-0001", kr)
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 4; i++ {
		if _, err := store.Append(ledger.Input{
			EventType: ledger.EventDecision,
			Decision:  ledger.DecisionAllow,
			Summary:   "ok",
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Export off-vault anchor to an independent location.
	anchorFile := filepath.Join(t.TempDir(), "offvault.anchor.json")
	if _, err := store.ExportAnchor(anchorFile); err != nil {
		t.Fatalf("ExportAnchor failed: %v", err)
	}
	rep, err := store.VerifyAnchorFile(anchorFile)
	if err != nil || !rep.Valid || rep.Count != 4 {
		t.Fatalf("expected valid off-vault anchor check, got %+v err=%v", rep, err)
	}

	// Appending entry #5 must remain valid against anchor pinned at seq 4.
	if _, err := store.Append(ledger.Input{EventType: ledger.EventSnapshot, Decision: ledger.DecisionInfo, Summary: "seq5"}); err != nil {
		t.Fatal(err)
	}
	rep5, err := store.VerifyAnchorFile(anchorFile)
	if err != nil || !rep5.Valid || rep5.Count != 5 {
		t.Fatalf("expected forward append to stay valid against seq-4 anchor, got %+v err=%v", rep5, err)
	}

	// Truncate ledger back to 2 valid entries -> MUST fail local anchor check AND off-vault anchor check!
	raw, _ := os.ReadFile(store.Path())
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if err := os.WriteFile(store.Path(), []byte(strings.Join(lines[:2], "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rb, err := store.Verify()
	if err != nil || rb.Valid || !strings.Contains(rb.Reason, "rollback") {
		t.Fatalf("expected local anchor to catch rollback truncation, got %+v err=%v", rb, err)
	}
	offRb, err := store.VerifyAnchorFile(anchorFile)
	if err != nil || offRb.Valid {
		t.Fatalf("expected off-vault anchor to catch rollback truncation, got %+v err=%v", offRb, err)
	}

	// Completely delete ledger.jsonl -> MUST fail local anchor check!
	if err := os.Remove(store.Path()); err != nil {
		t.Fatal(err)
	}
	delRep, err := store.Verify()
	if err != nil || delRep.Valid || !strings.Contains(delRep.Reason, "deletion") {
		t.Fatalf("expected local anchor to catch complete ledger deletion, got %+v err=%v", delRep, err)
	}
}
