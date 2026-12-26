package ui_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/crypto"
	"github.com/vikramwish/deadbolt/internal/ledger"
	"github.com/vikramwish/deadbolt/internal/ui"
	"github.com/vikramwish/deadbolt/internal/vault"
)

func TestLoadLiveStateSeparatesSnapshotIssuesFromLedgerVerify(t *testing.T) {
	home := t.TempDir()
	repo := t.TempDir()
	kr, err := crypto.LoadOrCreateKeyring(home)
	if err != nil {
		t.Fatal(err)
	}
	pol := config.Default(repo)
	if err := config.Save(filepath.Join(repo, config.PolicyFile), pol); err != nil {
		t.Fatal(err)
	}
	ls, err := ledger.Open(home, pol.RepoID, kr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ls.Append(ledger.Input{EventType: ledger.EventInstall, Decision: ledger.DecisionInfo, Summary: "init"}); err != nil {
		t.Fatal(err)
	}
	v, err := vault.Open(home, pol, kr)
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(repo, "file.txt")
	if err := os.WriteFile(f, []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	snap, err := v.Snapshot(repo, "s1")
	if err != nil {
		t.Fatal(err)
	}
	// Delete blob so snapshot becomes incomplete while ledger stays intact.
	h := snap.Files[0].SHA256
	_ = os.Remove(filepath.Join(v.Root(), "objects", h[:2], h))

	st, err := ui.LoadLiveState(home, repo)
	if err != nil {
		t.Fatal(err)
	}
	if !st.LedgerVerify.Valid {
		t.Fatalf("ledger_verify must stay Valid when only a vault blob is missing: %+v", st.LedgerVerify)
	}
	if len(st.SnapshotIssues) != 1 {
		t.Fatalf("expected 1 snapshot issue reported separately, got %+v", st.SnapshotIssues)
	}
}
