package ui_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/crypto"
	"github.com/vikramwish/deadbolt/internal/ledger"
	"github.com/vikramwish/deadbolt/internal/ui"
	"github.com/vikramwish/deadbolt/internal/vault"
)

func TestVaultRestorePreviewIsNonMutating(t *testing.T) {
	home := t.TempDir()
	repo := t.TempDir()
	t.Setenv("DEADBOLT_TRUSTED_KEY_ID", "")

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
	_, _ = ls.Append(ledger.Input{EventType: ledger.EventInstall, Decision: ledger.DecisionInfo, Summary: "init"})

	v, err := vault.Open(home, pol, kr)
	if err != nil {
		t.Fatal(err)
	}
	f1 := filepath.Join(repo, "keep.txt")
	f2 := filepath.Join(repo, "changed.txt")
	if err := os.WriteFile(f1, []byte("same\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f2, []byte("orig\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	snap, err := v.Snapshot(repo, "baseline")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f2, []byte("modified-live\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	srv, err := ui.NewServer(ui.ServerOptions{Home: home, RepoRoot: repo})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.Serve() }()

	// Missing CSRF token must 403.
	body, _ := json.Marshal(map[string]string{"snapshot_id": snap.ID})
	req, _ := http.NewRequest(http.MethodPost, srv.URL()+"/api/vault/restore-preview", bytes.NewReader(body))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF token, got %d", resp.StatusCode)
	}

	// Authorized dry-run returns exact restore plan without modifying live file or creating pre-snapshot.
	req, _ = http.NewRequest(http.MethodPost, srv.URL()+"/api/vault/restore-preview", bytes.NewReader(body))
	req.Header.Set("X-Deadbolt-Token", srv.Token())
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status %d", resp.StatusCode)
	}
	var res vault.RestoreResult
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		t.Fatal(err)
	}
	if !res.DryRun || len(res.Restored) != 1 || res.Restored[0] != "changed.txt" || res.Unchanged < 1 {
		t.Fatalf("unexpected dry-run plan: %+v", res)
	}

	liveBytes, err := os.ReadFile(f2)
	if err != nil || string(liveBytes) != "modified-live\n" {
		t.Fatalf("dry-run preview must never mutate live file, got %q (%v)", liveBytes, err)
	}
	snaps, err := v.List()
	if err != nil || len(snaps) != 1 {
		t.Fatalf("dry-run preview must not create pre-restore snapshot, got %d (%v)", len(snaps), err)
	}
}
