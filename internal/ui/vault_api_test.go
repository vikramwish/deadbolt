package ui_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/crypto"
	"github.com/vikramwish/deadbolt/internal/ledger"
	"github.com/vikramwish/deadbolt/internal/ui"
	"github.com/vikramwish/deadbolt/internal/vault"
)

func TestVaultVerifyAndDiffEndpoints(t *testing.T) {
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
	f1 := filepath.Join(repo, "a.txt")
	if err := os.WriteFile(f1, []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s1, err := v.Snapshot(repo, "s1")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)

	if err := os.WriteFile(f1, []byte("v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "b.txt"), []byte("new\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s2, err := v.Snapshot(repo, "s2")
	if err != nil {
		t.Fatal(err)
	}

	srv, err := ui.NewServer(ui.ServerOptions{Home: home, RepoRoot: repo})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.Serve() }()

	post := func(path, token string, body any) *http.Response {
		t.Helper()
		b, _ := json.Marshal(body)
		req, err := http.NewRequest(http.MethodPost, srv.URL()+path, bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("X-Deadbolt-Token", token)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// CSRF rejected.
	r := post("/api/vault/verify", "", nil)
	_ = r.Body.Close()
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without token, got %d", r.StatusCode)
	}

	// Path traversal rejected.
	r = post("/api/vault/diff", srv.Token(), map[string]string{"from_id": "../evil", "to_id": s2.ID})
	_ = r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on traversal id, got %d", r.StatusCode)
	}

	// Method rejected.
	gResp, err := http.Get(srv.URL() + "/api/vault/verify")
	if err != nil {
		t.Fatal(err)
	}
	_ = gResp.Body.Close()
	if gResp.StatusCode != http.StatusForbidden && gResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("unexpected GET status %d", gResp.StatusCode)
	}

	// Valid diff.
	r = post("/api/vault/diff", srv.Token(), map[string]string{"from_id": s1.ID, "to_id": s2.ID})
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("diff status %d", r.StatusCode)
	}
	var diffResp vault.SnapshotPairDiff
	if err := json.NewDecoder(r.Body).Decode(&diffResp); err != nil {
		t.Fatal(err)
	}
	if len(diffResp.Added) != 1 || diffResp.Added[0] != "b.txt" || len(diffResp.Modified) != 1 || diffResp.Modified[0] != "a.txt" {
		t.Fatalf("unexpected diff: %+v", diffResp)
	}

	// Healthy deep verify.
	r = post("/api/vault/verify", srv.Token(), nil)
	var vResp struct {
		Healthy bool     `json:"healthy"`
		Checked int      `json:"checked"`
		Issues  []string `json:"issues"`
	}
	if err := json.NewDecoder(r.Body).Decode(&vResp); err != nil {
		_ = r.Body.Close()
		t.Fatal(err)
	}
	_ = r.Body.Close()
	if !vResp.Healthy || vResp.Checked != 2 || len(vResp.Issues) != 0 {
		t.Fatalf("expected healthy 2 snapshots, got %+v", vResp)
	}

	// Corrupt a blob in place (same byte length bit-flip) -> deep verify must detect it.
	h := s1.Files[0].SHA256
	blobPath := filepath.Join(v.Root(), "objects", h[:2], h)
	raw, err := os.ReadFile(blobPath)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] ^= 0xFF
	if err := os.Chmod(blobPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blobPath, raw, 0o444); err != nil {
		t.Fatal(err)
	}

	r = post("/api/vault/verify", srv.Token(), nil)
	if err := json.NewDecoder(r.Body).Decode(&vResp); err != nil {
		_ = r.Body.Close()
		t.Fatal(err)
	}
	_ = r.Body.Close()
	if vResp.Healthy || len(vResp.Issues) == 0 {
		t.Fatalf("expected unhealthy vault after bit-rot, got %+v", vResp)
	}
}
