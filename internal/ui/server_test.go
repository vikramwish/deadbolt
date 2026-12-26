package ui_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vikramwish/deadbolt/internal/demo"
	"github.com/vikramwish/deadbolt/internal/ui"
)

func TestServerSecurityGuardsAndAPI(t *testing.T) {
	home := t.TempDir()
	srv, err := ui.NewServer(ui.ServerOptions{
		Home:     home,
		RepoRoot: t.TempDir(),
		DemoMode: true,
		Port:     0,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.Serve() }()

	if !strings.HasPrefix(srv.URL(), "http://127.0.0.1:") {
		t.Fatalf("expected loopback bind, got %s", srv.URL())
	}

	// Host header rebinding attempt must be rejected with 403.
	reqBadHost, _ := http.NewRequest("GET", srv.URL()+"/api/state", nil)
	reqBadHost.Host = "evil.example.com"
	respBadHost, err := http.DefaultClient.Do(reqBadHost)
	if err != nil {
		t.Fatal(err)
	}
	respBadHost.Body.Close()
	if respBadHost.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for foreign Host header, got %d", respBadHost.StatusCode)
	}

	// GET / returns CSP header and injected token.
	respIndex, err := http.Get(srv.URL() + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer respIndex.Body.Close()
	if csp := respIndex.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "connect-src 'self'") {
		t.Fatalf("expected strict CSP header, got %q", csp)
	}

	// POST /api/check without token must return 403.
	respNoTok, err := http.Post(srv.URL()+"/api/check", "application/json", bytes.NewBufferString(`{"command":"git status"}`))
	if err != nil {
		t.Fatal(err)
	}
	respNoTok.Body.Close()
	if respNoTok.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF token, got %d", respNoTok.StatusCode)
	}

	// POST /api/check with valid token evaluates policy rules accurately.
	reqCheck, _ := http.NewRequest("POST", srv.URL()+"/api/check", bytes.NewBufferString(`{"command":"git reset --hard"}`))
	reqCheck.Header.Set("Content-Type", "application/json")
	reqCheck.Header.Set("X-Deadbolt-Token", srv.Token())
	respCheck, err := http.DefaultClient.Do(reqCheck)
	if err != nil {
		t.Fatal(err)
	}
	defer respCheck.Body.Close()
	if respCheck.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid check, got %d", respCheck.StatusCode)
	}
	var res map[string]any
	if err := json.NewDecoder(respCheck.Body).Decode(&res); err != nil {
		t.Fatal(err)
	}
	if res["decision"] != "DENY" || res["rule_id"] != "git.reset-hard" {
		t.Fatalf("unexpected check response: %+v", res)
	}
}

func TestExportHTMLCreatesStandaloneOfflineBundle(t *testing.T) {
	out := filepath.Join(t.TempDir(), "site", "index.html")
	if err := ui.ExportHTML(out, demo.BuildState()); err != nil {
		t.Fatalf("ExportHTML failed: %v", err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if !strings.Contains(s, "window.__DEADBOLT_STATIC_STATE__") || !strings.Contains(s, "Hash-chain integrity strip") {
		t.Fatal("exported HTML missing embedded state or UI markup")
	}
	if strings.Contains(s, "https://fonts.googleapis.com") || strings.Contains(s, "cdn.jsdelivr.net") {
		t.Fatal("exported HTML must not depend on external CDNs")
	}
}
