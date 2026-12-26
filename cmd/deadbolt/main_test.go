package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIEndToEndLifecycle(t *testing.T) {
	home := t.TempDir()
	repo := t.TempDir()
	t.Setenv("DEADBOLT_HOME", home)

	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"init", "--repo", repo}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("init failed (%d): %s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"snapshot", "--repo", repo, "--reason", "seed"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("snapshot failed (%d): %s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"seal", "--repo", repo}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("seal failed (%d): %s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"verify", "--repo", repo}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("verify failed (%d): %s %s", code, out.String(), errBuf.String())
	}

	// check --raw exits 2 on destructive command.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--repo", repo, "--raw", "--cmd", "git reset --hard"}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on deny, got %d (%s)", code, errBuf.String())
	}

	// hook agent returns valid PreToolUse JSON and exits 0.
	out.Reset()
	errBuf.Reset()
	in := strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git push --force origin main"}}`)
	if code := run([]string{"hook", "agent", "--repo", repo}, in, &out, &errBuf); code != 0 {
		t.Fatalf("hook agent failed (%d): %s", code, errBuf.String())
	}
	var hookResp struct {
		HookSpecificOutput struct {
			PermissionDecision string `json:"permissionDecision"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(out.Bytes(), &hookResp); err != nil {
		t.Fatalf("invalid hook JSON: %v (%s)", err, out.String())
	}
	if hookResp.HookSpecificOutput.PermissionDecision != "deny" {
		t.Fatalf("expected deny decision, got %s", out.String())
	}

	// ledger-verify must pass across all CLI invocations.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"ledger-verify", "--repo", repo}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("ledger-verify failed (%d): %s %s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "INTACT") {
		t.Fatalf("expected INTACT output, got %q", out.String())
	}

	// anchor export & verify round-trip.
	anchorPath := filepath.Join(t.TempDir(), "head.anchor.json")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"anchor", "export", "--repo", repo, "--out", anchorPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("anchor export failed (%d): %s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"anchor", "verify", "--repo", repo, anchorPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("anchor verify failed (%d): %s %s", code, out.String(), errBuf.String())
	}

	// check --sarif returns SARIF 2.1.0 JSON on deny.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--repo", repo, "--sarif", "--cmd", "git push --force origin main"}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on SARIF deny, got %d (%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"version": "2.1.0"`) || !strings.Contains(out.String(), `"git.force-push"`) {
		t.Fatalf("unexpected SARIF output: %s", out.String())
	}

	// verify --sarif returns SARIF 2.1.0 JSON on clean seal.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"verify", "--repo", repo, "--sarif"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("verify --sarif failed (%d): %s %s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), `"version": "2.1.0"`) {
		t.Fatalf("unexpected verify SARIF output: %s", out.String())
	}
}
