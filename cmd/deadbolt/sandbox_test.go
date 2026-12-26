package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/vikramwish/deadbolt/internal/sandbox"
)

func TestSandboxCLIDryRunAndLive(t *testing.T) {
	home := t.TempDir()
	repo := t.TempDir()
	t.Setenv("DEADBOLT_HOME", home)
	t.Setenv("DEADBOLT_TRUSTED_KEY_ID", "")

	var out, errBuf bytes.Buffer
	if code := run([]string{"sandbox", "--backend", "bwrap", "--repo", repo, "--dry-run", "--json", "--", "sh", "-c", "true"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("bwrap dry-run failed (%d): %s", code, errBuf.String())
	}
	var plan sandbox.Plan
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil || plan.Backend != "bwrap" {
		t.Fatalf("unexpected dry-run JSON: %s (%v)", out.String(), err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sandbox", "--backend", "vm", "--repo", repo, "--dry-run", "--", "sh"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "deadbolt-ephemeral-vm-spec/v1") {
		t.Fatalf("vm dry-run unexpected (%d): %s %s", code, out.String(), errBuf.String())
	}

	if runtime.GOOS == "darwin" {
		target := filepath.Join(repo, "ok.txt")
		if code := run([]string{"sandbox", "--backend", "seatbelt", "--repo", repo, "--", "/bin/sh", "-c", "echo ok > '" + target + "'"}, nil, &out, &errBuf); code != 0 {
			t.Fatalf("live seatbelt CLI failed (%d): %s", code, errBuf.String())
		}
		if b, err := os.ReadFile(target); err != nil || strings.TrimSpace(string(b)) != "ok" {
			t.Fatalf("expected sandbox write to succeed: %q (%v)", b, err)
		}
	}
}
