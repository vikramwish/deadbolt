package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMaintainDryRunApplyAndFailClosed(t *testing.T) {
	home := t.TempDir()
	repo := t.TempDir()
	anchorPath := filepath.Join(t.TempDir(), "head.anchor.json")
	t.Setenv("DEADBOLT_HOME", home)
	t.Setenv("DEADBOLT_TRUSTED_KEY_ID", "")

	src := filepath.Join(repo, "main.go")
	if err := os.WriteFile(src, []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wfDir := filepath.Join(repo, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	wfFile := filepath.Join(wfDir, "ci.yml")
	if err := os.WriteFile(wfFile, []byte("name: CI\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := run([]string{"init", "--repo", repo}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("init failed: %s", errBuf.String())
	}
	if code := run([]string{"seal", "--repo", repo}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("seal failed: %s", errBuf.String())
	}
	for _, r := range []string{"s1", "s2", "s3"} {
		out.Reset()
		if err := os.WriteFile(src, []byte("package main // "+r+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if code := run([]string{"snapshot", "--repo", repo, "--reason", r}, nil, &out, &errBuf); code != 0 {
			t.Fatalf("snapshot %s failed: %s", r, errBuf.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Re-seal final state so seal matches working tree.
	if code := run([]string{"seal", "--repo", repo}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("reseal failed: %s", errBuf.String())
	}

	// Dry-run must NOT delete snapshots or create anchor file.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"maintain", "--repo", repo, "--keep", "1", "--anchor-out", anchorPath, "--dry-run", "--json"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("maintain dry-run failed (%d): %s %s", code, out.String(), errBuf.String())
	}
	var dr maintainReport
	if err := json.Unmarshal(out.Bytes(), &dr); err != nil {
		t.Fatalf("decode dry-run: %v (%s)", err, out.String())
	}
	if !dr.Healthy || dr.Prune == nil || !dr.Prune.DryRun || len(dr.Prune.PrunedSnapshots) != 2 {
		t.Fatalf("unexpected dry-run report: %+v", dr)
	}
	if _, err := os.Stat(anchorPath); !os.IsNotExist(err) {
		t.Fatal("dry-run must not export anchor file")
	}

	// Apply with --yes prunes 2 old snapshots and exports anchor.
	out.Reset()
	if code := run([]string{"maintain", "--repo", repo, "--keep", "1", "--anchor-out", anchorPath, "--yes", "--json"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("maintain --yes failed (%d): %s %s", code, out.String(), errBuf.String())
	}
	var ar maintainReport
	if err := json.Unmarshal(out.Bytes(), &ar); err != nil {
		t.Fatalf("decode apply: %v", err)
	}
	if !ar.Healthy || ar.AnchorOut != anchorPath || ar.Prune == nil || ar.Prune.KeptSnapshots != 1 {
		t.Fatalf("unexpected apply report: %+v", ar)
	}
	if _, err := os.Stat(anchorPath); err != nil {
		t.Fatalf("expected anchor exported: %v", err)
	}

	// Tamper sealed workflow -> maintain must exit 2 and refuse pruning/anchor export.
	if err := os.WriteFile(wfFile, []byte("name: CI tampered\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	anchor2 := filepath.Join(t.TempDir(), "should-not-exist.anchor.json")
	out.Reset()
	if code := run([]string{"maintain", "--repo", repo, "--keep", "1", "--anchor-out", anchor2, "--yes", "--json"}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on unhealthy seal, got %d (%s)", code, out.String())
	}
	if !strings.Contains(out.String(), "refusing automated prune/anchor export") {
		t.Fatalf("expected refusal message, got %s", out.String())
	}
	if _, err := os.Stat(anchor2); !os.IsNotExist(err) {
		t.Fatal("unhealthy maintain must not export anchor")
	}
}
