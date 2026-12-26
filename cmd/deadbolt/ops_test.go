package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOpsCommandsDoctorStatusKeyPolicyAndDiffSnapshots(t *testing.T) {
	home := t.TempDir()
	repo := t.TempDir()
	t.Setenv("DEADBOLT_HOME", home)
	t.Setenv("DEADBOLT_TRUSTED_KEY_ID", "")

	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := run([]string{"init", "--repo", repo}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("init failed: %s", errBuf.String())
	}
	if code := run([]string{"seal", "--repo", repo}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("seal failed: %s", errBuf.String())
	}
	out.Reset()
	if code := run([]string{"snapshot", "--repo", repo, "--reason", "s1"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("s1 failed: %s", errBuf.String())
	}
	id1 := strings.Fields(out.String())[1]
	time.Sleep(5 * time.Millisecond)

	if err := os.WriteFile(filepath.Join(repo, "extra.txt"), []byte("new\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run([]string{"snapshot", "--repo", repo, "--reason", "s2"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("s2 failed: %s", errBuf.String())
	}
	id2 := strings.Fields(out.String())[1]

	// doctor healthy
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"doctor", "--repo", repo}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("doctor failed (%d): %s %s", code, out.String(), errBuf.String())
	}
	// status
	out.Reset()
	if code := run([]string{"status", "--repo", repo}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "rules=33") {
		t.Fatalf("status unexpected (%d): %s %s", code, out.String(), errBuf.String())
	}
	// key show
	out.Reset()
	if code := run([]string{"key", "show"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "DEADBOLT_TRUSTED_KEY_ID=") {
		t.Fatalf("key show unexpected (%d): %s %s", code, out.String(), errBuf.String())
	}
	// policy list + validate
	out.Reset()
	if code := run([]string{"policy", "list", "--pack", "quality"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "quality.test-file-deleted") {
		t.Fatalf("policy list unexpected (%d): %s %s", code, out.String(), errBuf.String())
	}
	out.Reset()
	if code := run([]string{"policy", "validate", "--repo", repo}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "VALID:") {
		t.Fatalf("policy validate unexpected (%d): %s %s", code, out.String(), errBuf.String())
	}
	// diff-snapshots
	out.Reset()
	if code := run([]string{"diff-snapshots", "--repo", repo, id1, id2}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "+ extra.txt") {
		t.Fatalf("diff-snapshots unexpected (%d): %s %s", code, out.String(), errBuf.String())
	}
	// Mismatched external key pin: doctor --json reports structured FAIL (exit 2) while status fails closed (exit 1).
	t.Setenv("DEADBOLT_TRUSTED_KEY_ID", "0000000000000000")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"doctor", "--repo", repo, "--json"}, nil, &out, &errBuf); code != 2 || !strings.Contains(out.String(), `"healthy":false`) || !strings.Contains(out.String(), `"name":"keyring","status":"FAIL"`) {
		t.Fatalf("expected doctor --json exit 2 with keyring FAIL, got (%d): %s %s", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"status", "--repo", repo}, nil, &out, &errBuf); code != 1 {
		t.Fatalf("expected status exit 1 on mismatched DEADBOLT_TRUSTED_KEY_ID, got (%d): %s %s", code, out.String(), errBuf.String())
	}
}
