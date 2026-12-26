package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExportAuditJSONLCSVAndTamperRefusal(t *testing.T) {
	home := t.TempDir()
	repo := t.TempDir()
	outDir := t.TempDir()
	t.Setenv("DEADBOLT_HOME", home)
	t.Setenv("DEADBOLT_TRUSTED_KEY_ID", "")

	var out, errBuf bytes.Buffer
	if code := run([]string{"init", "--repo", repo}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("init failed: %s", errBuf.String())
	}
	_ = run([]string{"check", "--repo", repo, "--cmd", "git push --force origin main"}, nil, &out, &errBuf)

	jsonlOut := filepath.Join(outDir, "audit.jsonl")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"export-audit", "--repo", repo, "--format", "jsonl", "--out", jsonlOut}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("jsonl export failed (%d): %s", code, errBuf.String())
	}
	rawJSONL, err := os.ReadFile(jsonlOut)
	if err != nil || !strings.Contains(string(rawJSONL), "git.force-push") {
		t.Fatalf("unexpected jsonl export: %q (%v)", rawJSONL, err)
	}

	csvOut := filepath.Join(outDir, "audit.csv")
	out.Reset()
	if code := run([]string{"export-audit", "--repo", repo, "--format", "csv", "--since", "2", "--out", csvOut}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("csv export failed (%d): %s", code, errBuf.String())
	}
	rawCSV, err := os.ReadFile(csvOut)
	if err != nil || !strings.Contains(string(rawCSV), "seq,timestamp,event_type") || !strings.Contains(string(rawCSV), "git.force-push") {
		t.Fatalf("unexpected csv export: %q (%v)", rawCSV, err)
	}

	// Tamper ledger.jsonl -> export-audit must refuse with exit 2 unless --allow-tampered.
	matches, err := filepath.Glob(filepath.Join(home, "vault", "*", "ledger.jsonl"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("locate ledger.jsonl: %v %v", matches, err)
	}
	orig, _ := os.ReadFile(matches[0])
	tampered := strings.Replace(string(orig), "git.force-push", "git.noop-fake!", 1)
	if err := os.WriteFile(matches[0], []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}

	blockedOut := filepath.Join(outDir, "blocked.jsonl")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"export-audit", "--repo", repo, "--out", blockedOut}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 refusing tampered export, got %d (%s)", code, errBuf.String())
	}
	if _, err := os.Stat(blockedOut); !os.IsNotExist(err) {
		t.Fatal("refused export must not write output file")
	}

	// Forensic dump with --allow-tampered succeeds and reports ledger_valid=false.
	forensicOut := filepath.Join(outDir, "forensic.jsonl")
	out.Reset()
	if code := run([]string{"export-audit", "--repo", repo, "--allow-tampered", "--out", forensicOut}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "ledger_valid=false") {
		t.Fatalf("forensic export failed (%d): %s %s", code, out.String(), errBuf.String())
	}
}
