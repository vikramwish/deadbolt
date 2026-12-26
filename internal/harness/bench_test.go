package harness_test_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/crypto"
	"github.com/vikramwish/deadbolt/internal/integrity"
	"github.com/vikramwish/deadbolt/internal/ledger"
	"github.com/vikramwish/deadbolt/internal/vault"
)

// Benchmarks cover the hot workflows requested: ledger append scaling,
// many small files, large files, no changes, one changed file, full recovery, and seals.

func BenchmarkLedgerAppend_1000Existing(b *testing.B) {
	benchmarkLedgerAppend(b, 1000)
}

func BenchmarkLedgerAppend_3000Existing(b *testing.B) {
	benchmarkLedgerAppend(b, 3000)
}

func benchmarkLedgerAppend(b *testing.B, seed int) {
	home := b.TempDir()
	kr, err := crypto.LoadOrCreateKeyring(home)
	if err != nil {
		b.Fatal(err)
	}
	ls, err := ledger.Open(home, "bench-ledger-0001", kr)
	if err != nil {
		b.Fatal(err)
	}
	for i := 0; i < seed; i++ {
		if _, err := ls.Append(ledger.Input{
			EventType: ledger.EventDecision,
			Decision:  ledger.DecisionAllow,
			Tool:      "Bash",
			Summary:   "allowed routine test run",
			Target:    "go test ./...",
		}); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ls.Append(ledger.Input{
			EventType: ledger.EventDecision,
			Decision:  ledger.DecisionAllow,
			Tool:      "Bash",
			Summary:   "allowed routine test run",
			Target:    "go test ./...",
		}); err != nil {
			b.Fatal(err)
		}
	}
}

func makeSmallFilesRepo(b *testing.B, count, size int) string {
	b.Helper()
	repo := b.TempDir()
	payload := make([]byte, size)
	for i := range payload {
		payload[i] = byte('a' + (i % 26))
	}
	for i := 0; i < count; i++ {
		dir := filepath.Join(repo, fmt.Sprintf("pkg%02d", i%16))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			b.Fatal(err)
		}
		p := filepath.Join(dir, fmt.Sprintf("file_%04d.go", i))
		content := append([]byte(fmt.Sprintf("package pkg%02d // %d\n", i%16, i)), payload...)
		if err := os.WriteFile(p, content, 0o644); err != nil {
			b.Fatal(err)
		}
	}
	return repo
}

func makeLargeFilesRepo(b *testing.B, count, size int) string {
	b.Helper()
	repo := b.TempDir()
	for i := 0; i < count; i++ {
		buf := make([]byte, size)
		for j := 0; j < len(buf); j += 64 {
			buf[j] = byte((i + j) % 251)
		}
		if err := os.WriteFile(filepath.Join(repo, fmt.Sprintf("blob_%02d.bin", i)), buf, 0o644); err != nil {
			b.Fatal(err)
		}
	}
	return repo
}

func BenchmarkVaultSnapshot_SmallFiles_NoChange(b *testing.B) {
	home := b.TempDir()
	repo := makeSmallFilesRepo(b, 500, 1024)
	kr, _ := crypto.LoadOrCreateKeyring(home)
	v, _ := vault.Open(home, config.Default(repo), kr)
	if _, err := v.Snapshot(repo, "warmup"); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := v.Snapshot(repo, "nochange"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVaultSnapshot_SmallFiles_OneChanged(b *testing.B) {
	home := b.TempDir()
	repo := makeSmallFilesRepo(b, 500, 1024)
	kr, _ := crypto.LoadOrCreateKeyring(home)
	v, _ := vault.Open(home, config.Default(repo), kr)
	if _, err := v.Snapshot(repo, "warmup"); err != nil {
		b.Fatal(err)
	}
	target := filepath.Join(repo, "pkg00", "file_0000.go")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := os.WriteFile(target, []byte(fmt.Sprintf("package pkg00 // iter %d\n", i)), 0o644); err != nil {
			b.Fatal(err)
		}
		if _, err := v.Snapshot(repo, "onechanged"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVaultSnapshot_LargeFiles_NoChange(b *testing.B) {
	home := b.TempDir()
	repo := makeLargeFilesRepo(b, 8, 4*1024*1024) // 32 MiB
	kr, _ := crypto.LoadOrCreateKeyring(home)
	v, _ := vault.Open(home, config.Default(repo), kr)
	if _, err := v.Snapshot(repo, "warmup"); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := v.Snapshot(repo, "large-nochange"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVaultRestore_SmallFiles_Full(b *testing.B) {
	home := b.TempDir()
	repo := makeSmallFilesRepo(b, 200, 1024)
	kr, _ := crypto.LoadOrCreateKeyring(home)
	v, _ := vault.Open(home, config.Default(repo), kr)
	snap, err := v.Snapshot(repo, "seed")
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		_ = os.RemoveAll(filepath.Join(repo, "pkg00"))
		b.StartTimer()
		if _, err := v.Restore(repo, snap.ID, false); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSealVerify_LargeTree(b *testing.B) {
	home := b.TempDir()
	repo := makeSmallFilesRepo(b, 500, 1024)
	_ = os.MkdirAll(filepath.Join(repo, ".github", "workflows"), 0o755)
	_ = os.WriteFile(filepath.Join(repo, ".github", "workflows", "ci.yml"), []byte("name: CI\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module bench\n"), 0o644)
	kr, _ := crypto.LoadOrCreateKeyring(home)
	pol := config.Default(repo)
	if _, err := integrity.CreateSeal(home, repo, pol, kr); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := integrity.VerifySeal(home, repo, pol, kr); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSealVerify_HeldOut_2000Files(b *testing.B) {
	home := b.TempDir()
	repo := makeSmallFilesRepo(b, 2000, 512)
	_ = os.MkdirAll(filepath.Join(repo, ".github", "workflows"), 0o755)
	_ = os.WriteFile(filepath.Join(repo, ".github", "workflows", "ci.yml"), []byte("name: CI\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module bench\n"), 0o644)
	kr, _ := crypto.LoadOrCreateKeyring(home)
	pol := config.Default(repo)
	if _, err := integrity.CreateSeal(home, repo, pol, kr); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := integrity.VerifySeal(home, repo, pol, kr); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLedgerAppendBatch_50(b *testing.B) {
	home := b.TempDir()
	kr, _ := crypto.LoadOrCreateKeyring(home)
	ls, _ := ledger.Open(home, "bench-batch-0001", kr)
	inputs := make([]ledger.Input, 50)
	for i := range inputs {
		inputs[i] = ledger.Input{
			EventType: ledger.EventDecision,
			Decision:  ledger.DecisionAllow,
			Tool:      "Bash",
			Summary:   "allowed routine test run",
			Target:    "go test ./...",
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ls.AppendBatch(inputs); err != nil {
			b.Fatal(err)
		}
	}
}
