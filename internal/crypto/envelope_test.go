package crypto

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestEnvelopeRoundTripAndTamperRejection(t *testing.T) {
	const testIter = MinPBKDF2Iterations // keep unit tests fast while respecting floor
	plain := []byte("deadbolt confidential bundle payload\x00with binary bytes")

	enc, err := EncryptEnvelope(plain, "correct horse battery staple", testIter)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if bytes.Contains(enc, []byte("confidential")) {
		t.Fatal("ciphertext leaked plaintext bytes")
	}

	dec, err := DecryptEnvelope(enc, "correct horse battery staple")
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(dec, plain) {
		t.Fatalf("round-trip mismatch: got %q", dec)
	}

	// Wrong passphrase.
	if _, err := DecryptEnvelope(enc, "wrong passphrase"); err == nil {
		t.Fatal("expected error for wrong passphrase")
	}

	// Bit flip in header (AAD).
	badHeader := append([]byte(nil), enc...)
	badHeader[14] ^= 0x01
	if _, err := DecryptEnvelope(badHeader, "correct horse battery staple"); err == nil {
		t.Fatal("expected error for tampered salt header")
	}

	// Bit flip in ciphertext.
	badBody := append([]byte(nil), enc...)
	badBody[len(badBody)-1] ^= 0x80
	if _, err := DecryptEnvelope(badBody, "correct horse battery staple"); err == nil {
		t.Fatal("expected error for tampered ciphertext tag")
	}

	// Unsafe iteration count below floor.
	lowIter := append([]byte(nil), enc...)
	binary.BigEndian.PutUint32(lowIter[8:12], 1000)
	if _, err := DecryptEnvelope(lowIter, "correct horse battery staple"); err == nil {
		t.Fatal("expected error for unsafe PBKDF2 iteration count")
	}

	// Truncated envelope.
	if _, err := DecryptEnvelope(enc[:20], "correct horse battery staple"); err == nil {
		t.Fatal("expected error for truncated envelope")
	}

	// Bad magic.
	badMagic := append([]byte(nil), enc...)
	copy(badMagic[0:8], "NOTDBENC")
	if _, err := DecryptEnvelope(badMagic, "correct horse battery staple"); err == nil {
		t.Fatal("expected error for bad magic header")
	}

	// Reject out-of-range iterations on encrypt too.
	if _, err := EncryptEnvelope(plain, "pw", 10); err == nil {
		t.Fatal("expected error for low encrypt iterations")
	}
	if _, err := EncryptEnvelope(plain, "", testIter); err == nil {
		t.Fatal("expected error for empty passphrase")
	}
}

func TestReadBackupPassphrase(t *testing.T) {
	t.Setenv(BackupPassphraseEnv, "")
	if _, err := ReadBackupPassphrase(""); err == nil {
		t.Fatal("expected error when neither env nor file supplied")
	}
	t.Setenv(BackupPassphraseEnv, "env-passphrase")
	got, err := ReadBackupPassphrase("")
	if err != nil || got != "env-passphrase" {
		t.Fatalf("env passphrase unexpected: %q %v", got, err)
	}

	pwFile := filepath.Join(t.TempDir(), "pw.txt")
	if err := os.WriteFile(pwFile, []byte("file-pass phrase \r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = ReadBackupPassphrase(pwFile)
	if err != nil || got != "file-pass phrase " {
		t.Fatalf("file passphrase unexpected (should preserve internal/trailing spaces): %q %v", got, err)
	}
}
