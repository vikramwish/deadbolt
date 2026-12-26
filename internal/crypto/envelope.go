package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
)

const (
	// BackupPassphraseEnv names the environment variable supplying an encryption passphrase
	// without exposing it on the process command line or shell history.
	BackupPassphraseEnv = "DEADBOLT_BACKUP_PASSPHRASE"

	// EnvelopeMagic identifies Deadbolt Encrypted Backup Format v1 (AES-256-GCM + PBKDF2-HMAC-SHA256).
	EnvelopeMagic = "DBENC001"

	// DefaultPBKDF2Iterations matches OWASP guidance for PBKDF2-HMAC-SHA256.
	DefaultPBKDF2Iterations = 600_000
	MinPBKDF2Iterations     = 100_000
	MaxPBKDF2Iterations     = 10_000_000

	envelopeSaltLen   = 16
	envelopeNonceLen  = 12
	envelopeHeaderLen = len(EnvelopeMagic) + 4 + envelopeSaltLen + envelopeNonceLen
)

// ReadBackupPassphrase loads the backup encryption passphrase from passFile (if non-empty)
// or BackupPassphraseEnv, trimming only a single trailing newline.
func ReadBackupPassphrase(passFile string) (string, error) {
	if passFile != "" {
		raw, err := os.ReadFile(passFile)
		if err != nil {
			return "", fmt.Errorf("read passphrase file: %w", err)
		}
		pw := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
		if pw == "" {
			return "", errors.New("passphrase file is empty")
		}
		return pw, nil
	}
	pw := os.Getenv(BackupPassphraseEnv)
	if pw == "" {
		return "", fmt.Errorf("backup passphrase required: set %s or pass --passphrase-file", BackupPassphraseEnv)
	}
	return pw, nil
}

// EncryptEnvelope encrypts plaintext with AES-256-GCM using a key derived via
// PBKDF2-HMAC-SHA256. The entire 40-byte header is authenticated as GCM AAD.
func EncryptEnvelope(plaintext []byte, passphrase string, iterations uint32) ([]byte, error) {
	if passphrase == "" {
		return nil, errors.New("passphrase must not be empty")
	}
	if iterations == 0 {
		iterations = DefaultPBKDF2Iterations
	}
	if iterations < MinPBKDF2Iterations || iterations > MaxPBKDF2Iterations {
		return nil, fmt.Errorf("PBKDF2 iterations %d out of safe range [%d, %d]", iterations, MinPBKDF2Iterations, MaxPBKDF2Iterations)
	}

	header := make([]byte, envelopeHeaderLen)
	copy(header[0:8], EnvelopeMagic)
	binary.BigEndian.PutUint32(header[8:12], iterations)
	salt := header[12 : 12+envelopeSaltLen]
	nonce := header[12+envelopeSaltLen : envelopeHeaderLen]
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	key, err := pbkdf2.Key(sha256.New, passphrase, salt, int(iterations), 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	out := make([]byte, 0, len(header)+len(plaintext)+gcm.Overhead())
	out = append(out, header...)
	out = gcm.Seal(out, nonce, plaintext, header)
	return out, nil
}

// DecryptEnvelope authenticates and decrypts a DEADBOLT-ENC-V1 envelope produced by
// EncryptEnvelope. Any header modification, ciphertext corruption, truncation, or
// wrong passphrase returns an error before returning plaintext.
func DecryptEnvelope(data []byte, passphrase string) ([]byte, error) {
	if passphrase == "" {
		return nil, errors.New("passphrase must not be empty")
	}
	if len(data) < envelopeHeaderLen+16 {
		return nil, errors.New("encrypted envelope is truncated")
	}
	header := data[:envelopeHeaderLen]
	if string(header[0:8]) != EnvelopeMagic {
		return nil, errors.New("unrecognized encrypted envelope magic header")
	}
	iterations := binary.BigEndian.Uint32(header[8:12])
	if iterations < MinPBKDF2Iterations || iterations > MaxPBKDF2Iterations {
		return nil, fmt.Errorf("unsafe PBKDF2 iteration count %d in envelope header", iterations)
	}
	salt := header[12 : 12+envelopeSaltLen]
	nonce := header[12+envelopeSaltLen : envelopeHeaderLen]
	ciphertext := data[envelopeHeaderLen:]

	key, err := pbkdf2.Key(sha256.New, passphrase, salt, int(iterations), 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, header)
	if err != nil {
		return nil, errors.New("decryption failed: wrong passphrase or tampered envelope")
	}
	return plaintext, nil
}
