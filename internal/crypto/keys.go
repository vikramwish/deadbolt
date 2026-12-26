package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Keyring holds the local Ed25519 signing identity stored outside protected repos.
type Keyring struct {
	KeyID  string
	Public ed25519.PublicKey
	priv   ed25519.PrivateKey
}

// SHA256Hex returns the lowercase hexadecimal SHA-256 digest of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	var out [64]byte
	hex.Encode(out[:], sum[:])
	return string(out[:])
}

// RepoID returns a stable 16-hex-char identifier for a canonical repository path.
func RepoID(repoRoot string) string {
	cleaned := filepath.Clean(repoRoot)
	if abs, err := filepath.Abs(cleaned); err == nil {
		cleaned = abs
	}
	return SHA256Hex([]byte(cleaned))[:16]
}

// KeyIDFromPublic derives a short fingerprint from an Ed25519 public key.
func KeyIDFromPublic(pub ed25519.PublicKey) string {
	return SHA256Hex(pub)[:16]
}

// LoadKeyring loads an existing Ed25519 keypair from home/keys without creating one.
// Verification paths must use LoadKeyring so a missing home fails loudly instead of
// generating a fresh keypair.
func LoadKeyring(home string) (*Keyring, error) {
	privPath := filepath.Join(home, "keys", "ed25519.key")
	privRaw, err := os.ReadFile(privPath)
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	privBytes, err := hex.DecodeString(strings.TrimSpace(string(privRaw)))
	if err != nil {
		return nil, fmt.Errorf("decode private key: %w", err)
	}
	if len(privBytes) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid private key length: %d", len(privBytes))
	}
	priv := ed25519.PrivateKey(privBytes)
	pub := priv.Public().(ed25519.PublicKey)
	return &Keyring{
		KeyID:  KeyIDFromPublic(pub),
		Public: pub,
		priv:   priv,
	}, nil
}

// LoadOrCreateKeyring loads an existing Ed25519 keypair from home/keys or creates a new one.
// Private keys are written with strict 0600 permissions.
func LoadOrCreateKeyring(home string) (*Keyring, error) {
	keysDir := filepath.Join(home, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		return nil, fmt.Errorf("create keys dir: %w", err)
	}
	privPath := filepath.Join(keysDir, "ed25519.key")
	pubPath := filepath.Join(keysDir, "ed25519.pub")

	if _, err := os.Stat(privPath); err == nil {
		return LoadKeyring(home)
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("stat private key: %w", err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 keypair: %w", err)
	}

	if err := writeFileAtomic(privPath, []byte(hex.EncodeToString(priv)+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("write private key: %w", err)
	}
	if err := writeFileAtomic(pubPath, []byte(hex.EncodeToString(pub)+"\n"), 0o644); err != nil {
		return nil, fmt.Errorf("write public key: %w", err)
	}
	return &Keyring{
		KeyID:  KeyIDFromPublic(pub),
		Public: pub,
		priv:   priv,
	}, nil
}

// SignHex signs a UTF-8 message string and returns the hex-encoded Ed25519 signature.
func (k *Keyring) SignHex(message string) string {
	sig := ed25519.Sign(k.priv, []byte(message))
	var out [ed25519.SignatureSize * 2]byte
	hex.Encode(out[:], sig)
	return string(out[:])
}

// VerifyHex checks a hex-encoded Ed25519 signature against message.
func (k *Keyring) VerifyHex(message, sigHex string) bool {
	return VerifyWithPublic(k.Public, message, sigHex)
}

// VerifyWithPublic checks a hex-encoded Ed25519 signature using an arbitrary public key.
func VerifyWithPublic(pub ed25519.PublicKey, message, sigHex string) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := hex.DecodeString(strings.TrimSpace(sigHex))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, []byte(message), sig)
}

// writeFileAtomic writes data to a sibling temp file, fsyncs it, sets mode, and renames it into place.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = os.Remove(tmpName)
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	syncDir(dir)
	return nil
}

// WriteFileAtomic exposes atomic file replacement (fsync file + fsync parent dir).
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return writeFileAtomic(path, data, mode)
}

// WriteFileAtomicDeferredDirSync writes atomically and fsyncs the file, leaving parent
// directory fsync to the caller via SyncDir so multi-file restores issue one dir fsync
// per unique directory instead of one per file.
func WriteFileAtomicDeferredDirSync(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// SyncDir best-effort fsyncs dir on Unix platforms.
func SyncDir(dir string) {
	syncDir(dir)
}
