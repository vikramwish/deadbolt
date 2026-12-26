package integrity

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/vikramwish/deadbolt/internal/crypto"
)

// CreateEncryptedBundle exports a signed offline git bundle, seals both the bundle
// and its signed manifest JSON inside one AES-256-GCM authenticated envelope
// (DEADBOLT-ENC-V1), and writes it atomically to outEncPath with mode 0600.
func CreateEncryptedBundle(repoRoot, outEncPath, passphrase string, iterations uint32, kr *crypto.Keyring) (BundleManifest, error) {
	tmpDir, err := os.MkdirTemp("", "deadbolt-enc-*")
	if err != nil {
		return BundleManifest{}, err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	absOut, err := filepath.Abs(outEncPath)
	if err != nil {
		return BundleManifest{}, err
	}
	baseName := filepath.Base(absOut)
	if ext := filepath.Ext(baseName); ext == ".dbenc" || ext == ".enc" {
		baseName = baseName[:len(baseName)-len(ext)]
	}
	if baseName == "" {
		baseName = "backup.bundle"
	}
	stageBundle := filepath.Join(tmpDir, baseName)
	m, err := CreateBundle(repoRoot, stageBundle, kr)
	if err != nil {
		return BundleManifest{}, err
	}
	manifestBytes, err := os.ReadFile(stageBundle + ".manifest.json")
	if err != nil {
		return BundleManifest{}, err
	}
	bundleBytes, err := os.ReadFile(stageBundle)
	if err != nil {
		return BundleManifest{}, err
	}

	payload := make([]byte, 4+len(manifestBytes)+len(bundleBytes))
	binary.BigEndian.PutUint32(payload[0:4], uint32(len(manifestBytes)))
	copy(payload[4:4+len(manifestBytes)], manifestBytes)
	copy(payload[4+len(manifestBytes):], bundleBytes)

	enc, err := crypto.EncryptEnvelope(payload, passphrase, iterations)
	if err != nil {
		return BundleManifest{}, err
	}
	if err := os.MkdirAll(filepath.Dir(absOut), 0o700); err != nil {
		return BundleManifest{}, err
	}
	if err := crypto.WriteFileAtomic(absOut, enc, 0o600); err != nil {
		return BundleManifest{}, err
	}
	return m, nil
}

// DecryptAndVerifyBundle authenticates and decrypts encPath, verifies the inner
// manifest SHA-256, Ed25519 signature, and git bundle integrity in a temporary
// directory, and only writes outBundlePath (+ .manifest.json) once all checks pass.
func DecryptAndVerifyBundle(encPath, outBundlePath, passphrase string, kr *crypto.Keyring) (BundleManifest, error) {
	encData, err := os.ReadFile(encPath)
	if err != nil {
		return BundleManifest{}, err
	}
	payload, err := crypto.DecryptEnvelope(encData, passphrase)
	if err != nil {
		return BundleManifest{}, err
	}
	if len(payload) < 4 {
		return BundleManifest{}, errors.New("decrypted bundle payload is truncated")
	}
	manifestLen := int(binary.BigEndian.Uint32(payload[0:4]))
	if manifestLen <= 0 || 4+manifestLen > len(payload) {
		return BundleManifest{}, errors.New("decrypted bundle manifest length is invalid")
	}
	manifestBytes := payload[4 : 4+manifestLen]
	bundleBytes := payload[4+manifestLen:]

	var m BundleManifest
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		return BundleManifest{}, fmt.Errorf("invalid decrypted manifest JSON: %w", err)
	}

	absOut, err := filepath.Abs(outBundlePath)
	if err != nil {
		return BundleManifest{}, err
	}
	outDir := filepath.Dir(absOut)
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return BundleManifest{}, err
	}

	// Stage and verify inside a private temp directory so wrong keys or corrupt
	// inner git objects never leave unverified plaintext at outBundlePath.
	stageDir, err := os.MkdirTemp(outDir, ".deadbolt-dec-*")
	if err != nil {
		return BundleManifest{}, err
	}
	defer func() { _ = os.RemoveAll(stageDir) }()

	stageBundle := filepath.Join(stageDir, "bundle.tmp")
	if err := crypto.WriteFileAtomic(stageBundle, bundleBytes, 0o600); err != nil {
		return BundleManifest{}, err
	}
	if err := crypto.WriteFileAtomic(stageBundle+".manifest.json", manifestBytes, 0o600); err != nil {
		return BundleManifest{}, err
	}
	ok, reason, err := VerifyBundle(stageBundle, kr)
	if err != nil {
		return BundleManifest{}, err
	}
	if !ok {
		return BundleManifest{}, fmt.Errorf("decrypted bundle verification failed: %s", reason)
	}
	if err := crypto.WriteFileAtomic(absOut, bundleBytes, 0o600); err != nil {
		return BundleManifest{}, err
	}
	if err := crypto.WriteFileAtomic(absOut+".manifest.json", manifestBytes, 0o600); err != nil {
		return BundleManifest{}, err
	}
	return m, nil
}
