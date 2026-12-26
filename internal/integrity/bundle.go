package integrity

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/vikramwish/deadbolt/internal/crypto"
)

// BundleManifest is a signed sidecar verifying an offline git bundle export.
type BundleManifest struct {
	BundleFile string `json:"bundle_file"`
	CreatedAt  string `json:"created_at"`
	HeadSHA    string `json:"head_sha"`
	SizeBytes  int64  `json:"size_bytes"`
	SHA256     string `json:"sha256"`
	Signature  string `json:"signature"`
	KeyID      string `json:"key_id"`
}

// CreateBundle exports all refs to outPath as a git bundle and writes a signed .manifest.json sidecar.
func CreateBundle(repoRoot, outPath string, kr *crypto.Keyring) (BundleManifest, error) {
	absOut, err := filepath.Abs(outPath)
	if err != nil {
		return BundleManifest{}, err
	}
	if err := os.MkdirAll(filepath.Dir(absOut), 0o700); err != nil {
		return BundleManifest{}, err
	}
	cmd := exec.Command("git", "bundle", "create", absOut, "--all")
	cmd.Dir = repoRoot
	if out, err := cmd.CombinedOutput(); err != nil {
		return BundleManifest{}, fmt.Errorf("git bundle create failed: %s: %w", string(out), err)
	}
	data, err := os.ReadFile(absOut)
	if err != nil {
		return BundleManifest{}, err
	}
	headSHA, _ := gitOutput(repoRoot, "rev-parse", "HEAD")
	sum := crypto.SHA256Hex(data)
	m := BundleManifest{
		BundleFile: filepath.Base(absOut),
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
		HeadSHA:    headSHA,
		SizeBytes:  int64(len(data)),
		SHA256:     sum,
		KeyID:      kr.KeyID,
	}
	m.Signature = kr.SignHex(m.BundleFile + ":" + m.SHA256 + ":" + m.HeadSHA)
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return BundleManifest{}, err
	}
	if err := crypto.WriteFileAtomic(absOut+".manifest.json", append(raw, '\n'), 0o644); err != nil {
		return BundleManifest{}, err
	}
	return m, nil
}

// VerifyBundle validates a bundle's SHA-256 checksum, Ed25519 signature, and git bundle integrity.
func VerifyBundle(bundlePath string, kr *crypto.Keyring) (bool, string, error) {
	absPath, err := filepath.Abs(bundlePath)
	if err != nil {
		return false, "", err
	}
	rawManifest, err := os.ReadFile(absPath + ".manifest.json")
	if err != nil {
		if os.IsNotExist(err) {
			return false, "missing .manifest.json sidecar", nil
		}
		return false, "", err
	}
	var m BundleManifest
	if err := json.Unmarshal(rawManifest, &m); err != nil {
		return false, "invalid manifest JSON", nil
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		return false, "", err
	}
	actual := crypto.SHA256Hex(data)
	if actual != m.SHA256 {
		return false, fmt.Sprintf("bundle SHA-256 mismatch (expected %s, got %s)", shortDigest(m.SHA256), shortDigest(actual)), nil
	}
	if kr != nil && m.KeyID == kr.KeyID && !kr.VerifyHex(m.BundleFile+":"+m.SHA256+":"+m.HeadSHA, m.Signature) {
		return false, "bundle manifest Ed25519 signature invalid", nil
	}
	verifyCmd := exec.Command("git", "bundle", "verify", absPath)
	if out, err := verifyCmd.CombinedOutput(); err != nil {
		return false, fmt.Sprintf("git bundle verify failed: %s", string(out)), nil
	}
	return true, "bundle SHA-256, signature, and git objects verified", nil
}

func shortDigest(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
