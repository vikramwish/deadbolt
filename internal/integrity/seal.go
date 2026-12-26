package integrity

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/crypto"
	"github.com/vikramwish/deadbolt/internal/policy"
)

// SealedFile records the expected cryptographic fingerprint of a critical file.
type SealedFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Mode   uint32 `json:"mode"`
}

// SealManifest is an Ed25519-signed baseline of critical repo files stored in the detached vault.
type SealManifest struct {
	CreatedAt    string       `json:"created_at"`
	RepoID       string       `json:"repo_id"`
	Files        []SealedFile `json:"files"`
	ManifestHash string       `json:"manifest_hash"`
	Signature    string       `json:"signature"`
	KeyID        string       `json:"key_id"`
}

// ModifiedFile reports an expected vs actual SHA-256 mismatch.
type ModifiedFile struct {
	Path     string `json:"path"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
}

// SealReport summarizes verification against the saved SealManifest.
type SealReport struct {
	Valid     bool           `json:"valid"`
	CheckedAt string         `json:"checked_at"`
	SealedAt  string         `json:"sealed_at,omitempty"`
	Total     int            `json:"total"`
	Verified  int            `json:"verified"`
	Modified  []ModifiedFile `json:"modified"`
	Missing   []string       `json:"missing"`
	Added     []string       `json:"added"`
	Reason    string         `json:"reason,omitempty"`
}

// CreateSeal hashes all files matching pol.SealGlobs and writes a signed seal manifest to the vault.
func CreateSeal(home, repoRoot string, pol config.Policy, kr *crypto.Keyring) (SealManifest, error) {
	files, err := collectSealedFiles(repoRoot, pol)
	if err != nil {
		return SealManifest{}, err
	}
	m := SealManifest{
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
		RepoID:    pol.RepoID,
		Files:     files,
		KeyID:     kr.KeyID,
	}
	m.ManifestHash = computeSealHash(m)
	m.Signature = kr.SignHex(m.ManifestHash)

	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return SealManifest{}, err
	}
	sealPath := filepath.Join(config.VaultDir(home, pol.RepoID), "seal.json")
	if err := crypto.WriteFileAtomic(sealPath, append(raw, '\n'), 0o600); err != nil {
		return SealManifest{}, fmt.Errorf("write seal manifest: %w", err)
	}
	return m, nil
}

// VerifySeal compares current workspace files against the signed seal manifest in the vault.
func VerifySeal(home, repoRoot string, pol config.Policy, kr *crypto.Keyring) (SealReport, error) {
	sealPath := filepath.Join(config.VaultDir(home, pol.RepoID), "seal.json")
	raw, err := os.ReadFile(sealPath)
	if err != nil {
		if os.IsNotExist(err) {
			return SealReport{
				Valid:     false,
				CheckedAt: time.Now().UTC().Format(time.RFC3339),
				Modified:  []ModifiedFile{},
				Missing:   []string{},
				Added:     []string{},
				Reason:    "no seal manifest found; run `deadbolt seal` first",
			}, nil
		}
		return SealReport{}, err
	}
	var m SealManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return SealReport{}, fmt.Errorf("parse seal manifest: %w", err)
	}
	if m.ManifestHash != computeSealHash(m) || (m.KeyID == kr.KeyID && !kr.VerifyHex(m.ManifestHash, m.Signature)) {
		return SealReport{
			Valid:     false,
			CheckedAt: time.Now().UTC().Format(time.RFC3339),
			SealedAt:  m.CreatedAt,
			Modified:  []ModifiedFile{},
			Missing:   []string{},
			Added:     []string{},
			Reason:    "seal manifest signature or hash invalid (vault tampered)",
		}, nil
	}

	current, err := collectSealedFiles(repoRoot, pol)
	if err != nil {
		return SealReport{}, err
	}
	curMap := make(map[string]SealedFile, len(current))
	for _, f := range current {
		curMap[f.Path] = f
	}
	expMap := make(map[string]SealedFile, len(m.Files))
	for _, f := range m.Files {
		expMap[f.Path] = f
	}

	rep := SealReport{
		Valid:     true,
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
		SealedAt:  m.CreatedAt,
		Total:     len(m.Files),
		Modified:  []ModifiedFile{},
		Missing:   []string{},
		Added:     []string{},
	}

	for _, exp := range m.Files {
		cur, ok := curMap[exp.Path]
		if !ok {
			rep.Missing = append(rep.Missing, exp.Path)
			rep.Valid = false
			continue
		}
		if cur.SHA256 != exp.SHA256 {
			rep.Modified = append(rep.Modified, ModifiedFile{
				Path:     exp.Path,
				Expected: exp.SHA256,
				Actual:   cur.SHA256,
			})
			rep.Valid = false
			continue
		}
		rep.Verified++
	}
	for _, cur := range current {
		if _, ok := expMap[cur.Path]; !ok {
			rep.Added = append(rep.Added, cur.Path)
			rep.Valid = false
		}
	}
	sort.Strings(rep.Missing)
	sort.Strings(rep.Added)
	sort.Slice(rep.Modified, func(i, j int) bool { return rep.Modified[i].Path < rep.Modified[j].Path })
	return rep, nil
}

// LoadSeal reads the stored SealManifest if present.
func LoadSeal(home, repoID string) (*SealManifest, error) {
	sealPath := filepath.Join(config.VaultDir(home, repoID), "seal.json")
	raw, err := os.ReadFile(sealPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var m SealManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func collectSealedFiles(repoRoot string, pol config.Policy) ([]SealedFile, error) {
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return nil, err
	}
	var files []SealedFile
	err = filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(absRoot, p)
		if err != nil || rel == "." {
			return err
		}
		slashRel := filepath.ToSlash(rel)
		if d.IsDir() {
			// Still descend into .github and .claude and .git/hooks for seal coverage.
			name := d.Name()
			if name == "node_modules" || name == "dist" || name == "build" || name == ".next" || name == "target" || name == ".venv" || name == "__pycache__" {
				return filepath.SkipDir
			}
			if slashRel == ".git/objects" || slashRel == ".git/logs" || slashRel == ".git/refs" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if !matchesAnyGlob(pol.SealGlobs, slashRel) {
			return nil
		}
		if strings.HasSuffix(slashRel, ".sample") && strings.HasPrefix(slashRel, ".git/hooks/") {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		files = append(files, SealedFile{
			Path:   slashRel,
			SHA256: crypto.SHA256Hex(data),
			Size:   int64(len(data)),
			Mode:   uint32(info.Mode().Perm()),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, nil
}

func matchesAnyGlob(globs []string, rel string) bool {
	for _, g := range globs {
		if policy.MatchGlob(g, rel) {
			return true
		}
	}
	return false
}

func computeSealHash(m SealManifest) string {
	payload := struct {
		CreatedAt string       `json:"created_at"`
		RepoID    string       `json:"repo_id"`
		Files     []SealedFile `json:"files"`
		KeyID     string       `json:"key_id"`
	}{
		CreatedAt: m.CreatedAt,
		RepoID:    m.RepoID,
		Files:     m.Files,
		KeyID:     m.KeyID,
	}
	raw, _ := json.Marshal(payload)
	return crypto.SHA256Hex(raw)
}
