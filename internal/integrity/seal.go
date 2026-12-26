package integrity

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/crypto"
	"github.com/vikramwish/deadbolt/internal/policy"
)

// SealedFile records the expected cryptographic fingerprint and mode of a critical file.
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

// ModifiedFile reports an expected vs actual SHA-256 or permission mode mismatch.
type ModifiedFile struct {
	Path         string `json:"path"`
	Expected     string `json:"expected"`
	Actual       string `json:"actual"`
	ExpectedMode uint32 `json:"expected_mode,omitempty"`
	ActualMode   uint32 `json:"actual_mode,omitempty"`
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

// VerifySeal compares current workspace files (SHA-256 and permission mode) against the
// strictly Ed25519-verified seal manifest in the vault.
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
	if m.ManifestHash != computeSealHash(m) {
		return SealReport{
			Valid:     false,
			CheckedAt: time.Now().UTC().Format(time.RFC3339),
			SealedAt:  m.CreatedAt,
			Modified:  []ModifiedFile{},
			Missing:   []string{},
			Added:     []string{},
			Reason:    "seal manifest hash invalid (vault tampered)",
		}, nil
	}
	if m.RepoID != pol.RepoID {
		return SealReport{
			Valid:     false,
			CheckedAt: time.Now().UTC().Format(time.RFC3339),
			SealedAt:  m.CreatedAt,
			Modified:  []ModifiedFile{},
			Missing:   []string{},
			Added:     []string{},
			Reason:    fmt.Sprintf("seal manifest repo_id mismatch (got %q want %q)", m.RepoID, pol.RepoID),
		}, nil
	}
	if kr != nil {
		if m.KeyID != kr.KeyID {
			return SealReport{
				Valid:     false,
				CheckedAt: time.Now().UTC().Format(time.RFC3339),
				SealedAt:  m.CreatedAt,
				Modified:  []ModifiedFile{},
				Missing:   []string{},
				Added:     []string{},
				Reason:    fmt.Sprintf("seal manifest untrusted key_id %q (want %q)", m.KeyID, kr.KeyID),
			}, nil
		}
		if !kr.VerifyHex(m.ManifestHash, m.Signature) {
			return SealReport{
				Valid:     false,
				CheckedAt: time.Now().UTC().Format(time.RFC3339),
				SealedAt:  m.CreatedAt,
				Modified:  []ModifiedFile{},
				Missing:   []string{},
				Added:     []string{},
				Reason:    "seal manifest Ed25519 signature invalid (vault tampered)",
			}, nil
		}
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
		modeMismatch := exp.Mode != 0 && (cur.Mode&0o777) != (exp.Mode&0o777)
		if cur.SHA256 != exp.SHA256 || modeMismatch {
			mf := ModifiedFile{
				Path:     exp.Path,
				Expected: exp.SHA256,
				Actual:   cur.SHA256,
			}
			if modeMismatch {
				mf.ExpectedMode = exp.Mode & 0o777
				mf.ActualMode = cur.Mode & 0o777
			}
			rep.Modified = append(rep.Modified, mf)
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
	cleanGlobs := make([]string, len(pol.SealGlobs))
	for i, g := range pol.SealGlobs {
		cleanGlobs[i] = strings.TrimPrefix(path.Clean(filepath.ToSlash(g)), "./")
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
			name := d.Name()
			if name != ".git" && name != ".github" && name != ".claude" && slices.Contains(pol.IgnoreDirs, name) {
				return filepath.SkipDir
			}
			// Prune directories that cannot possibly contain any match for SealGlobs.
			if !canDirMatchAnyGlob(cleanGlobs, slashRel) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if !matchesAnyCleanGlob(cleanGlobs, slashRel) {
			return nil
		}
		if strings.HasSuffix(slashRel, ".sample") && strings.HasPrefix(slashRel, ".git/hooks/") {
			return nil
		}
		sf, err := sealOneFile(p, slashRel)
		if err != nil {
			return err
		}
		files = append(files, sf)
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Linked worktree support: if .git is a gitfile, also seal hooks from the common git dir.
	if hooksDir := resolveLinkedWorktreeHooks(absRoot); hooksDir != "" {
		if entries, err := os.ReadDir(hooksDir); err == nil {
			for _, e := range entries {
				if e.IsDir() || strings.HasSuffix(e.Name(), ".sample") {
					continue
				}
				rel := ".git/hooks/" + e.Name()
				if !matchesAnyCleanGlob(cleanGlobs, rel) {
					continue
				}
				sf, err := sealOneFile(filepath.Join(hooksDir, e.Name()), rel)
				if err != nil {
					return nil, err
				}
				files = append(files, sf)
			}
		}
	}

	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, nil
}

func sealOneFile(absPath, slashRel string) (SealedFile, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return SealedFile{}, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return SealedFile{}, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return SealedFile{}, err
	}
	return SealedFile{
		Path:   slashRel,
		SHA256: hex.EncodeToString(h.Sum(nil)),
		Size:   info.Size(),
		Mode:   uint32(info.Mode().Perm()),
	}, nil
}

// canDirMatchAnyGlob returns true only if at least one glob pattern could match a path inside dir.
func canDirMatchAnyGlob(globs []string, dir string) bool {
	for _, g := range globs {
		if strings.Contains(g, "**") {
			prefix := strings.SplitN(g, "**", 2)[0]
			prefix = strings.TrimSuffix(prefix, "/")
			if prefix == "" || dir == prefix || strings.HasPrefix(dir, prefix+"/") || strings.HasPrefix(prefix, dir+"/") {
				return true
			}
			continue
		}
		gDir := path.Dir(g)
		if gDir == "." {
			continue
		}
		if gDir == dir || strings.HasPrefix(gDir, dir+"/") {
			return true
		}
		// Handle wildcard directory segments (rare).
		if strings.ContainsAny(gDir, "*?[") {
			if ok, _ := path.Match(gDir, dir); ok {
				return true
			}
			return true
		}
	}
	return false
}

func matchesAnyCleanGlob(globs []string, rel string) bool {
	for _, g := range globs {
		if policy.MatchGlob(g, rel) {
			return true
		}
	}
	return false
}

func resolveLinkedWorktreeHooks(repoRoot string) string {
	dotGit := filepath.Join(repoRoot, ".git")
	info, err := os.Stat(dotGit)
	if err != nil || info.IsDir() {
		return ""
	}
	raw, err := os.ReadFile(dotGit)
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(line, "gitdir:") {
		return ""
	}
	gd := strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
	if !filepath.IsAbs(gd) {
		gd = filepath.Join(repoRoot, gd)
	}
	cd := gd
	if cb, err := os.ReadFile(filepath.Join(gd, "commondir")); err == nil {
		rel := strings.TrimSpace(string(cb))
		if filepath.IsAbs(rel) {
			cd = rel
		} else {
			cd = filepath.Join(gd, rel)
		}
	}
	return filepath.Join(filepath.Clean(cd), "hooks")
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
