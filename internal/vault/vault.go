package vault

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/crypto"
)

// FileRecord captures metadata and content-addressed hash for a single snapshotted file.
type FileRecord struct {
	Path   string `json:"path"`
	Mode   uint32 `json:"mode"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest describes a complete detached checkpoint signed with the local Ed25519 key.
type Manifest struct {
	ID           string       `json:"id"`
	CreatedAt    string       `json:"created_at"`
	Reason       string       `json:"reason"`
	RepoRoot     string       `json:"repo_root"`
	GitHead      string       `json:"git_head,omitempty"`
	FileCount    int          `json:"file_count"`
	TotalBytes   int64        `json:"total_bytes"`
	Files        []FileRecord `json:"files"`
	ManifestHash string       `json:"manifest_hash"`
	Signature    string       `json:"signature"`
	KeyID        string       `json:"key_id"`
}

// DiffResult summarizes differences between a snapshot and the current workspace.
type DiffResult struct {
	SnapshotID string   `json:"snapshot_id"`
	Added      []string `json:"added"`
	Modified   []string `json:"modified"`
	Deleted    []string `json:"deleted"`
}

// RestoreResult summarizes a dry-run or applied rollback.
type RestoreResult struct {
	SnapshotID           string   `json:"snapshot_id"`
	DryRun               bool     `json:"dry_run"`
	PreRestoreSnapshotID string   `json:"pre_restore_snapshot_id,omitempty"`
	Restored             []string `json:"restored"`
	Unchanged            int      `json:"unchanged"`
}

// Vault stores content-addressed file blobs and signed snapshot manifests outside the repo.
type Vault struct {
	root    string
	objects string
	snaps   string
	policy  config.Policy
	keyring *crypto.Keyring
}

// Open initializes the detached vault folders for pol.RepoID.
func Open(home string, pol config.Policy, kr *crypto.Keyring) (*Vault, error) {
	root := config.VaultDir(home, pol.RepoID)
	objects := filepath.Join(root, "objects")
	snaps := filepath.Join(root, "snapshots")
	if err := os.MkdirAll(objects, 0o700); err != nil {
		return nil, fmt.Errorf("create vault objects: %w", err)
	}
	if err := os.MkdirAll(snaps, 0o700); err != nil {
		return nil, fmt.Errorf("create vault snapshots: %w", err)
	}
	return &Vault{
		root:    root,
		objects: objects,
		snaps:   snaps,
		policy:  pol,
		keyring: kr,
	}, nil
}

// Root returns the detached vault directory path.
func (v *Vault) Root() string { return v.root }

// Snapshot captures the working tree (ignoring IgnoreDirs and symlinks escaping repoRoot).
func (v *Vault) Snapshot(repoRoot, reason string) (Manifest, error) {
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return Manifest{}, fmt.Errorf("resolve repo root: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		realRoot = absRoot
	}

	var files []FileRecord
	var totalBytes int64

	walkErr := filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(absRoot, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		slashRel := filepath.ToSlash(rel)

		if d.IsDir() {
			if v.shouldIgnoreDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			// Skip symlinks that escape the repository root to prevent vaulting arbitrary host files.
			target, rerr := filepath.EvalSymlinks(p)
			if rerr != nil || !isWithin(realRoot, target) {
				return nil
			}
			// Do not follow symlinks as regular files into snapshots to keep restore predictable.
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}

		info, err := d.Info()
		if err != nil {
			return err
		}
		if v.policy.MaxBlobBytes > 0 && info.Size() > v.policy.MaxBlobBytes {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		hash := crypto.SHA256Hex(data)
		if err := v.storeBlob(hash, data); err != nil {
			return err
		}
		files = append(files, FileRecord{
			Path:   slashRel,
			Mode:   uint32(info.Mode().Perm()),
			Size:   int64(len(data)),
			SHA256: hash,
		})
		totalBytes += int64(len(data))
		return nil
	})
	if walkErr != nil {
		return Manifest{}, fmt.Errorf("walk workspace: %w", walkErr)
	}

	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })

	now := time.Now().UTC()
	id := fmt.Sprintf("snap-%s-%s", now.Format("20060102-150405"), crypto.SHA256Hex([]byte(fmt.Sprintf("%d-%s", now.UnixNano(), reason)))[:6])
	m := Manifest{
		ID:         id,
		CreatedAt:  now.Format(time.RFC3339Nano),
		Reason:     reason,
		RepoRoot:   absRoot,
		GitHead:    readGitHead(absRoot),
		FileCount:  len(files),
		TotalBytes: totalBytes,
		Files:      files,
		KeyID:      v.keyring.KeyID,
	}
	m.ManifestHash = computeManifestHash(m)
	m.Signature = v.keyring.SignHex(m.ManifestHash)

	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return Manifest{}, fmt.Errorf("marshal snapshot manifest: %w", err)
	}
	if err := crypto.WriteFileAtomic(filepath.Join(v.snaps, id+".json"), append(raw, '\n'), 0o600); err != nil {
		return Manifest{}, fmt.Errorf("save snapshot manifest: %w", err)
	}
	return m, nil
}

// List returns all stored snapshots ordered newest-first.
func (v *Vault) List() ([]Manifest, error) {
	entries, err := os.ReadDir(v.snaps)
	if err != nil {
		if os.IsNotExist(err) {
			return []Manifest{}, nil
		}
		return nil, err
	}
	out := make([]Manifest, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		m, err := v.Load(strings.TrimSuffix(e.Name(), ".json"))
		if err != nil {
			continue
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out, nil
}

// Load reads and verifies a snapshot manifest signature and hash.
func (v *Vault) Load(id string) (Manifest, error) {
	if strings.ContainsAny(id, `/\`) || strings.Contains(id, "..") {
		return Manifest{}, fmt.Errorf("invalid snapshot id %q", id)
	}
	raw, err := os.ReadFile(filepath.Join(v.snaps, id+".json"))
	if err != nil {
		return Manifest{}, fmt.Errorf("read snapshot %s: %w", id, err)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return Manifest{}, fmt.Errorf("parse snapshot %s: %w", id, err)
	}
	wantHash := computeManifestHash(m)
	if m.ManifestHash != wantHash {
		return Manifest{}, fmt.Errorf("snapshot %s manifest hash mismatch (tampered)", id)
	}
	if m.KeyID == v.keyring.KeyID && !v.keyring.VerifyHex(m.ManifestHash, m.Signature) {
		return Manifest{}, fmt.Errorf("snapshot %s signature invalid", id)
	}
	return m, nil
}

// Diff compares snapshot id against the current workspace files.
func (v *Vault) Diff(repoRoot, id string) (DiffResult, error) {
	m, err := v.Load(id)
	if err != nil {
		return DiffResult{}, err
	}
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return DiffResult{}, err
	}

	snapMap := make(map[string]FileRecord, len(m.Files))
	for _, f := range m.Files {
		snapMap[f.Path] = f
	}

	curHashes := make(map[string]string)
	if err := filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(absRoot, p)
		if err != nil || rel == "." {
			return err
		}
		if d.IsDir() {
			if v.shouldIgnoreDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil || (v.policy.MaxBlobBytes > 0 && info.Size() > v.policy.MaxBlobBytes) {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		curHashes[filepath.ToSlash(rel)] = crypto.SHA256Hex(data)
		return nil
	}); err != nil {
		return DiffResult{}, err
	}

	res := DiffResult{SnapshotID: id, Added: []string{}, Modified: []string{}, Deleted: []string{}}
	for p, rec := range snapMap {
		cur, ok := curHashes[p]
		if !ok {
			res.Deleted = append(res.Deleted, p)
		} else if cur != rec.SHA256 {
			res.Modified = append(res.Modified, p)
		}
	}
	for p := range curHashes {
		if _, ok := snapMap[p]; !ok {
			res.Added = append(res.Added, p)
		}
	}
	sort.Strings(res.Added)
	sort.Strings(res.Modified)
	sort.Strings(res.Deleted)
	return res, nil
}

// Restore writes snapshotted files back into repoRoot after validating paths and taking a
// safety pre-restore snapshot (unless dryRun is true).
func (v *Vault) Restore(repoRoot, id string, dryRun bool) (RestoreResult, error) {
	m, err := v.Load(id)
	if err != nil {
		return RestoreResult{}, err
	}
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return RestoreResult{}, err
	}

	res := RestoreResult{SnapshotID: id, DryRun: dryRun, Restored: []string{}}
	if !dryRun {
		pre, err := v.Snapshot(absRoot, "pre-restore safety before "+id)
		if err != nil {
			return RestoreResult{}, fmt.Errorf("create pre-restore snapshot: %w", err)
		}
		res.PreRestoreSnapshotID = pre.ID
	}

	for _, f := range m.Files {
		cleanRel := filepath.Clean(filepath.FromSlash(f.Path))
		if filepath.IsAbs(cleanRel) || strings.HasPrefix(cleanRel, "..") {
			return RestoreResult{}, fmt.Errorf("refusing path traversal in snapshot: %s", f.Path)
		}
		dst := filepath.Join(absRoot, cleanRel)
		if !isWithin(absRoot, dst) {
			return RestoreResult{}, fmt.Errorf("refusing restore outside repo root: %s", f.Path)
		}

		if curData, err := os.ReadFile(dst); err == nil {
			if crypto.SHA256Hex(curData) == f.SHA256 {
				res.Unchanged++
				continue
			}
		}

		res.Restored = append(res.Restored, f.Path)
		if dryRun {
			continue
		}

		data, err := v.loadBlob(f.SHA256)
		if err != nil {
			return RestoreResult{}, err
		}
		if crypto.SHA256Hex(data) != f.SHA256 {
			return RestoreResult{}, fmt.Errorf("vault blob corruption detected for %s (%s)", f.Path, f.SHA256)
		}
		mode := os.FileMode(f.Mode)
		if mode == 0 {
			mode = 0o644
		}
		if err := crypto.WriteFileAtomic(dst, data, mode); err != nil {
			return RestoreResult{}, fmt.Errorf("restore %s: %w", f.Path, err)
		}
	}
	sort.Strings(res.Restored)
	return res, nil
}

func (v *Vault) storeBlob(hash string, data []byte) error {
	dir := filepath.Join(v.objects, hash[:2])
	p := filepath.Join(dir, hash)
	if _, err := os.Stat(p); err == nil {
		return nil
	}
	return crypto.WriteFileAtomic(p, data, 0o400)
}

func (v *Vault) loadBlob(hash string) ([]byte, error) {
	if len(hash) != 64 {
		return nil, fmt.Errorf("invalid blob hash %q", hash)
	}
	p := filepath.Join(v.objects, hash[:2], hash)
	f, err := os.Open(p)
	if err != nil {
		return nil, fmt.Errorf("open blob %s: %w", hash, err)
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(f)
}

func (v *Vault) shouldIgnoreDir(name string) bool {
	return slices.Contains(v.policy.IgnoreDirs, name)
}

func computeManifestHash(m Manifest) string {
	payload := struct {
		ID         string       `json:"id"`
		CreatedAt  string       `json:"created_at"`
		Reason     string       `json:"reason"`
		RepoRoot   string       `json:"repo_root"`
		GitHead    string       `json:"git_head,omitempty"`
		FileCount  int          `json:"file_count"`
		TotalBytes int64        `json:"total_bytes"`
		Files      []FileRecord `json:"files"`
		KeyID      string       `json:"key_id"`
	}{
		ID:         m.ID,
		CreatedAt:  m.CreatedAt,
		Reason:     m.Reason,
		RepoRoot:   m.RepoRoot,
		GitHead:    m.GitHead,
		FileCount:  m.FileCount,
		TotalBytes: m.TotalBytes,
		Files:      m.Files,
		KeyID:      m.KeyID,
	}
	raw, _ := json.Marshal(payload)
	return crypto.SHA256Hex(raw)
}

func isWithin(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func readGitHead(repoRoot string) string {
	headBytes, err := os.ReadFile(filepath.Join(repoRoot, ".git", "HEAD"))
	if err != nil {
		return ""
	}
	head := strings.TrimSpace(string(headBytes))
	if strings.HasPrefix(head, "ref: ") {
		ref := strings.TrimPrefix(head, "ref: ")
		refBytes, err := os.ReadFile(filepath.Join(repoRoot, ".git", filepath.FromSlash(ref)))
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(refBytes))
	}
	return head
}
