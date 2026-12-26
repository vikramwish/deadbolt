package vault

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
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

// DiffResult summarizes content and permission differences between a snapshot and workspace.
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

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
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

type candidateFile struct {
	absPath  string
	slashRel string
	mode     uint32
	size     int64
}

// Snapshot captures the working tree (ignoring IgnoreDirs and symlinks) using streaming
// SHA-256 hashing with bounded parallelism so large repos do not spike heap memory.
func (v *Vault) Snapshot(repoRoot, reason string) (Manifest, error) {
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return Manifest{}, fmt.Errorf("resolve repo root: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		realRoot = absRoot
	}

	var candidates []candidateFile
	walkErr := filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, err error) error {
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
		if d.Type()&os.ModeSymlink != 0 {
			// Never follow symlinks (whether escaping or internal) to keep snapshots deterministic.
			if target, rerr := filepath.EvalSymlinks(p); rerr == nil && !isWithin(realRoot, target) {
				return nil
			}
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
		candidates = append(candidates, candidateFile{
			absPath:  p,
			slashRel: filepath.ToSlash(rel),
			mode:     uint32(info.Mode().Perm()),
			size:     info.Size(),
		})
		return nil
	})
	if walkErr != nil {
		return Manifest{}, fmt.Errorf("walk workspace: %w", walkErr)
	}

	files := make([]FileRecord, len(candidates))
	if len(candidates) > 0 {
		workers := min(max(runtime.GOMAXPROCS(0), 1), 8)
		if len(candidates) < 16 {
			workers = 1
		}
		if workers == 1 {
			for i, c := range candidates {
				rec, err := v.captureCandidate(c)
				if err != nil {
					return Manifest{}, err
				}
				files[i] = rec
			}
		} else {
			jobs := make(chan int, len(candidates))
			for i := range candidates {
				jobs <- i
			}
			close(jobs)

			var wg sync.WaitGroup
			var firstErr error
			var errOnce sync.Once
			for w := 0; w < workers; w++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := range jobs {
						rec, err := v.captureCandidate(candidates[i])
						if err != nil {
							errOnce.Do(func() { firstErr = err })
							return
						}
						files[i] = rec
					}
				}()
			}
			wg.Wait()
			if firstErr != nil {
				return Manifest{}, firstErr
			}
		}
	}

	var totalBytes int64
	for _, f := range files {
		totalBytes += f.Size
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

func (v *Vault) captureCandidate(c candidateFile) (FileRecord, error) {
	hash, size, err := hashFileStream(c.absPath)
	if err != nil {
		return FileRecord{}, err
	}
	if err := v.storeBlobFromFile(hash, c.absPath, size); err != nil {
		return FileRecord{}, err
	}
	return FileRecord{
		Path:   c.slashRel,
		Mode:   c.mode,
		Size:   size,
		SHA256: hash,
	}, nil
}

// List returns all valid stored snapshots ordered newest-first.
// Use ListWithIssues to surface corrupted manifests or missing blobs explicitly.
func (v *Vault) List() ([]Manifest, error) {
	snaps, _, err := v.ListWithIssues()
	return snaps, err
}

// ListWithIssues returns valid snapshots (newest-first) alongside explicit error strings
// for any corrupted/untrusted manifest or snapshot missing referenced vault blobs.
func (v *Vault) ListWithIssues() ([]Manifest, []string, error) {
	entries, err := os.ReadDir(v.snaps)
	if err != nil {
		if os.IsNotExist(err) {
			return []Manifest{}, []string{}, nil
		}
		return nil, nil, err
	}
	out := make([]Manifest, 0, len(entries))
	issues := []string{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".json")
		m, err := v.Load(id)
		if err != nil {
			issues = append(issues, fmt.Sprintf("%s: %v", id, err))
			continue
		}
		if berr := v.VerifyManifestBlobs(m, false); berr != nil {
			issues = append(issues, fmt.Sprintf("%s: %v", id, berr))
			continue
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	sort.Strings(issues)
	return out, issues, nil
}

// VerifyManifestBlobs checks every referenced blob exists with expected size.
// When fullHash is true, each blob is also streamed through SHA-256 verification.
func (v *Vault) VerifyManifestBlobs(m Manifest, fullHash bool) error {
	for _, f := range m.Files {
		if len(f.SHA256) != 64 {
			return fmt.Errorf("invalid blob hash for %s: %q", f.Path, f.SHA256)
		}
		p := filepath.Join(v.objects, f.SHA256[:2], f.SHA256)
		info, err := os.Stat(p)
		if err != nil {
			return fmt.Errorf("missing blob for %s (%s): %w", f.Path, f.SHA256[:12], err)
		}
		if info.Size() != f.Size {
			return fmt.Errorf("blob size mismatch for %s (%s): got %d want %d", f.Path, f.SHA256[:12], info.Size(), f.Size)
		}
		if fullHash {
			gotHash, _, err := hashFileStream(p)
			if err != nil {
				return fmt.Errorf("read blob for %s: %w", f.Path, err)
			}
			if gotHash != f.SHA256 {
				return fmt.Errorf("blob SHA-256 corruption for %s (expected %s, got %s)", f.Path, f.SHA256[:12], gotHash[:12])
			}
		}
	}
	return nil
}

// Load reads and strictly verifies a snapshot manifest hash, Ed25519 key_id/signature,
// and duplicate-path absence.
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
	if v.keyring != nil {
		if m.KeyID != v.keyring.KeyID {
			return Manifest{}, fmt.Errorf("snapshot %s untrusted key_id %q (want %q)", id, m.KeyID, v.keyring.KeyID)
		}
		if !v.keyring.VerifyHex(m.ManifestHash, m.Signature) {
			return Manifest{}, fmt.Errorf("snapshot %s signature invalid", id)
		}
	}
	seen := make(map[string]bool, len(m.Files))
	for _, f := range m.Files {
		if seen[f.Path] {
			return Manifest{}, fmt.Errorf("snapshot %s contains duplicate path %q", id, f.Path)
		}
		seen[f.Path] = true
	}
	return m, nil
}

// Diff compares snapshot id against current workspace file contents and permission modes.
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

	type curEntry struct {
		hash string
		mode uint32
	}
	curFiles := make(map[string]curEntry)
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
		h, _, err := hashFileStream(p)
		if err != nil {
			return err
		}
		curFiles[filepath.ToSlash(rel)] = curEntry{hash: h, mode: uint32(info.Mode().Perm())}
		return nil
	}); err != nil {
		return DiffResult{}, err
	}

	res := DiffResult{SnapshotID: id, Added: []string{}, Modified: []string{}, Deleted: []string{}}
	for p, rec := range snapMap {
		cur, ok := curFiles[p]
		if !ok {
			res.Deleted = append(res.Deleted, p)
		} else if cur.hash != rec.SHA256 || (rec.Mode != 0 && cur.mode != rec.Mode) {
			res.Modified = append(res.Modified, p)
		}
	}
	for p := range curFiles {
		if _, ok := snapMap[p]; !ok {
			res.Added = append(res.Added, p)
		}
	}
	sort.Strings(res.Added)
	sort.Strings(res.Modified)
	sort.Strings(res.Deleted)
	return res, nil
}

// Restore restores snapshot id back into repoRoot in place after pre-validating all paths
// and blobs and creating a pre-restore safety snapshot (unless dryRun is true).
func (v *Vault) Restore(repoRoot, id string, dryRun bool) (RestoreResult, error) {
	return v.restoreTarget(repoRoot, id, dryRun, true)
}

// RestoreTo restores snapshot id into a separate destination directory without touching the
// original repository. If destRoot is already non-empty and dryRun is false, a safety snapshot
// of destRoot is taken first only when in-place.
func (v *Vault) RestoreTo(destRoot, id string, dryRun bool) (RestoreResult, error) {
	return v.restoreTarget(destRoot, id, dryRun, false)
}

func (v *Vault) restoreTarget(targetRoot, id string, dryRun, takePreSnapshot bool) (RestoreResult, error) {
	m, err := v.Load(id)
	if err != nil {
		return RestoreResult{}, err
	}
	absRoot, err := filepath.Abs(targetRoot)
	if err != nil {
		return RestoreResult{}, err
	}
	if err := os.MkdirAll(absRoot, 0o755); err != nil {
		return RestoreResult{}, fmt.Errorf("create restore destination: %w", err)
	}

	// Phase 1: pre-validate EVERY path and verify EVERY blob's existence, size, and SHA-256
	// BEFORE creating a pre-restore snapshot or modifying any target file.
	for _, f := range m.Files {
		cleanRel := filepath.Clean(filepath.FromSlash(f.Path))
		if filepath.IsAbs(cleanRel) || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(os.PathSeparator)) {
			return RestoreResult{}, fmt.Errorf("refusing path traversal in snapshot: %s", f.Path)
		}
		dst := filepath.Join(absRoot, cleanRel)
		if !isWithin(absRoot, dst) {
			return RestoreResult{}, fmt.Errorf("refusing restore outside destination root: %s", f.Path)
		}
		if info, lerr := os.Lstat(dst); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
			return RestoreResult{}, fmt.Errorf("refusing to overwrite symlink at restore target: %s", f.Path)
		}
	}
	if err := v.VerifyManifestBlobs(m, true); err != nil {
		return RestoreResult{}, fmt.Errorf("pre-restore vault check failed: %w", err)
	}

	res := RestoreResult{SnapshotID: id, DryRun: dryRun, Restored: []string{}}
	// Determine which files actually need content or mode restoration.
	type plannedFile struct {
		rec      FileRecord
		dst      string
		modeOnly bool
	}
	var plan []plannedFile
	for _, f := range m.Files {
		dst := filepath.Join(absRoot, filepath.Clean(filepath.FromSlash(f.Path)))
		wantMode := os.FileMode(f.Mode)
		if wantMode == 0 {
			wantMode = 0o644
		}
		if info, err := os.Stat(dst); err == nil && info.Mode().IsRegular() {
			if info.Size() == f.Size {
				curHash, _, herr := hashFileStream(dst)
				if herr == nil && curHash == f.SHA256 {
					if info.Mode().Perm() == wantMode {
						res.Unchanged++
						continue
					}
					plan = append(plan, plannedFile{rec: f, dst: dst, modeOnly: true})
					continue
				}
			}
		}
		plan = append(plan, plannedFile{rec: f, dst: dst, modeOnly: false})
	}

	// Phase 2: safety pre-restore snapshot (only on real in-place restore with changes).
	if !dryRun && takePreSnapshot && len(plan) > 0 {
		pre, err := v.Snapshot(absRoot, "pre-restore safety before "+id)
		if err != nil {
			return RestoreResult{}, fmt.Errorf("create pre-restore snapshot: %w", err)
		}
		res.PreRestoreSnapshotID = pre.ID
	}

	// Phase 3: apply planned restores atomically per file.
	for _, pf := range plan {
		res.Restored = append(res.Restored, pf.rec.Path)
		if dryRun {
			continue
		}
		wantMode := os.FileMode(pf.rec.Mode)
		if wantMode == 0 {
			wantMode = 0o644
		}
		if pf.modeOnly {
			if err := os.Chmod(pf.dst, wantMode); err != nil {
				return RestoreResult{}, fmt.Errorf("restore mode %s: %w", pf.rec.Path, err)
			}
			continue
		}
		data, err := v.loadBlob(pf.rec.SHA256)
		if err != nil {
			return RestoreResult{}, err
		}
		if crypto.SHA256Hex(data) != pf.rec.SHA256 {
			return RestoreResult{}, fmt.Errorf("vault blob corruption detected for %s (%s)", pf.rec.Path, pf.rec.SHA256)
		}
		if err := crypto.WriteFileAtomic(pf.dst, data, wantMode); err != nil {
			return RestoreResult{}, fmt.Errorf("restore %s: %w", pf.rec.Path, err)
		}
	}
	sort.Strings(res.Restored)
	return res, nil
}

func (v *Vault) storeBlobFromFile(hash, srcPath string, expectedSize int64) error {
	dir := filepath.Join(v.objects, hash[:2])
	p := filepath.Join(dir, hash)
	if info, err := os.Stat(p); err == nil {
		if info.Size() == expectedSize {
			return nil
		}
		// Truncated or size-corrupted blob detected: remove and rewrite cleanly from verified live file.
		_ = os.Chmod(p, 0o600)
		_ = os.Remove(p)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()

	tmp, err := os.CreateTemp(dir, ".tmp-blob-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()

	h := sha256.New()
	bp := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bp)
	written, err := io.CopyBuffer(io.MultiWriter(tmp, h), src, *bp)
	if err != nil {
		_ = tmp.Close()
		return err
	}
	gotHash := hex.EncodeToString(h.Sum(nil))
	if written != expectedSize || gotHash != hash {
		_ = tmp.Close()
		return fmt.Errorf("file changed during snapshot capture: %s", srcPath)
	}
	if err := tmp.Chmod(0o400); err != nil {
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
	if err := os.Rename(tmpName, p); err != nil {
		return err
	}
	return nil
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

func hashFileStream(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	bp := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bp)
	n, err := io.CopyBuffer(h, f, *bp)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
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

// resolveGitDirs handles both standard .git directories and linked worktree .git files.
func resolveGitDirs(repoRoot string) (gitDir, commonDir string, ok bool) {
	dotGit := filepath.Join(repoRoot, ".git")
	info, err := os.Stat(dotGit)
	if err != nil {
		return "", "", false
	}
	if info.IsDir() {
		return dotGit, dotGit, true
	}
	raw, err := os.ReadFile(dotGit)
	if err != nil {
		return "", "", false
	}
	line := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(line, "gitdir:") {
		return "", "", false
	}
	gd := strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
	if !filepath.IsAbs(gd) {
		gd = filepath.Join(repoRoot, gd)
	}
	gd = filepath.Clean(gd)
	cd := gd
	if cb, err := os.ReadFile(filepath.Join(gd, "commondir")); err == nil {
		rel := strings.TrimSpace(string(cb))
		if filepath.IsAbs(rel) {
			cd = filepath.Clean(rel)
		} else {
			cd = filepath.Clean(filepath.Join(gd, rel))
		}
	}
	return gd, cd, true
}

func readGitHead(repoRoot string) string {
	gitDir, commonDir, ok := resolveGitDirs(repoRoot)
	if !ok {
		return ""
	}
	headBytes, err := os.ReadFile(filepath.Join(gitDir, "HEAD"))
	if err != nil {
		return ""
	}
	head := strings.TrimSpace(string(headBytes))
	if !strings.HasPrefix(head, "ref: ") {
		return head
	}
	ref := strings.TrimPrefix(head, "ref: ")
	// Check loose ref in gitDir, then commonDir, then packed-refs.
	for _, base := range []string{gitDir, commonDir} {
		if refBytes, err := os.ReadFile(filepath.Join(base, filepath.FromSlash(ref))); err == nil {
			return strings.TrimSpace(string(refBytes))
		}
	}
	packedFile, err := os.Open(filepath.Join(commonDir, "packed-refs"))
	if err != nil {
		return ""
	}
	defer func() { _ = packedFile.Close() }()
	scanner := bufio.NewScanner(packedFile)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "^") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == ref {
			return fields[0]
		}
	}
	return ""
}
