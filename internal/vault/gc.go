package vault

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// PruneResult summarizes a dry-run or executed safe vault garbage collection.
type PruneResult struct {
	DryRun          bool     `json:"dry_run"`
	KeptSnapshots   int      `json:"kept_snapshots"`
	PrunedSnapshots []string `json:"pruned_snapshots"`
	RemovedBlobs    int      `json:"removed_blobs"`
	ReclaimedBytes  int64    `json:"reclaimed_bytes"`
}

// ListDeep returns valid snapshots ordered newest-first after verifying full SHA-256
// integrity of every referenced blob (catching same-length bit-rot).
func (v *Vault) ListDeep() ([]Manifest, []string, error) {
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
		if berr := v.VerifyManifestBlobs(m, true); berr != nil {
			issues = append(issues, fmt.Sprintf("%s: %v", id, berr))
			continue
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	sort.Strings(issues)
	return out, issues, nil
}

// Prune keeps the newest keep snapshots and deletes older snapshot manifests plus
// any unreferenced blobs. It refuses to prune when ANY manifest is unreadable/corrupt
// so garbage collection can never accidentally discard still-protected data.
func (v *Vault) Prune(keep int, dryRun bool) (PruneResult, error) {
	if keep < 1 {
		return PruneResult{}, fmt.Errorf("keep must be >= 1 (got %d)", keep)
	}
	snaps, issues, err := v.ListDeep()
	if err != nil {
		return PruneResult{}, err
	}
	if len(issues) > 0 {
		return PruneResult{}, fmt.Errorf("refusing to prune while %d snapshot(s) have integrity issues: %s", len(issues), issues[0])
	}

	res := PruneResult{
		DryRun:          dryRun,
		KeptSnapshots:   min(keep, len(snaps)),
		PrunedSnapshots: []string{},
	}
	kept := snaps
	if len(snaps) > keep {
		kept = snaps[:keep]
		for _, old := range snaps[keep:] {
			res.PrunedSnapshots = append(res.PrunedSnapshots, old.ID)
		}
	}

	// Build exact referenced blob set from ALL kept snapshots.
	referenced := make(map[string]struct{})
	for _, m := range kept {
		for _, f := range m.Files {
			referenced[f.SHA256] = struct{}{}
		}
	}

	// Discover unreferenced blobs (including orphans from interrupted snapshots).
	type deadBlob struct {
		path string
		size int64
	}
	var dead []deadBlob
	err = filepath.WalkDir(v.objects, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || strings.HasPrefix(d.Name(), ".tmp-") {
			return nil
		}
		if len(d.Name()) != 64 {
			return nil
		}
		if _, ok := referenced[d.Name()]; ok {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return ierr
		}
		dead = append(dead, deadBlob{path: p, size: info.Size()})
		res.RemovedBlobs++
		res.ReclaimedBytes += info.Size()
		return nil
	})
	if err != nil {
		return PruneResult{}, err
	}

	if dryRun {
		return res, nil
	}
	for _, id := range res.PrunedSnapshots {
		if err := os.Remove(filepath.Join(v.snaps, id+".json")); err != nil && !os.IsNotExist(err) {
			return PruneResult{}, fmt.Errorf("remove snapshot manifest %s: %w", id, err)
		}
	}
	for _, b := range dead {
		_ = os.Chmod(b.path, 0o600)
		if err := os.Remove(b.path); err != nil && !os.IsNotExist(err) {
			return PruneResult{}, fmt.Errorf("remove unreferenced blob %s: %w", b.path, err)
		}
	}
	return res, nil
}
