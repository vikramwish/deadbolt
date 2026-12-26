package vault

import (
	"fmt"
	"sort"
)

// SnapshotPairDiff compares two stored snapshots directly without scanning the live repo.
type SnapshotPairDiff struct {
	FromID   string   `json:"from_id"`
	ToID     string   `json:"to_id"`
	Added    []string `json:"added"`
	Modified []string `json:"modified"`
	Deleted  []string `json:"deleted"`
}

// DiffSnapshots computes content and permission-mode deltas between two verified snapshots.
func (v *Vault) DiffSnapshots(fromID, toID string) (SnapshotPairDiff, error) {
	from, err := v.Load(fromID)
	if err != nil {
		return SnapshotPairDiff{}, fmt.Errorf("load %s: %w", fromID, err)
	}
	to, err := v.Load(toID)
	if err != nil {
		return SnapshotPairDiff{}, fmt.Errorf("load %s: %w", toID, err)
	}
	fromMap := make(map[string]FileRecord, len(from.Files))
	for _, f := range from.Files {
		fromMap[f.Path] = f
	}
	toMap := make(map[string]FileRecord, len(to.Files))
	for _, f := range to.Files {
		toMap[f.Path] = f
	}
	out := SnapshotPairDiff{
		FromID:   fromID,
		ToID:     toID,
		Added:    []string{},
		Modified: []string{},
		Deleted:  []string{},
	}
	for p, f := range fromMap {
		t, ok := toMap[p]
		if !ok {
			out.Deleted = append(out.Deleted, p)
		} else if t.SHA256 != f.SHA256 || t.Mode != f.Mode {
			out.Modified = append(out.Modified, p)
		}
	}
	for p := range toMap {
		if _, ok := fromMap[p]; !ok {
			out.Added = append(out.Added, p)
		}
	}
	sort.Strings(out.Added)
	sort.Strings(out.Modified)
	sort.Strings(out.Deleted)
	return out, nil
}
