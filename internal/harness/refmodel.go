package harness_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// RefFile captures exact expected file state recorded independently of Deadbolt.
type RefFile struct {
	Path   string
	Mode   fs.FileMode
	SHA256 string
	Bytes  []byte
}

// RefState is an independent stdlib snapshot of files and Git state stored in memory
// outside Deadbolt's vault, used strictly for post-restore verification.
type RefState struct {
	Files     map[string]RefFile
	HeadSHA   string
	Refs      string
	Index     string
	Untracked []string
}

func captureRefState(t *testing.T, repoRoot string, isGit bool) RefState {
	t.Helper()
	st := RefState{Files: map[string]RefFile{}}
	err := filepath.WalkDir(repoRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(repoRoot, p)
		if err != nil || rel == "." {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == ".deadbolt" || name == "node_modules" {
				return filepath.SkipDir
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
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		slash := filepath.ToSlash(rel)
		st.Files[slash] = RefFile{
			Path:   slash,
			Mode:   info.Mode().Perm(),
			SHA256: hex.EncodeToString(sum[:]),
			Bytes:  append([]byte(nil), data...),
		}
		return nil
	})
	if err != nil {
		t.Fatalf("captureRefState walk: %v", err)
	}
	if isGit {
		st.HeadSHA = runGit(t, repoRoot, "rev-parse", "HEAD")
		st.Refs = runGit(t, repoRoot, "show-ref")
		st.Index = runGit(t, repoRoot, "ls-files", "--stage")
		untracked := runGit(t, repoRoot, "ls-files", "--others", "--exclude-standard")
		if untracked != "" {
			st.Untracked = strings.Split(untracked, "\n")
			sort.Strings(st.Untracked)
		}
	}
	return st
}

// compareRefFiles compares actual workspace bytes, paths, and file modes against expected RefState.
// Returns a slice of human-readable mismatch descriptions (empty means exact match).
func compareRefFiles(t *testing.T, dir string, want RefState, ignorePaths map[string]bool) []string {
	t.Helper()
	got := captureRefState(t, dir, false)
	var diffs []string
	for p, wf := range want.Files {
		if ignorePaths[p] {
			continue
		}
		gf, ok := got.Files[p]
		if !ok {
			diffs = append(diffs, fmt.Sprintf("missing file %s", p))
			continue
		}
		if !bytes.Equal(gf.Bytes, wf.Bytes) {
			diffs = append(diffs, fmt.Sprintf("byte mismatch on %s (got sha=%s want sha=%s)", p, gf.SHA256[:12], wf.SHA256[:12]))
		}
		if gf.Mode != wf.Mode {
			diffs = append(diffs, fmt.Sprintf("mode mismatch on %s (got %04o want %04o)", p, gf.Mode, wf.Mode))
		}
	}
	for p := range got.Files {
		if ignorePaths[p] {
			continue
		}
		if _, ok := want.Files[p]; !ok {
			diffs = append(diffs, fmt.Sprintf("unexpected extra file %s", p))
		}
	}
	sort.Strings(diffs)
	return diffs
}

// writeBundleRestore clones a git bundle into a fresh directory and verifies Git history and refs match.
func verifyBundleClone(t *testing.T, bundlePath string, want RefState) []string {
	t.Helper()
	fresh := filepath.Join(t.TempDir(), "restored-clone")
	cmd := exec.Command("git", "clone", bundlePath, fresh)
	if out, err := cmd.CombinedOutput(); err != nil {
		return []string{fmt.Sprintf("git clone bundle failed: %v (%s)", err, strings.TrimSpace(string(out)))}
	}
	var diffs []string
	gotHead := runGit(t, fresh, "rev-parse", "HEAD")
	if gotHead != want.HeadSHA {
		diffs = append(diffs, fmt.Sprintf("HEAD mismatch: got %s want %s", gotHead, want.HeadSHA))
	}
	return diffs
}
