package integrity

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/crypto"
)

const (
	RemoteOK             = "OK"
	RemoteRecorded       = "RECORDED"
	RemoteHistoryRewrite = "HISTORY_REWRITE"
	RemoteMissing        = "MISSING"
)

// RemoteRecord stores the last verified signed head commit for a remote/branch ref.
type RemoteRecord struct {
	Ref        string `json:"ref"`
	CommitSHA  string `json:"commit_sha"`
	RecordedAt string `json:"recorded_at"`
	Signature  string `json:"signature"`
	KeyID      string `json:"key_id"`
}

// RemoteReport summarizes an upstream history-rewrite check.
type RemoteReport struct {
	Remote      string `json:"remote"`
	Branch      string `json:"branch"`
	Status      string `json:"status"`
	PreviousSHA string `json:"previous_sha,omitempty"`
	CurrentSHA  string `json:"current_sha,omitempty"`
	CheckedAt   string `json:"checked_at"`
	Detail      string `json:"detail"`
}

// CheckRemote verifies whether the current remote tracking branch preserves the last recorded
// commit as an ancestor. Force-pushes or upstream history rewrites trigger HISTORY_REWRITE.
func CheckRemote(home, repoRoot string, pol config.Policy, kr *crypto.Keyring, remote string, fetch bool) (RemoteReport, error) {
	return CheckRemoteWithAnchor(home, repoRoot, pol, kr, remote, fetch, false)
}

// CheckRemoteWithAnchor behaves like CheckRemote, and additionally refuses silent re-pinning
// when hadPriorBaseline is true (from the ledger anchor) yet remotes.json has gone missing.
func CheckRemoteWithAnchor(home, repoRoot string, pol config.Policy, kr *crypto.Keyring, remote string, fetch, hadPriorBaseline bool) (RemoteReport, error) {
	if remote == "" {
		remote = "origin"
	}
	branch, err := currentBranch(repoRoot)
	if err != nil {
		return RemoteReport{}, err
	}
	if fetch {
		if _, err := gitOutput(repoRoot, "fetch", "--no-tags", remote, branch); err != nil {
			return RemoteReport{}, fmt.Errorf("fetch %s/%s: %w", remote, branch, err)
		}
	}

	ref := fmt.Sprintf("refs/remotes/%s/%s", remote, branch)
	curSHA, err := gitOutput(repoRoot, "rev-parse", ref)
	if err != nil {
		return RemoteReport{
			Remote:    remote,
			Branch:    branch,
			Status:    RemoteMissing,
			CheckedAt: time.Now().UTC().Format(time.RFC3339),
			Detail:    fmt.Sprintf("remote tracking ref %s not found; run with --fetch", ref),
		}, nil
	}

	statePath := filepath.Join(config.VaultDir(home, pol.RepoID), "remotes.json")
	records, err := loadRemoteRecords(statePath)
	if err != nil {
		return RemoteReport{}, err
	}
	key := remote + "/" + branch
	now := time.Now().UTC().Format(time.RFC3339)

	prev, exists := records[key]
	if !exists {
		if hadPriorBaseline {
			return RemoteReport{
				Remote:     remote,
				Branch:     branch,
				Status:     RemoteHistoryRewrite,
				CurrentSHA: curSHA,
				CheckedAt:  now,
				Detail:     fmt.Sprintf("remote baseline for %s is missing despite prior ledger record — refusing silent re-pin", key),
			}, nil
		}
		sig := kr.SignHex(key + ":" + curSHA)
		records[key] = RemoteRecord{
			Ref:        key,
			CommitSHA:  curSHA,
			RecordedAt: now,
			Signature:  sig,
			KeyID:      kr.KeyID,
		}
		if err := saveRemoteRecords(statePath, records); err != nil {
			return RemoteReport{}, err
		}
		return RemoteReport{
			Remote:     remote,
			Branch:     branch,
			Status:     RemoteRecorded,
			CurrentSHA: curSHA,
			CheckedAt:  now,
			Detail:     fmt.Sprintf("pinned initial signed head %s for %s", shortSHA(curSHA), key),
		}, nil
	}

	if !VerifyRemoteRecord(prev, kr) {
		return RemoteReport{
			Remote:      remote,
			Branch:      branch,
			Status:      RemoteHistoryRewrite,
			PreviousSHA: prev.CommitSHA,
			CurrentSHA:  curSHA,
			CheckedAt:   now,
			Detail:      "stored remote baseline key_id or Ed25519 signature is invalid (vault tampered)",
		}, nil
	}

	if prev.CommitSHA == curSHA {
		return RemoteReport{
			Remote:      remote,
			Branch:      branch,
			Status:      RemoteOK,
			PreviousSHA: prev.CommitSHA,
			CurrentSHA:  curSHA,
			CheckedAt:   now,
			Detail:      fmt.Sprintf("%s unchanged at %s", key, shortSHA(curSHA)),
		}, nil
	}

	// Verify ancestry: prev.CommitSHA must be an ancestor of curSHA.
	if isAncestor(repoRoot, prev.CommitSHA, curSHA) {
		records[key] = RemoteRecord{
			Ref:        key,
			CommitSHA:  curSHA,
			RecordedAt: now,
			Signature:  kr.SignHex(key + ":" + curSHA),
			KeyID:      kr.KeyID,
		}
		if err := saveRemoteRecords(statePath, records); err != nil {
			return RemoteReport{}, err
		}
		return RemoteReport{
			Remote:      remote,
			Branch:      branch,
			Status:      RemoteOK,
			PreviousSHA: prev.CommitSHA,
			CurrentSHA:  curSHA,
			CheckedAt:   now,
			Detail:      fmt.Sprintf("fast-forward verified from %s to %s", shortSHA(prev.CommitSHA), shortSHA(curSHA)),
		}, nil
	}

	return RemoteReport{
		Remote:      remote,
		Branch:      branch,
		Status:      RemoteHistoryRewrite,
		PreviousSHA: prev.CommitSHA,
		CurrentSHA:  curSHA,
		CheckedAt:   now,
		Detail:      fmt.Sprintf("previous commit %s is NOT an ancestor of %s/%s (%s) — possible force-push or history rewrite", shortSHA(prev.CommitSHA), remote, branch, shortSHA(curSHA)),
	}, nil
}

// VerifyRemoteRecord checks strict KeyID match and Ed25519 signature validity.
func VerifyRemoteRecord(rec RemoteRecord, kr *crypto.Keyring) bool {
	if kr == nil || rec.KeyID != kr.KeyID {
		return false
	}
	return kr.VerifyHex(rec.Ref+":"+rec.CommitSHA, rec.Signature)
}

// LoadRemoteRecords exposes pinned remote baselines for the workbench UI.
func LoadRemoteRecords(home, repoID string) ([]RemoteRecord, error) {
	statePath := filepath.Join(config.VaultDir(home, repoID), "remotes.json")
	m, err := loadRemoteRecords(statePath)
	if err != nil {
		return nil, err
	}
	out := make([]RemoteRecord, 0, len(m))
	for _, r := range m {
		out = append(out, r)
	}
	return out, nil
}

func loadRemoteRecords(path string) (map[string]RemoteRecord, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]RemoteRecord{}, nil
		}
		return nil, err
	}
	m := map[string]RemoteRecord{}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func saveRemoteRecords(path string, m map[string]RemoteRecord) error {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return crypto.WriteFileAtomic(path, append(raw, '\n'), 0o600)
}

func currentBranch(repoRoot string) (string, error) {
	b, err := gitOutput(repoRoot, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		return "", fmt.Errorf("detect current branch: %w", err)
	}
	if b == "HEAD" {
		return "", fmt.Errorf("HEAD is detached; checkout a named branch before running remote-check")
	}
	return b, nil
}

func isAncestor(repoRoot, oldSHA, newSHA string) bool {
	cmd := exec.Command("git", "merge-base", "--is-ancestor", oldSHA, newSHA)
	cmd.Dir = repoRoot
	return cmd.Run() == nil
}

func gitOutput(repoRoot string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s: %w", strings.TrimSpace(string(out)), err)
	}
	return strings.TrimSpace(string(out)), nil
}

func shortSHA(s string) string {
	if len(s) > 10 {
		return s[:10]
	}
	return s
}
