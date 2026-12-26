package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/vikramwish/deadbolt/internal/crypto"
)

const (
	ModeEnforce = "enforce"
	ModeAudit   = "audit"
	PolicyFile  = "deadbolt.json"
)

// Policy configures Deadbolt rules, protected paths, seals, remotes, and snapshot limits.
type Policy struct {
	Version            int      `json:"version"`
	RepoID             string   `json:"repo_id"`
	Mode               string   `json:"mode"`
	AllowedRemotes     []string `json:"allowed_remotes"`
	ProtectedGlobs     []string `json:"protected_globs"`
	SealGlobs          []string `json:"seal_globs"`
	IgnoreDirs         []string `json:"ignore_dirs"`
	MaxBlobBytes       int64    `json:"max_blob_bytes"`
	DisabledRules      []string `json:"disabled_rules"`
	AutoSnapshotOnDeny bool     `json:"auto_snapshot_on_deny"`
}

// Default returns a hardened default policy tailored to repoRoot.
func Default(repoRoot string) Policy {
	abs := repoRoot
	if resolved, err := filepath.Abs(repoRoot); err == nil {
		abs = resolved
	}
	return Policy{
		Version:        1,
		RepoID:         crypto.RepoID(abs),
		Mode:           ModeEnforce,
		AllowedRemotes: []string{"origin"},
		ProtectedGlobs: []string{
			"deadbolt.json",
			".deadbolt/**",
			".git/hooks/**",
			".git/config",
			".claude/settings.json",
			".claude/settings.local.json",
		},
		SealGlobs: []string{
			"deadbolt.json",
			".github/workflows/*.yml",
			".github/workflows/*.yaml",
			".git/hooks/*",
			".claude/settings.json",
			"package.json",
			"package-lock.json",
			"pnpm-lock.yaml",
			"yarn.lock",
			"go.mod",
			"go.sum",
			"Cargo.lock",
			"uv.lock",
			"CODEOWNERS",
			".github/CODEOWNERS",
		},
		IgnoreDirs: []string{
			".git",
			".deadbolt",
			"node_modules",
			"dist",
			"build",
			".next",
			"target",
			"__pycache__",
			".venv",
			"playwright-report",
			"test-results",
		},
		MaxBlobBytes:       10 * 1024 * 1024,
		DisabledRules:      []string{},
		AutoSnapshotOnDeny: false,
	}
}

// Load reads a Policy from path, falling back to Default(repoRoot) if path does not exist.
func Load(path, repoRoot string) (Policy, error) {
	def := Default(repoRoot)
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return def, nil
		}
		return Policy{}, fmt.Errorf("read policy %s: %w", path, err)
	}

	pol := def
	if err := json.Unmarshal(raw, &pol); err != nil {
		return Policy{}, fmt.Errorf("parse policy %s: %w", path, err)
	}
	if pol.Version == 0 {
		pol.Version = 1
	}
	if pol.RepoID == "" {
		pol.RepoID = def.RepoID
	}
	if pol.Mode != ModeEnforce && pol.Mode != ModeAudit {
		return Policy{}, fmt.Errorf("invalid policy mode %q (expected %q or %q)", pol.Mode, ModeEnforce, ModeAudit)
	}
	if pol.MaxBlobBytes <= 0 {
		pol.MaxBlobBytes = def.MaxBlobBytes
	}
	if pol.ProtectedGlobs == nil {
		pol.ProtectedGlobs = def.ProtectedGlobs
	}
	if pol.SealGlobs == nil {
		pol.SealGlobs = def.SealGlobs
	}
	if pol.IgnoreDirs == nil {
		pol.IgnoreDirs = def.IgnoreDirs
	}
	if pol.AllowedRemotes == nil {
		pol.AllowedRemotes = def.AllowedRemotes
	}
	if pol.DisabledRules == nil {
		pol.DisabledRules = []string{}
	}
	return pol, nil
}

// Save atomically writes a pretty-printed Policy JSON file.
func Save(path string, pol Policy) error {
	if pol.Mode != ModeEnforce && pol.Mode != ModeAudit {
		return fmt.Errorf("invalid policy mode %q", pol.Mode)
	}
	data, err := json.MarshalIndent(pol, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal policy: %w", err)
	}
	data = append(data, '\n')
	return crypto.WriteFileAtomic(path, data, 0o644)
}

// IsRuleDisabled checks whether a rule ID is suppressed in the policy.
func (p Policy) IsRuleDisabled(id string) bool {
	for _, d := range p.DisabledRules {
		if d == id {
			return true
		}
	}
	return false
}

// ResolveHome returns $DEADBOLT_HOME if set, else ~/.deadbolt.
func ResolveHome() (string, error) {
	if env := os.Getenv("DEADBOLT_HOME"); env != "" {
		return filepath.Abs(env)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve user home: %w", err)
	}
	return filepath.Join(home, ".deadbolt"), nil
}

// VaultDir returns the detached vault directory for a repository ID.
func VaultDir(home, repoID string) string {
	return filepath.Join(home, "vault", repoID)
}
