package hooks

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/vikramwish/deadbolt/internal/crypto"
)

const (
	managedBegin = "# >>> deadbolt managed hook >>>"
	managedEnd   = "# <<< deadbolt managed hook <<<"
)

// InstallResult summarizes planned or applied hook installations.
type InstallResult struct {
	DryRun        bool     `json:"dry_run"`
	SettingsPath  string   `json:"settings_path,omitempty"`
	BackupPath    string   `json:"backup_path,omitempty"`
	GitHooks      []string `json:"git_hooks,omitempty"`
	PreviewConfig string   `json:"preview_config"`
}

// BuildAgentSettingsSnippet returns the JSON hook configuration block for PreToolUse-compatible agents.
func BuildAgentSettingsSnippet(binaryPath string) map[string]any {
	if binaryPath == "" {
		binaryPath = "deadbolt"
	}
	cmd := fmt.Sprintf("%s hook agent", shellQuote(binaryPath))
	return map[string]any{
		"PreToolUse": []any{
			map[string]any{
				"matcher": "Bash|Edit|Write|MultiEdit|Shell|RunCommand|WriteFile|Replace",
				"hooks": []any{
					map[string]any{
						"type":    "command",
						"command": cmd,
					},
				},
			},
		},
	}
}

// InstallAgentSettings merges Deadbolt's PreToolUse hook into settingsPath without clobbering
// existing hooks. When dryRun is false and the file exists, a timestamped .bak copy is saved first.
func InstallAgentSettings(settingsPath, binaryPath string, dryRun bool) (InstallResult, error) {
	snippet := BuildAgentSettingsSnippet(binaryPath)
	merged := map[string]any{}

	raw, err := os.ReadFile(settingsPath)
	existed := err == nil
	if err != nil && !os.IsNotExist(err) {
		return InstallResult{}, fmt.Errorf("read settings %s: %w", settingsPath, err)
	}
	if existed && strings.TrimSpace(string(raw)) != "" {
		if err := json.Unmarshal(raw, &merged); err != nil {
			return InstallResult{}, fmt.Errorf("parse existing settings %s: %w", settingsPath, err)
		}
	}

	hooksObj, _ := merged["hooks"].(map[string]any)
	if hooksObj == nil {
		hooksObj = map[string]any{}
	}
	preList, _ := hooksObj["PreToolUse"].([]any)

	// Avoid duplicating our own hook entry on re-install.
	alreadyPresent := false
	for _, item := range preList {
		b, _ := json.Marshal(item)
		if strings.Contains(string(b), "deadbolt hook") {
			alreadyPresent = true
			break
		}
	}
	if !alreadyPresent {
		additions := snippet["PreToolUse"].([]any)
		preList = append(preList, additions...)
	}
	hooksObj["PreToolUse"] = preList
	merged["hooks"] = hooksObj

	out, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		return InstallResult{}, err
	}
	out = append(out, '\n')

	res := InstallResult{
		DryRun:        dryRun,
		SettingsPath:  settingsPath,
		PreviewConfig: string(out),
	}
	if dryRun {
		return res, nil
	}
	if existed {
		bak := fmt.Sprintf("%s.%s.bak", settingsPath, time.Now().UTC().Format("20060102-150405"))
		if err := crypto.WriteFileAtomic(bak, raw, 0o600); err != nil {
			return InstallResult{}, fmt.Errorf("backup settings: %w", err)
		}
		res.BackupPath = bak
	}
	if err := crypto.WriteFileAtomic(settingsPath, out, 0o600); err != nil {
		return InstallResult{}, fmt.Errorf("write settings: %w", err)
	}
	return res, nil
}

// InstallGitHooks installs managed pre-commit and pre-push hooks in the repository's
// resolved git hooks directory (including linked worktrees), preserving existing hook
// content by appending/updating only our fenced block.
func InstallGitHooks(repoRoot, binaryPath string, dryRun bool) ([]string, error) {
	if binaryPath == "" {
		binaryPath = "deadbolt"
	}
	if _, err := os.Stat(filepath.Join(repoRoot, ".git")); err != nil {
		return nil, fmt.Errorf("not a git repository: %s", repoRoot)
	}
	hooksDir := resolveHooksDir(repoRoot)

	specs := map[string]string{
		"pre-commit": fmt.Sprintf("%s\n%s check --staged || exit 2\n%s\n", managedBegin, shellQuote(binaryPath), managedEnd),
		"pre-push":   fmt.Sprintf("%s\n%s verify || exit 2\n%s remote-check --remote \"${1:-origin}\" || exit 2\n%s\n", managedBegin, shellQuote(binaryPath), shellQuote(binaryPath), managedEnd),
	}

	written := make([]string, 0, len(specs))
	for name, block := range specs {
		p := filepath.Join(hooksDir, name)
		existing := ""
		if b, err := os.ReadFile(p); err == nil {
			existing = string(b)
		} else if !os.IsNotExist(err) {
			return nil, err
		}

		next := mergeManagedBlock(existing, block)
		written = append(written, p)
		if dryRun {
			continue
		}
		if err := os.MkdirAll(hooksDir, 0o755); err != nil {
			return nil, err
		}
		if err := crypto.WriteFileAtomic(p, []byte(next), 0o755); err != nil {
			return nil, fmt.Errorf("write git hook %s: %w", name, err)
		}
	}
	return written, nil
}

func mergeManagedBlock(existing, block string) string {
	if existing == "" {
		return "#!/bin/sh\nset -e\n\n" + block
	}
	start := strings.Index(existing, managedBegin)
	end := strings.Index(existing, managedEnd)
	if start >= 0 && end > start {
		after := end + len(managedEnd)
		if after < len(existing) && existing[after] == '\n' {
			after++
		}
		return existing[:start] + block + existing[after:]
	}
	if !strings.HasSuffix(existing, "\n") {
		existing += "\n"
	}
	return existing + "\n" + block
}

func shellQuote(s string) string {
	if !strings.ContainsAny(s, " \t'\"\\$&;|<>()[]*?`") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func resolveHooksDir(repoRoot string) string {
	cmd := exec.Command("git", "rev-parse", "--git-path", "hooks")
	cmd.Dir = repoRoot
	out, err := cmd.Output()
	if err == nil {
		p := strings.TrimSpace(string(out))
		if p != "" {
			if filepath.IsAbs(p) {
				return p
			}
			return filepath.Join(repoRoot, p)
		}
	}
	return filepath.Join(repoRoot, ".git", "hooks")
}
