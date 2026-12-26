package hooks_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/hooks"
	"github.com/vikramwish/deadbolt/internal/policy"
)

func TestEvaluatePayloadBashAndEdit(t *testing.T) {
	eng := policy.New(config.Default("/repo"))

	bashPayload := []byte(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git reset --hard HEAD~2"}}`)
	out, err := hooks.EvaluatePayload(eng, "/repo", bashPayload)
	if err != nil {
		t.Fatalf("EvaluatePayload failed: %v", err)
	}
	if out.Response.HookSpecificOutput.HookEventName != "PreToolUse" {
		t.Fatalf("expected PreToolUse, got %q", out.Response.HookSpecificOutput.HookEventName)
	}
	if out.Response.HookSpecificOutput.PermissionDecision != "deny" {
		t.Fatalf("expected deny, got %+v", out.Response)
	}
	if !strings.Contains(out.Response.HookSpecificOutput.PermissionDecisionReason, "git.reset-hard") {
		t.Fatalf("expected rule id in reason, got %q", out.Response.HookSpecificOutput.PermissionDecisionReason)
	}

	safePayload := []byte(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"}}`)
	safeOut, err := hooks.EvaluatePayload(eng, "/repo", safePayload)
	if err != nil {
		t.Fatal(err)
	}
	if safeOut.Response.HookSpecificOutput.PermissionDecision != "allow" {
		t.Fatalf("expected allow, got %+v", safeOut.Response)
	}

	editPayload := []byte(`{"hook_event_name":"PreToolUse","tool_name":"Edit","tool_input":{"file_path":"/repo/.github/workflows/ci.yml","old_string":"run: go test","new_string":"run: go test\ncontinue-on-error: true"}}`)
	editOut, err := hooks.EvaluatePayload(eng, "/repo", editPayload)
	if err != nil {
		t.Fatal(err)
	}
	if editOut.Response.HookSpecificOutput.PermissionDecision != "deny" {
		t.Fatalf("expected CI weakening edit denied, got %+v", editOut.Response)
	}
}

func TestInstallAgentSettingsDryRunAndIdempotentMerge(t *testing.T) {
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "settings.json")
	orig := `{"existingKey":"keep","hooks":{"PostToolUse":[{"matcher":"Edit","hooks":[]}]}}` + "\n"
	if err := os.WriteFile(settingsPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	dry, err := hooks.InstallAgentSettings(settingsPath, "/usr/local/bin/deadbolt", true)
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if !strings.Contains(dry.PreviewConfig, "deadbolt hook agent") {
		t.Fatalf("expected preview to include hook command, got %s", dry.PreviewConfig)
	}
	afterDry, _ := os.ReadFile(settingsPath)
	if string(afterDry) != orig {
		t.Fatal("dry-run must not modify existing settings file")
	}

	res1, err := hooks.InstallAgentSettings(settingsPath, "/usr/local/bin/deadbolt", false)
	if err != nil {
		t.Fatalf("install failed: %v", err)
	}
	if res1.BackupPath == "" {
		t.Fatal("expected backup file to be created")
	}
	merged, _ := os.ReadFile(settingsPath)
	if !strings.Contains(string(merged), `"existingKey": "keep"`) || !strings.Contains(string(merged), "PostToolUse") {
		t.Fatalf("existing settings were lost: %s", merged)
	}

	// Re-running must be idempotent.
	if _, err := hooks.InstallAgentSettings(settingsPath, "/usr/local/bin/deadbolt", false); err != nil {
		t.Fatal(err)
	}
	merged2, _ := os.ReadFile(settingsPath)
	if strings.Count(string(merged2), "deadbolt hook agent") != 1 {
		t.Fatalf("expected idempotent single hook entry, got: %s", merged2)
	}
}

func TestInstallGitHooksChainsExistingHook(t *testing.T) {
	repo := t.TempDir()
	hooksDir := filepath.Join(repo, ".git", "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	preCommit := filepath.Join(hooksDir, "pre-commit")
	if err := os.WriteFile(preCommit, []byte("#!/bin/sh\necho user-hook\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	if _, err := hooks.InstallGitHooks(repo, "deadbolt", false); err != nil {
		t.Fatalf("InstallGitHooks failed: %v", err)
	}
	content, err := os.ReadFile(preCommit)
	if err != nil {
		t.Fatal(err)
	}
	s := string(content)
	if !strings.Contains(s, "echo user-hook") || !strings.Contains(s, "deadbolt check --staged") {
		t.Fatalf("expected existing hook preserved alongside deadbolt block, got:\n%s", s)
	}
}
