package hooks

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/vikramwish/deadbolt/internal/policy"
)

// ToolEvent models the generic PreToolUse JSON payload emitted by CLI coding agents.
type ToolEvent struct {
	HookEventName string          `json:"hook_event_name"`
	ToolName      string          `json:"tool_name"`
	ToolInput     json.RawMessage `json:"tool_input"`
	Cwd           string          `json:"cwd"`
}

// HookResponse matches the standard PreToolUse stdout decision contract.
type HookResponse struct {
	HookSpecificOutput HookSpecificOutput `json:"hookSpecificOutput"`
}

// HookSpecificOutput carries the enforcement decision and explanation returned to the agent.
type HookSpecificOutput struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision"`
	PermissionDecisionReason string `json:"permissionDecisionReason,omitempty"`
}

// EvalOutcome pairs the policy result with human-readable target metadata for ledger logging.
type EvalOutcome struct {
	Tool     string
	Target   string
	Result   policy.Result
	Response HookResponse
}

// EvaluatePayload parses a PreToolUse JSON payload and evaluates it with eng.
func EvaluatePayload(eng *policy.Engine, repoRoot string, payload []byte) (EvalOutcome, error) {
	var ev ToolEvent
	if err := json.Unmarshal(payload, &ev); err != nil {
		return EvalOutcome{}, fmt.Errorf("parse hook payload: %w", err)
	}

	tool := strings.TrimSpace(ev.ToolName)
	var target string
	var res policy.Result

	switch tool {
	case "Bash", "Shell", "RunCommand":
		var in struct {
			Command string `json:"command"`
		}
		if err := json.Unmarshal(ev.ToolInput, &in); err != nil {
			return EvalOutcome{}, fmt.Errorf("parse %s input: %w", tool, err)
		}
		target = in.Command
		res = eng.EvaluateCommand(in.Command)

	case "Write", "WriteFile":
		var in struct {
			FilePath string `json:"file_path"`
			Content  string `json:"content"`
		}
		if err := json.Unmarshal(ev.ToolInput, &in); err != nil {
			return EvalOutcome{}, fmt.Errorf("parse %s input: %w", tool, err)
		}
		target = relPath(repoRoot, ev.Cwd, in.FilePath)
		old := readExisting(repoRoot, ev.Cwd, in.FilePath)
		res = eng.EvaluateEdit(target, old, in.Content)

	case "Edit", "Replace":
		var in struct {
			FilePath  string `json:"file_path"`
			OldString string `json:"old_string"`
			NewString string `json:"new_string"`
		}
		if err := json.Unmarshal(ev.ToolInput, &in); err != nil {
			return EvalOutcome{}, fmt.Errorf("parse %s input: %w", tool, err)
		}
		target = relPath(repoRoot, ev.Cwd, in.FilePath)
		res = eng.EvaluateEdit(target, in.OldString, in.NewString)

	case "MultiEdit":
		var in struct {
			FilePath string `json:"file_path"`
			Edits    []struct {
				OldString string `json:"old_string"`
				NewString string `json:"new_string"`
			} `json:"edits"`
		}
		if err := json.Unmarshal(ev.ToolInput, &in); err != nil {
			return EvalOutcome{}, fmt.Errorf("parse MultiEdit input: %w", err)
		}
		target = relPath(repoRoot, ev.Cwd, in.FilePath)
		var oldAll, newAll strings.Builder
		for _, ed := range in.Edits {
			oldAll.WriteString(ed.OldString)
			oldAll.WriteByte('\n')
			newAll.WriteString(ed.NewString)
			newAll.WriteByte('\n')
		}
		res = eng.EvaluateEdit(target, oldAll.String(), newAll.String())

	default:
		res = policy.Result{Decision: policy.DecisionAllow}
	}

	perm := "allow"
	reason := ""
	switch res.Decision {
	case policy.DecisionDeny:
		perm = "deny"
		reason = fmt.Sprintf("Deadbolt blocked [%s]: %s", res.RuleID, res.Reason)
	case policy.DecisionAsk:
		perm = "ask"
		reason = fmt.Sprintf("Deadbolt confirmation required [%s]: %s", res.RuleID, res.Reason)
	default:
		if res.WouldDeny {
			reason = fmt.Sprintf("Deadbolt audit (would deny) [%s]: %s", res.RuleID, res.Reason)
		}
	}

	return EvalOutcome{
		Tool:   tool,
		Target: target,
		Result: res,
		Response: HookResponse{
			HookSpecificOutput: HookSpecificOutput{
				HookEventName:            "PreToolUse",
				PermissionDecision:       perm,
				PermissionDecisionReason: reason,
			},
		},
	}, nil
}

func relPath(repoRoot, cwd, fp string) string {
	if fp == "" {
		return ""
	}
	target := fp
	if !filepath.IsAbs(target) && cwd != "" {
		target = filepath.Join(cwd, target)
	}
	target = filepath.Clean(target)
	base := repoRoot
	if base == "" {
		base = cwd
	}
	if base != "" && filepath.IsAbs(target) {
		if absBase, err := filepath.Abs(base); err == nil {
			base = absBase
		}
		if rel, err := filepath.Rel(base, target); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(target)
}

func readExisting(repoRoot, cwd, fp string) string {
	if fp == "" {
		return ""
	}
	target := fp
	if !filepath.IsAbs(fp) {
		base := cwd
		if base == "" {
			base = repoRoot
		}
		if base != "" {
			target = filepath.Join(base, fp)
		}
	}
	data, err := os.ReadFile(target)
	if err != nil {
		return ""
	}
	return string(data)
}
