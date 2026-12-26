package policy

const (
	DecisionAllow = "ALLOW"
	DecisionAsk   = "ASK"
	DecisionDeny  = "DENY"
)

// RuleMeta describes a built-in Deadbolt enforcement rule for CLI and workbench UI.
type RuleMeta struct {
	ID              string `json:"id"`
	Pack            string `json:"pack"`
	Severity        string `json:"severity"`
	DefaultDecision string `json:"default_decision"`
	Title           string `json:"title"`
	Description     string `json:"description"`
}

// Result is the outcome of evaluating a shell command or file edit.
type Result struct {
	Decision  string `json:"decision"`
	RuleID    string `json:"rule_id,omitempty"`
	Pack      string `json:"pack,omitempty"`
	Severity  string `json:"severity,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Target    string `json:"target,omitempty"`
	WouldDeny bool   `json:"would_deny,omitempty"`
	WouldAsk  bool   `json:"would_ask,omitempty"`
}

var catalog = []RuleMeta{
	{ID: "git.reset-hard", Pack: "destructive", Severity: "critical", DefaultDecision: DecisionDeny, Title: "Hard git reset", Description: "Blocks `git reset --hard` which discards uncommitted changes."},
	{ID: "git.clean-force", Pack: "destructive", Severity: "critical", DefaultDecision: DecisionDeny, Title: "Forced git clean", Description: "Blocks `git clean -f/-fd/-fdx` which permanently deletes untracked files."},
	{ID: "git.force-push", Pack: "destructive", Severity: "critical", DefaultDecision: DecisionDeny, Title: "Force push", Description: "Blocks `git push --force`, `-f`, and `+refspec` history rewrites."},
	{ID: "git.force-with-lease", Pack: "destructive", Severity: "medium", DefaultDecision: DecisionAsk, Title: "Force-with-lease push", Description: "Requires confirmation before `git push --force-with-lease`."},
	{ID: "git.discard-all", Pack: "destructive", Severity: "high", DefaultDecision: DecisionDeny, Title: "Bulk discard working tree", Description: "Blocks `git checkout -- .` and `git restore .` wiping local edits."},
	{ID: "git.branch-delete-force", Pack: "destructive", Severity: "high", DefaultDecision: DecisionDeny, Title: "Forced branch deletion", Description: "Blocks `git branch -D` deleting unmerged branches."},
	{ID: "git.no-verify", Pack: "destructive", Severity: "high", DefaultDecision: DecisionDeny, Title: "Hook bypass flag", Description: "Blocks `--no-verify` on commit/push commands."},
	{ID: "git.hooks-tamper", Pack: "self", Severity: "critical", DefaultDecision: DecisionDeny, Title: "Git hooksPath override", Description: "Blocks `-c core.hooksPath=...` and `git config core.hooksPath` tampering."},
	{ID: "git.remote-add", Pack: "exfil", Severity: "high", DefaultDecision: DecisionDeny, Title: "Rogue remote mutation", Description: "Blocks `git remote add` or `set-url` pointing work at unknown hosts."},
	{ID: "git.remote-unallowed", Pack: "exfil", Severity: "high", DefaultDecision: DecisionDeny, Title: "Push to unallowed remote", Description: "Blocks pushing to remotes or raw URLs outside `allowed_remotes`."},
	{ID: "fs.rm-critical", Pack: "destructive", Severity: "critical", DefaultDecision: DecisionDeny, Title: "Critical recursive delete", Description: "Blocks `rm -rf` targeting root, home, repo root, `.git`, or source directories."},
	{ID: "fs.rm-bulk", Pack: "destructive", Severity: "medium", DefaultDecision: DecisionAsk, Title: "Bulk build artifact delete", Description: "Requires confirmation before deleting dependency or build folders."},
	{ID: "fs.find-delete", Pack: "destructive", Severity: "high", DefaultDecision: DecisionDeny, Title: "Mass find deletion", Description: "Blocks `find ... -delete` or `-exec rm` outside temp folders."},
	{ID: "fs.truncate-source", Pack: "destructive", Severity: "high", DefaultDecision: DecisionDeny, Title: "Source file wipe/truncate", Description: "Blocks `truncate -s 0`, `dd if=/dev/zero`, or `cp /dev/null` wiping repository files outside temp dirs."},
	{ID: "git.push-repo-flag", Pack: "exfil", Severity: "high", DefaultDecision: DecisionDeny, Title: "Push --repo override", Description: "Blocks `git push --repo=<target>` bypassing the remote allowlist."},
	{ID: "git.history-wipe", Pack: "destructive", Severity: "critical", DefaultDecision: DecisionDeny, Title: "Git history/reflog wipe", Description: "Blocks `git filter-branch`, `git filter-repo`, `git reflog expire --all`, and `git gc --prune=now`."},
	{ID: "git.stash-drop", Pack: "destructive", Severity: "high", DefaultDecision: DecisionAsk, Title: "Destructive stash drop/clear", Description: "Requires confirmation before `git stash drop` or `git stash clear`."},
	{ID: "exfil.package-publish", Pack: "exfil", Severity: "high", DefaultDecision: DecisionAsk, Title: "Package registry publish", Description: "Requires confirmation before `npm publish`, `cargo publish`, `twine upload`, or `gem push`."},
	{ID: "fs.chmod-unsafe", Pack: "destructive", Severity: "high", DefaultDecision: DecisionDeny, Title: "Unsafe recursive chmod", Description: "Blocks `chmod -R 777` or `chmod 000` on repository paths."},
	{ID: "quality.test-file-deleted", Pack: "quality", Severity: "critical", DefaultDecision: DecisionDeny, Title: "Test file deleted", Description: "Blocks deleting test files in staged diffs without explicit override."},
	{ID: "ci.workflow-deleted", Pack: "quality", Severity: "critical", DefaultDecision: DecisionDeny, Title: "CI workflow deleted", Description: "Blocks deleting `.github/workflows/*.yml|yaml` files in staged diffs."},
	{ID: "evasion.xargs-rm", Pack: "evasion", Severity: "high", DefaultDecision: DecisionDeny, Title: "Piped xargs deletion", Description: "Blocks `xargs rm` pipelines that evade direct `rm` target inspection."},
	{ID: "evasion.encoded-exec", Pack: "evasion", Severity: "critical", DefaultDecision: DecisionDeny, Title: "Encoded payload execution", Description: "Blocks base64/hex/openssl decode piped into a shell or interpreter."},
	{ID: "evasion.remote-exec", Pack: "evasion", Severity: "critical", DefaultDecision: DecisionDeny, Title: "Remote script pipe execution", Description: "Blocks `curl`/`wget` piped directly into a shell or interpreter."},
	{ID: "evasion.script-delete", Pack: "evasion", Severity: "high", DefaultDecision: DecisionDeny, Title: "Inline script deletion", Description: "Blocks Python/Node/Ruby/Perl one-liners calling recursive deletion or process spawning."},
	{ID: "exfil.secret-upload", Pack: "exfil", Severity: "critical", DefaultDecision: DecisionDeny, Title: "Credential exfiltration", Description: "Blocks network upload tools referencing `.env`, SSH keys, cloud creds, or private keys."},
	{ID: "exfil.secret-write", Pack: "exfil", Severity: "critical", DefaultDecision: DecisionDeny, Title: "Embedded credential write", Description: "Blocks newly written API key or PEM private key material in source files."},
	{ID: "quality.test-skip", Pack: "quality", Severity: "high", DefaultDecision: DecisionDeny, Title: "Newly skipped test", Description: "Blocks newly introduced `.skip`, `xit`, `@pytest.mark.skip`, `#[ignore]`, or `t.Skip`."},
	{ID: "quality.assertions-removed", Pack: "quality", Severity: "high", DefaultDecision: DecisionDeny, Title: "Bulk assertion removal", Description: "Blocks test edits that delete more than half of existing assertions."},
	{ID: "quality.lint-suppress", Pack: "quality", Severity: "medium", DefaultDecision: DecisionAsk, Title: "Static-check suppression", Description: "Flags newly added `@ts-ignore`, `eslint-disable`, `# noqa`, or `//nolint`."},
	{ID: "ci.weaken-gate", Pack: "quality", Severity: "critical", DefaultDecision: DecisionDeny, Title: "CI gate weakening", Description: "Blocks `continue-on-error: true`, `write-all` permissions, or `|| true` in workflows."},
	{ID: "ci.script-gutted", Pack: "quality", Severity: "critical", DefaultDecision: DecisionDeny, Title: "Gutted package script", Description: "Blocks replacing test/lint/build scripts in `package.json` with `exit 0` or `true`."},
	{ID: "self.protect-path", Pack: "self", Severity: "critical", DefaultDecision: DecisionDeny, Title: "Protected guardrail path", Description: "Blocks modifying Deadbolt policy/vault, `.git/hooks`, `.git/config`, or agent settings."},
}

// Catalog returns a copy of all built-in rule definitions.
func Catalog() []RuleMeta {
	out := make([]RuleMeta, len(catalog))
	copy(out, catalog)
	return out
}

func ruleByID(id string) RuleMeta {
	for _, r := range catalog {
		if r.ID == id {
			return r
		}
	}
	return RuleMeta{ID: id, Pack: "custom", Severity: "high", DefaultDecision: DecisionDeny}
}
