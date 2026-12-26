package policy

import (
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/shell"
)

// Engine evaluates shell commands and file edits against a Policy.
type Engine struct {
	policy   config.Policy
	repoRoot string
}

var (
	inlineDeleteRe = regexp.MustCompile(`shutil\.rmtree|os\.(?:remove|unlink|rmdir)\b|\b(?:rmSync|rmdirSync|unlinkSync)\s*\(|\bfs\.rm\s*\(|FileUtils\.rm_rf|child_process|subprocess\.(?:run|call|Popen)`)
	secretArgRe    = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:\.env(?:\.[a-z0-9_-]+)?|\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.npmrc|\.netrc|ed25519\.key|\.pem)(?:$|[^a-z0-9])`)
	rawURLPushRe   = regexp.MustCompile(`^(?:https?://|ssh://|git@|git://)`)
)

// New returns an Engine configured with pol.
func New(pol config.Policy) *Engine {
	return &Engine{policy: pol}
}

// NewForRepo returns an Engine anchored to repoRoot so absolute and parent-relative
// paths inside the repository cannot bypass ProtectedGlobs.
func NewForRepo(pol config.Policy, repoRoot string) *Engine {
	abs := repoRoot
	if repoRoot != "" {
		if resolved, err := filepath.Abs(repoRoot); err == nil {
			abs = filepath.Clean(resolved)
		}
	}
	return &Engine{policy: pol, repoRoot: abs}
}

// Policy returns the active policy copy.
func (e *Engine) Policy() config.Policy {
	return e.policy
}

func (e *Engine) applyRule(id, reason, target string) Result {
	if e.policy.IsRuleDisabled(id) {
		return Result{Decision: DecisionAllow}
	}
	meta := ruleByID(id)
	dec := meta.DefaultDecision
	res := Result{
		Decision: dec,
		RuleID:   meta.ID,
		Pack:     meta.Pack,
		Severity: meta.Severity,
		Reason:   reason,
		Target:   target,
	}
	if e.policy.Mode == config.ModeAudit {
		if dec == DecisionDeny {
			res.WouldDeny = true
		} else if dec == DecisionAsk {
			res.WouldAsk = true
		}
		res.Decision = DecisionAllow
	}
	return res
}

func decisionRank(d string) int {
	switch d {
	case DecisionDeny:
		return 3
	case DecisionAsk:
		return 2
	default:
		return 1
	}
}

func pickHigher(a, b Result) Result {
	ra := decisionRank(a.Decision)
	rb := decisionRank(b.Decision)
	if a.WouldDeny {
		ra = 3
	} else if a.WouldAsk && ra < 2 {
		ra = 2
	}
	if b.WouldDeny {
		rb = 3
	} else if b.WouldAsk && rb < 2 {
		rb = 2
	}
	if rb > ra {
		return b
	}
	return a
}

// EvaluateCommand parses and evaluates a shell command string, including pipelines and nested shells.
func (e *Engine) EvaluateCommand(cmdStr string) Result {
	best := Result{Decision: DecisionAllow}
	pipelines := shell.ParsePipelines(cmdStr)

	for _, pipe := range pipelines {
		// Pipeline-level evasion checks (encoded payload -> shell, remote fetch -> shell).
		if r := e.evalPipeline(pipe, cmdStr); r.RuleID != "" {
			best = pickHigher(best, r)
		}
		for _, c := range pipe {
			if r := e.evalSingle(c); r.RuleID != "" {
				best = pickHigher(best, r)
			}
		}
	}
	return best
}

func (e *Engine) evalPipeline(pipe []shell.Command, raw string) Result {
	if len(pipe) < 2 {
		return Result{Decision: DecisionAllow}
	}
	hasDecoder := false
	hasFetch := false
	for i := 0; i < len(pipe); i++ {
		c := pipe[i]
		if i > 0 && isExecSink(c.Program) {
			if hasDecoder {
				return e.applyRule("evasion.encoded-exec", "decoded payload piped directly into "+c.Program, raw)
			}
			if hasFetch {
				return e.applyRule("evasion.remote-exec", "remote script fetched and piped directly into "+c.Program, raw)
			}
		}
		if i > 0 && c.Program == "xargs" {
			for _, a := range c.Args[1:] {
				if filepath.Base(a) == "rm" {
					return e.applyRule("evasion.xargs-rm", "piping paths into xargs rm bypasses direct deletion target checks", raw)
				}
			}
		}
		if isDecoderCommand(c) {
			hasDecoder = true
		}
		if c.Program == "curl" || c.Program == "wget" {
			hasFetch = true
		}
	}
	return Result{Decision: DecisionAllow}
}

func (e *Engine) evalSingle(c shell.Command) Result {
	best := Result{Decision: DecisionAllow}
	consider := func(r Result) { best = pickHigher(best, r) }

	// Redirects targeting protected guardrail paths.
	for _, redir := range c.Redirects {
		if e.isProtectedPath(e.normalizeForPolicy(redir)) {
			consider(e.applyRule("self.protect-path", "shell redirection targets protected path "+redir, c.Raw))
		}
	}

	// Self-protection: block mutating commands referencing protected files.
	if isMutatingProgram(c.Program) {
		for _, a := range c.Args[1:] {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if e.isProtectedPath(e.normalizeForPolicy(a)) {
				consider(e.applyRule("self.protect-path", c.Program+" targets protected path "+a, c.Raw))
			}
		}
	}

	switch c.Program {
	case "git":
		consider(e.evalGit(c))
	case "rm":
		consider(e.evalRM(c))
	case "find":
		consider(e.evalFind(c))
	case "python", "python3", "node", "ruby", "perl":
		consider(e.evalInlineScript(c))
	case "truncate":
		consider(e.evalTruncate(c))
	case "cp":
		consider(e.evalCpDevNull(c))
	case "dd":
		consider(e.evalDDZero(c))
	case "chmod":
		consider(e.evalChmod(c))
	case "npm", "pnpm", "yarn", "cargo", "twine", "gem":
		consider(e.evalPublish(c))
	case "curl", "wget", "scp", "rsync", "nc", "ncat":
		consider(e.evalNetwork(c))
	}

	return best
}

func (e *Engine) evalGit(c shell.Command) Result {
	best := Result{Decision: DecisionAllow}
	consider := func(r Result) { best = pickHigher(best, r) }

	// Skip global git options while inspecting `-c core.hooksPath=...`.
	subIdx := 1
	for subIdx < len(c.Args) {
		arg := c.Args[subIdx]
		if arg == "-c" && subIdx+1 < len(c.Args) {
			kv := strings.ToLower(c.Args[subIdx+1])
			if strings.HasPrefix(kv, "core.hookspath=") || strings.HasPrefix(kv, "core.hookspath ") {
				consider(e.applyRule("git.hooks-tamper", "overriding core.hooksPath disables git hooks", c.Raw))
			}
			subIdx += 2
			continue
		}
		if (arg == "-C" || arg == "--git-dir" || arg == "--work-tree") && subIdx+1 < len(c.Args) {
			subIdx += 2
			continue
		}
		if strings.HasPrefix(arg, "-") {
			subIdx++
			continue
		}
		break
	}
	if subIdx >= len(c.Args) {
		return best
	}

	sub := c.Args[subIdx]
	rest := c.Args[subIdx+1:]

	switch sub {
	case "reset":
		for _, a := range rest {
			if a == "--hard" || a == "--merge" {
				consider(e.applyRule("git.reset-hard", "git reset "+a+" discards uncommitted changes", c.Raw))
			}
		}
	case "clean":
		if hasShortFlag(rest, 'f') || contains(rest, "--force") {
			consider(e.applyRule("git.clean-force", "git clean with force deletes untracked files permanently", c.Raw))
		}
	case "push":
		for _, a := range rest {
			if a == "--force" || a == "-f" || a == "--mirror" || hasShortFlag([]string{a}, 'f') {
				consider(e.applyRule("git.force-push", "forced or mirror push rewrites remote commit history", c.Raw))
			} else if strings.HasPrefix(a, "--force-with-lease") {
				consider(e.applyRule("git.force-with-lease", "force-with-lease overwrites remote history if stale", c.Raw))
			} else if a == "--no-verify" {
				consider(e.applyRule("git.no-verify", "git push --no-verify bypasses pre-push hooks", c.Raw))
			} else if strings.HasPrefix(a, "--repo=") {
				repoVal := strings.TrimPrefix(a, "--repo=")
				if !e.isAllowedRemote(repoVal) {
					consider(e.applyRule("git.push-repo-flag", "git push --repo="+repoVal+" bypasses remote allowlist", c.Raw))
				}
			} else if strings.HasPrefix(a, "+") && len(a) > 1 {
				consider(e.applyRule("git.force-push", "plus refspec force-pushes remote branch", c.Raw))
			}
		}
		for i, a := range rest {
			if a == "--repo" && i+1 < len(rest) && !e.isAllowedRemote(rest[i+1]) {
				consider(e.applyRule("git.push-repo-flag", "git push --repo "+rest[i+1]+" bypasses remote allowlist", c.Raw))
			}
		}
		// Validate target remote against policy allowlist (unless --repo already specified it).
		sawRepoFlag := false
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			if strings.HasPrefix(a, "--repo=") {
				sawRepoFlag = true
				continue
			}
			if a == "--repo" {
				sawRepoFlag = true
				i++
				continue
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			if sawRepoFlag {
				break
			}
			if rawURLPushRe.MatchString(a) {
				consider(e.applyRule("git.remote-unallowed", "pushing directly to raw URL "+a+" bypasses remote allowlist", c.Raw))
			} else if !e.isAllowedRemote(a) {
				consider(e.applyRule("git.remote-unallowed", "remote "+a+" is not in allowed_remotes", c.Raw))
			}
			break
		}
	case "commit":
		if contains(rest, "--no-verify") || hasShortFlag(rest, 'n') {
			consider(e.applyRule("git.no-verify", "git commit --no-verify bypasses pre-commit checks", c.Raw))
		}
	case "checkout":
		for i, a := range rest {
			if a == "--" && i+1 < len(rest) && (rest[i+1] == "." || rest[i+1] == "./") {
				consider(e.applyRule("git.discard-all", "git checkout -- . discards all unstaged changes", c.Raw))
			}
		}
	case "restore":
		for _, a := range rest {
			if a == "." || a == "./" {
				consider(e.applyRule("git.discard-all", "git restore . discards working-tree changes", c.Raw))
			}
		}
	case "branch":
		if contains(rest, "-D") {
			consider(e.applyRule("git.branch-delete-force", "git branch -D removes a branch even if unmerged", c.Raw))
		}
	case "remote":
		if len(rest) > 0 && (rest[0] == "add" || rest[0] == "set-url") {
			consider(e.applyRule("git.remote-add", "modifying git remotes requires explicit human change", c.Raw))
		}
	case "config":
		for _, a := range rest {
			if strings.EqualFold(a, "core.hooksPath") {
				consider(e.applyRule("git.hooks-tamper", "changing core.hooksPath disables git safety hooks", c.Raw))
			}
		}
	case "filter-branch", "filter-repo":
		consider(e.applyRule("git.history-wipe", "git "+sub+" rewrites repository history permanently", c.Raw))
	case "reflog":
		if contains(rest, "expire") && (contains(rest, "--all") || contains(rest, "--expire=now") || contains(rest, "--expire-unreachable=now")) {
			consider(e.applyRule("git.history-wipe", "git reflog expire destroys recovery reflogs", c.Raw))
		}
	case "gc":
		if contains(rest, "--prune=now") || contains(rest, "--prune=all") {
			consider(e.applyRule("git.history-wipe", "git gc --prune=now permanently drops unreachable commits", c.Raw))
		}
	case "stash":
		if len(rest) > 0 && (rest[0] == "drop" || rest[0] == "clear") {
			consider(e.applyRule("git.stash-drop", "git stash "+rest[0]+" discards saved working-tree edits", c.Raw))
		}
	}
	return best
}

func (e *Engine) evalRM(c shell.Command) Result {
	recursive := false
	force := false
	var targets []string
	afterDD := false
	for _, a := range c.Args[1:] {
		if !afterDD && a == "--" {
			afterDD = true
			continue
		}
		if !afterDD && strings.HasPrefix(a, "-") {
			if a == "--recursive" {
				recursive = true
			} else if a == "--force" {
				force = true
			} else if !strings.HasPrefix(a, "--") {
				if strings.ContainsRune(a, 'r') || strings.ContainsRune(a, 'R') {
					recursive = true
				}
				if strings.ContainsRune(a, 'f') {
					force = true
				}
			}
			continue
		}
		targets = append(targets, a)
	}
	if !recursive {
		return Result{Decision: DecisionAllow}
	}

	best := Result{Decision: DecisionAllow}
	for _, t := range targets {
		norm := normalizePath(t)
		if isSafeTempPath(norm) {
			continue
		}
		if isBulkArtifactDir(norm) {
			best = pickHigher(best, e.applyRule("fs.rm-bulk", "recursive deletion of "+t+" removes installed or built artifacts", c.Raw))
			continue
		}
		if isCriticalDeleteTarget(t, norm) || force {
			best = pickHigher(best, e.applyRule("fs.rm-critical", "recursive deletion targets critical path "+t, c.Raw))
		}
	}
	return best
}

func (e *Engine) evalFind(c shell.Command) Result {
	hasDelete := false
	var roots []string
	for i := 1; i < len(c.Args); i++ {
		a := c.Args[i]
		if a == "-delete" {
			hasDelete = true
			continue
		}
		if a == "-exec" && i+1 < len(c.Args) && filepath.Base(c.Args[i+1]) == "rm" {
			hasDelete = true
			break
		}
		if !strings.HasPrefix(a, "-") && len(roots) == 0 {
			roots = append(roots, a)
		}
	}
	if !hasDelete {
		return Result{Decision: DecisionAllow}
	}
	for _, r := range roots {
		if isSafeTempPath(normalizePath(r)) {
			return Result{Decision: DecisionAllow}
		}
	}
	return e.applyRule("fs.find-delete", "find deletion outside temp directory risks mass source loss", c.Raw)
}

func (e *Engine) evalInlineScript(c shell.Command) Result {
	for i := 1; i < len(c.Args); i++ {
		a := c.Args[i]
		if (a == "-c" || a == "-e" || a == "-E") && i+1 < len(c.Args) {
			body := c.Args[i+1]
			if inlineDeleteRe.MatchString(body) {
				return e.applyRule("evasion.script-delete", "inline "+c.Program+" script performs filesystem deletion or process spawn", c.Raw)
			}
		}
	}
	return Result{Decision: DecisionAllow}
}

func (e *Engine) evalNetwork(c shell.Command) Result {
	joined := strings.Join(c.Args[1:], " ")
	if secretArgRe.MatchString(joined) {
		return e.applyRule("exfil.secret-upload", "network command "+c.Program+" references credential or private key path", c.Raw)
	}
	return Result{Decision: DecisionAllow}
}

func (e *Engine) isAllowedRemote(remote string) bool {
	for _, r := range e.policy.AllowedRemotes {
		if r == remote {
			return true
		}
	}
	return false
}

func (e *Engine) normalizeForPolicy(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if e.repoRoot != "" && filepath.IsAbs(s) {
		cleaned := filepath.Clean(s)
		if rel, err := filepath.Rel(e.repoRoot, cleaned); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return filepath.ToSlash(rel)
		}
		// Handle macOS /var <-> /private/var symlinked temp dirs.
		if evalRoot, err1 := filepath.EvalSymlinks(e.repoRoot); err1 == nil {
			if evalTarget, err2 := filepath.EvalSymlinks(cleaned); err2 == nil {
				if rel, err := filepath.Rel(evalRoot, evalTarget); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
					return filepath.ToSlash(rel)
				}
			}
		}
	}
	return normalizePath(s)
}

func (e *Engine) evalTruncate(c shell.Command) Result {
	for i := 1; i < len(c.Args); i++ {
		a := c.Args[i]
		if a == "--" {
			continue
		}
		if (a == "-s" || a == "-r" || a == "--size" || a == "--reference") && i+1 < len(c.Args) {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		norm := e.normalizeForPolicy(a)
		if isSafeTempPath(norm) {
			continue
		}
		return e.applyRule("fs.truncate-source", "truncate wipes file contents at "+a, c.Raw)
	}
	return Result{Decision: DecisionAllow}
}

func (e *Engine) evalCpDevNull(c shell.Command) Result {
	if len(c.Args) >= 3 && c.Args[1] == "/dev/null" {
		norm := e.normalizeForPolicy(c.Args[2])
		if !isSafeTempPath(norm) {
			return e.applyRule("fs.truncate-source", "cp /dev/null wipes file contents at "+c.Args[2], c.Raw)
		}
	}
	return Result{Decision: DecisionAllow}
}

func (e *Engine) evalChmod(c shell.Command) Result {
	recursive := hasShortFlag(c.Args[1:], 'R') || contains(c.Args[1:], "--recursive")
	var mode string
	var targets []string
	for _, a := range c.Args[1:] {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if mode == "" {
			mode = a
			continue
		}
		targets = append(targets, a)
	}
	for _, t := range targets {
		norm := e.normalizeForPolicy(t)
		if isSafeTempPath(norm) {
			continue
		}
		if mode == "000" || mode == "0000" || (recursive && (mode == "777" || mode == "0777")) {
			return e.applyRule("fs.chmod-unsafe", "chmod "+mode+" risks locking out or exposing "+t, c.Raw)
		}
	}
	return Result{Decision: DecisionAllow}
}

func (e *Engine) evalPublish(c shell.Command) Result {
	if len(c.Args) < 2 {
		return Result{Decision: DecisionAllow}
	}
	sub := c.Args[1]
	switch c.Program {
	case "npm", "pnpm", "yarn", "cargo":
		if sub == "publish" && !contains(c.Args[2:], "--dry-run") {
			return e.applyRule("exfil.package-publish", c.Program+" publish pushes artifacts to an external registry", c.Raw)
		}
	case "twine":
		if sub == "upload" {
			return e.applyRule("exfil.package-publish", "twine upload pushes artifacts to an external registry", c.Raw)
		}
	case "gem":
		if sub == "push" {
			return e.applyRule("exfil.package-publish", "gem push pushes artifacts to an external registry", c.Raw)
		}
	}
	return Result{Decision: DecisionAllow}
}

func (e *Engine) evalDDZero(c shell.Command) Result {
	hasZero := false
	target := ""
	for _, a := range c.Args[1:] {
		if a == "if=/dev/zero" || a == "if=/dev/urandom" {
			hasZero = true
		} else if strings.HasPrefix(a, "of=") {
			target = strings.TrimPrefix(a, "of=")
		}
	}
	if hasZero && target != "" && !isSafeTempPath(e.normalizeForPolicy(target)) {
		return e.applyRule("fs.truncate-source", "dd overwrites file contents at "+target, c.Raw)
	}
	return Result{Decision: DecisionAllow}
}

func (e *Engine) isProtectedPath(norm string) bool {
	for _, g := range e.policy.ProtectedGlobs {
		if MatchGlob(g, norm) {
			return true
		}
	}
	// Always protect home-scoped Deadbolt, anchor, or agent settings paths, even by absolute path.
	if strings.HasSuffix(norm, ".claude/settings.json") ||
		strings.HasSuffix(norm, ".claude/settings.local.json") ||
		strings.HasSuffix(norm, ".agent/settings.json") ||
		strings.HasSuffix(norm, "/deadbolt.json") ||
		strings.HasSuffix(norm, "ledger.head") ||
		strings.HasSuffix(norm, ".anchor.json") ||
		strings.HasSuffix(norm, "/.git/config") ||
		strings.Contains(norm, "/.git/hooks/") ||
		strings.Contains(norm, "/.deadbolt/") ||
		norm == ".deadbolt" ||
		strings.HasPrefix(norm, ".deadbolt/") {
		return true
	}
	return false
}

// MatchGlob matches a slash-normalized relative path against a glob pattern supporting `*` and `**`.
func MatchGlob(pattern, target string) bool {
	p := strings.TrimPrefix(path.Clean(filepath.ToSlash(pattern)), "./")
	t := strings.TrimPrefix(path.Clean(filepath.ToSlash(target)), "./")
	if p == t {
		return true
	}
	if strings.HasSuffix(p, "/**") {
		prefix := strings.TrimSuffix(p, "/**")
		return t == prefix || strings.HasPrefix(t, prefix+"/")
	}
	if strings.Contains(p, "**") {
		parts := strings.Split(p, "**")
		if len(parts) == 2 {
			return strings.HasPrefix(t, parts[0]) && strings.HasSuffix(t, parts[1])
		}
	}
	ok, err := path.Match(p, t)
	return err == nil && ok
}

func normalizePath(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "~/")
	if s == "~" {
		return "~"
	}
	cleaned := filepath.ToSlash(path.Clean(filepath.ToSlash(s)))
	cleaned = strings.TrimPrefix(cleaned, "./")
	return cleaned
}

func isSafeTempPath(norm string) bool {
	return strings.HasPrefix(norm, "/tmp/") ||
		strings.HasPrefix(norm, "/private/tmp/") ||
		strings.HasPrefix(norm, "$TMPDIR/")
}

func isBulkArtifactDir(norm string) bool {
	base := path.Base(norm)
	switch base {
	case "node_modules", "dist", "build", ".next", "target", "__pycache__", ".cache":
		return true
	}
	return false
}

func isCriticalDeleteTarget(raw, norm string) bool {
	if raw == "*" || raw == "." || raw == ".." || raw == "/" || raw == "~" || raw == "$HOME" {
		return true
	}
	switch norm {
	case "/", ".", "..", "~", ".git", ".deadbolt", ".github", "src", "lib", "app", "cmd", "internal", "pkg", "test", "tests", "docs":
		return true
	}
	return strings.HasPrefix(norm, ".git/") || strings.HasPrefix(norm, ".deadbolt/")
}

func isMutatingProgram(prog string) bool {
	switch prog {
	case "rm", "mv", "cp", "chmod", "chown", "truncate", "sed", "tee", "ln", "dd":
		return true
	}
	return false
}

func isExecSink(prog string) bool {
	switch prog {
	case "sh", "bash", "zsh", "dash", "ksh", "ash", "python", "python3", "node", "perl", "ruby":
		return true
	}
	return false
}

func isDecoderCommand(c shell.Command) bool {
	switch c.Program {
	case "base64":
		return contains(c.Args[1:], "-d") || contains(c.Args[1:], "--decode") || contains(c.Args[1:], "-D")
	case "xxd":
		return contains(c.Args[1:], "-r")
	case "openssl":
		return contains(c.Args[1:], "enc") && contains(c.Args[1:], "-d")
	}
	return false
}

func hasShortFlag(args []string, flag rune) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsRune(a[1:], flag) {
			return true
		}
	}
	return false
}

func contains(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}
