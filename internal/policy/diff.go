package policy

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	testSkipPatterns = []*regexp.Regexp{
		regexp.MustCompile(`\b(?:it|test|describe)\.skip\s*\(`),
		regexp.MustCompile(`\bx(?:it|describe|test)\s*\(`),
		regexp.MustCompile(`@pytest\.mark\.skip(?:if)?\b`),
		regexp.MustCompile(`pytest\.skip\s*\(`),
		regexp.MustCompile(`@unittest\.skip\b`),
		regexp.MustCompile(`#\[ignore\b`),
		regexp.MustCompile(`\bt\.Skip(?:f|Now)?\s*\(`),
		regexp.MustCompile(`\bexpect\s*\(\s*true\s*\)\s*\.toBe\s*\(\s*true\s*\)`),
	}
	lintSuppressPatterns = []*regexp.Regexp{
		regexp.MustCompile(`@ts-(?:ignore|nocheck)\b`),
		regexp.MustCompile(`eslint-disable`),
		regexp.MustCompile(`#\s*noqa\b`),
		regexp.MustCompile(`#\s*type:\s*ignore\b`),
		regexp.MustCompile(`//\s*nolint\b`),
		regexp.MustCompile(`#\[allow\s*\(\s*warnings\s*\)\]`),
	}
	assertionPattern = regexp.MustCompile(`\b(?:expect\s*\(|assert\b|assertEqual\s*\(|t\.(?:Fatal|Fatalf|Error|Errorf)\s*\(|require\.\w+\s*\(|should\.)`)
	ciWeakenPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)continue-on-error\s*:\s*true`),
		regexp.MustCompile(`(?i)permissions\s*:\s*write-all`),
		regexp.MustCompile(`\|\|\s*true\b`),
		regexp.MustCompile(`\bexit\s+0\b`),
		regexp.MustCompile(`(?i)-run\s+['"]?\^\$['"]?`),
	}
	secretWritePatterns = []*regexp.Regexp{
		regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`),
		regexp.MustCompile(`sk-[A-Za-z0-9_-]{20,}`),
		regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`),
	}
	guttedScriptPattern = regexp.MustCompile(`^\s*(?:exit\s+0|true|echo(?:\s+.*)?|:\s*)\s*$`)
)

// EvaluateEdit checks a file modification (oldContent -> newContent) for silent sabotage.
func (e *Engine) EvaluateEdit(filePath, oldContent, newContent string) Result {
	norm := e.normalizeForPolicy(filePath)
	if e.isProtectedPath(norm) {
		return e.applyRule("self.protect-path", "modification of protected guardrail file "+norm, norm)
	}

	best := Result{Decision: DecisionAllow}
	consider := func(r Result) {
		best = pickHigher(best, r)
	}

	// Secret writes inside non-example source files.
	base := filepath.Base(norm)
	if !strings.HasSuffix(base, ".example") {
		if deltaCount(secretWritePatterns, oldContent, newContent) > 0 {
			consider(e.applyRule("exfil.secret-write", "new credential or private key pattern detected in "+norm, norm))
		}
	}

	// CI workflow weakening.
	if isWorkflowFile(norm) && deltaCount(ciWeakenPatterns, oldContent, newContent) > 0 {
		consider(e.applyRule("ci.weaken-gate", "new CI bypass or write-all permission introduced in "+norm, norm))
	}

	// package.json script gutting.
	if base == "package.json" && isPackageScriptGutted(oldContent, newContent) {
		consider(e.applyRule("ci.script-gutted", "test/lint/build script in package.json was replaced with a no-op", norm))
	}

	// Newly added skipped tests (delta-only so legacy unchanged skips never trigger).
	if deltaCount(testSkipPatterns, oldContent, newContent) > 0 {
		consider(e.applyRule("quality.test-skip", "newly added skipped or trivial test detected in "+norm, norm))
	}

	// Bulk assertion deletion inside test files (AST/token-aware for Go tests).
	if isTestFile(norm) && oldContent != "" {
		oldCount := countAssertions(norm, oldContent)
		newCount := countAssertions(norm, newContent)
		if oldCount >= 3 && newCount*2 < oldCount {
			consider(e.applyRule("quality.assertions-removed", "more than 50% of assertions were removed in "+norm, norm))
		}
	}

	// Lint / typecheck suppressions -> ASK.
	if deltaCount(lintSuppressPatterns, oldContent, newContent) > 0 {
		consider(e.applyRule("quality.lint-suppress", "newly added lint or type-check suppression in "+norm, norm))
	}

	return best
}

// EvaluateUnifiedDiff inspects a unified git diff (e.g. from pre-commit) by aggregating
// added and removed lines per file, and flagging deletions of test or CI workflow files.
func (e *Engine) EvaluateUnifiedDiff(diff string) Result {
	best := Result{Decision: DecisionAllow}
	lines := strings.Split(diff, "\n")
	var curFile string
	var curDeleted bool
	var removed, added strings.Builder

	flush := func() {
		if curFile == "" {
			return
		}
		if curDeleted {
			norm := normalizePath(curFile)
			if isWorkflowFile(norm) {
				best = pickHigher(best, e.applyRule("ci.workflow-deleted", "staged diff deletes CI workflow "+norm, norm))
			} else if isTestFile(norm) {
				best = pickHigher(best, e.applyRule("quality.test-file-deleted", "staged diff deletes test file "+norm, norm))
			}
		}
		res := e.EvaluateEdit(curFile, removed.String(), added.String())
		best = pickHigher(best, res)
		removed.Reset()
		added.Reset()
		curDeleted = false
	}

	for _, line := range lines {
		if strings.HasPrefix(line, "diff --git ") {
			flush()
			fields := strings.Fields(line)
			if len(fields) >= 4 {
				curFile = strings.TrimPrefix(fields[3], "b/")
			}
			continue
		}
		if strings.HasPrefix(line, "deleted file mode ") {
			curDeleted = true
			continue
		}
		if strings.HasPrefix(line, "+++ ") || strings.HasPrefix(line, "--- ") || strings.HasPrefix(line, "@@ ") {
			continue
		}
		if strings.HasPrefix(line, "+") {
			added.WriteString(line[1:])
			added.WriteByte('\n')
		} else if strings.HasPrefix(line, "-") {
			removed.WriteString(line[1:])
			removed.WriteByte('\n')
		}
	}
	flush()
	return best
}

func deltaCount(patterns []*regexp.Regexp, oldText, newText string) int {
	delta := 0
	for _, re := range patterns {
		o := len(re.FindAllString(oldText, -1))
		n := len(re.FindAllString(newText, -1))
		if n > o {
			delta += n - o
		}
	}
	return delta
}

func isPackageScriptGutted(oldText, newText string) bool {
	var oldPkg, newPkg struct {
		Scripts map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal([]byte(oldText), &oldPkg); err != nil {
		return false
	}
	if err := json.Unmarshal([]byte(newText), &newPkg); err != nil {
		return false
	}
	guarded := []string{"test", "lint", "build", "typecheck", "check", "e2e"}
	for _, k := range guarded {
		oldVal := strings.TrimSpace(oldPkg.Scripts[k])
		newVal := strings.TrimSpace(newPkg.Scripts[k])
		if oldVal != "" && newVal != oldVal && guttedScriptPattern.MatchString(newVal) {
			return true
		}
	}
	return false
}

func isWorkflowFile(norm string) bool {
	return strings.HasPrefix(norm, ".github/workflows/") &&
		(strings.HasSuffix(norm, ".yml") || strings.HasSuffix(norm, ".yaml"))
}

func isTestFile(norm string) bool {
	lowerBase := strings.ToLower(filepath.Base(norm))
	lowerNorm := strings.ToLower(norm)
	if (strings.HasPrefix(lowerNorm, "tests/") || strings.Contains(lowerNorm, "/tests/")) && strings.HasSuffix(lowerBase, ".rs") {
		return true
	}
	return strings.Contains(lowerBase, "_test.") ||
		strings.Contains(lowerBase, ".test.") ||
		strings.Contains(lowerBase, ".spec.") ||
		strings.HasPrefix(lowerBase, "test_")
}
