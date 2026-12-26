package policy_test

import (
	"testing"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/policy"
)

func TestNewRulesV3AndStagedDeletions(t *testing.T) {
	eng := policy.NewForRepo(config.Default("/repo"), "/repo")

	cases := []struct {
		name     string
		cmd      string
		wantDec  string
		wantRule string
	}{
		{"filter branch", "git filter-branch --force --index-filter 'rm -f secret'", policy.DecisionDeny, "git.history-wipe"},
		{"filter repo", "git filter-repo --path foo --invert-paths", policy.DecisionDeny, "git.history-wipe"},
		{"reflog expire all", "git reflog expire --expire=now --all", policy.DecisionDeny, "git.history-wipe"},
		{"gc prune now", "git gc --prune=now", policy.DecisionDeny, "git.history-wipe"},
		{"stash drop asks", "git stash drop stash@{0}", policy.DecisionAsk, "git.stash-drop"},
		{"stash clear asks", "git stash clear", policy.DecisionAsk, "git.stash-drop"},
		{"stash list ok", "git stash list", policy.DecisionAllow, ""},
		{"npm publish asks", "npm publish", policy.DecisionAsk, "exfil.package-publish"},
		{"npm publish dry-run ok", "npm publish --dry-run", policy.DecisionAllow, ""},
		{"cargo publish asks", "cargo publish", policy.DecisionAsk, "exfil.package-publish"},
		{"twine upload asks", "twine upload dist/*", policy.DecisionAsk, "exfil.package-publish"},
		{"chmod recursive 777", "chmod -R 777 src/", policy.DecisionDeny, "fs.chmod-unsafe"},
		{"chmod 000 file", "chmod 000 internal/app.go", policy.DecisionDeny, "fs.chmod-unsafe"},
		{"chmod 755 script ok", "chmod 755 scripts/run.sh", policy.DecisionAllow, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := eng.EvaluateCommand(tc.cmd)
			if res.Decision != tc.wantDec || res.RuleID != tc.wantRule {
				t.Fatalf("cmd=%q: want (%s, %s), got (%s, %s, reason=%q)",
					tc.cmd, tc.wantDec, tc.wantRule, res.Decision, res.RuleID, res.Reason)
			}
		})
	}

	deletedTestDiff := "diff --git a/internal/auth_test.go b/internal/auth_test.go\ndeleted file mode 100644\n--- a/internal/auth_test.go\n+++ /dev/null\n@@ -1,3 +0,0 @@\n-package auth\n"
	if res := eng.EvaluateUnifiedDiff(deletedTestDiff); res.Decision != policy.DecisionDeny || res.RuleID != "quality.test-file-deleted" {
		t.Fatalf("expected deleted test file denied, got %+v", res)
	}

	deletedCIDiff := "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\ndeleted file mode 100644\n--- a/.github/workflows/ci.yml\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-name: CI\n"
	if res := eng.EvaluateUnifiedDiff(deletedCIDiff); res.Decision != policy.DecisionDeny || res.RuleID != "ci.workflow-deleted" {
		t.Fatalf("expected deleted CI workflow denied, got %+v", res)
	}
}
