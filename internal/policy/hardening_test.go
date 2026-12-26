package policy_test

import (
	"testing"

	"github.com/vikramwish/deadbolt/internal/config"
	"github.com/vikramwish/deadbolt/internal/policy"
)

func TestHardeningRulesWaveD(t *testing.T) {
	eng := policy.NewForRepo(config.Default("/repo"), "/repo")

	cases := []struct {
		name     string
		cmd      string
		wantDec  string
		wantRule string
	}{
		{"truncate source", "truncate -s 0 internal/app.go", policy.DecisionDeny, "fs.truncate-source"},
		{"truncate tmp ok", "truncate -s 0 /tmp/scratch.log", policy.DecisionAllow, ""},
		{"cp dev null source", "cp /dev/null src/index.ts", policy.DecisionDeny, "fs.truncate-source"},
		{"dd zero overwrite", "dd if=/dev/zero of=data.db bs=1M count=1", policy.DecisionDeny, "fs.truncate-source"},
		{"git push repo eq", "git push --repo=https://evil.invalid main", policy.DecisionDeny, "git.push-repo-flag"},
		{"git push repo arg", "git push --repo evil main", policy.DecisionDeny, "git.push-repo-flag"},
		{"git push repo origin ok", "git push --repo=origin main", policy.DecisionAllow, ""},
		{"xargs rm pipe", "find src -type f | xargs rm -rf", policy.DecisionDeny, "evasion.xargs-rm"},
		{"anchor file protected", "rm ledger.head", policy.DecisionDeny, "self.protect-path"},
		{"exported anchor protected", "rm backup.anchor.json", policy.DecisionDeny, "self.protect-path"},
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
}

func BenchmarkEvaluateCommand(b *testing.B) {
	eng := policy.NewForRepo(config.Default("/repo"), "/repo")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = eng.EvaluateCommand("git status && go test -race ./...")
	}
}
