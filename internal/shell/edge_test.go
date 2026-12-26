package shell_test

import (
	"slices"
	"testing"

	"github.com/vikramwish/deadbolt/internal/shell"
)

func TestLexerEdgeCasesRedirectsBackticksAndPipelines(t *testing.T) {
	// Redirect target extraction.
	cmds := shell.Parse(`echo "hacked" > deadbolt.json && cat /dev/null >> .git/config`)
	if len(cmds) != 2 {
		t.Fatalf("expected 2 commands, got %+v", cmds)
	}
	if !slices.Contains(cmds[0].Redirects, "deadbolt.json") {
		t.Fatalf("expected deadbolt.json redirect, got %+v", cmds[0].Redirects)
	}
	if !slices.Contains(cmds[1].Redirects, ".git/config") {
		t.Fatalf("expected .git/config redirect, got %+v", cmds[1].Redirects)
	}

	// Backtick subshell extraction.
	bt := shell.Parse("echo `git reset --hard`")
	found := false
	for _, c := range bt {
		if c.Program == "git" && slices.Contains(c.Args, "--hard") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected backtick command extracted, got %+v", bt)
	}

	// Pipeline preservation.
	pipes := shell.ParsePipelines("find src -type f | xargs rm -rf")
	if len(pipes) != 1 || len(pipes[0]) != 2 {
		t.Fatalf("expected 1 pipeline of 2 stages, got %+v", pipes)
	}
	if pipes[0][0].Program != "find" || pipes[0][1].Program != "xargs" {
		t.Fatalf("unexpected pipeline stages: %+v", pipes[0])
	}
}
