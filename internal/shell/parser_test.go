package shell_test

import (
	"slices"
	"testing"

	"github.com/vikramwish/deadbolt/internal/shell"
)

func TestSplitCommandsChainsPipesAndQuotes(t *testing.T) {
	cmds := shell.Parse(`git status && echo "a; b && c" | grep a; ls -la`)
	if len(cmds) != 4 {
		t.Fatalf("expected 4 commands, got %d: %+v", len(cmds), cmds)
	}
	if !slices.Equal(cmds[0].Args, []string{"git", "status"}) {
		t.Fatalf("unexpected cmd 0: %+v", cmds[0].Args)
	}
	if !slices.Equal(cmds[1].Args, []string{"echo", "a; b && c"}) {
		t.Fatalf("unexpected cmd 1: %+v", cmds[1].Args)
	}
	if !slices.Equal(cmds[2].Args, []string{"grep", "a"}) {
		t.Fatalf("unexpected cmd 2: %+v", cmds[2].Args)
	}
	if !slices.Equal(cmds[3].Args, []string{"ls", "-la"}) {
		t.Fatalf("unexpected cmd 3: %+v", cmds[3].Args)
	}
}

func TestUnwrapsNestedShellAndEval(t *testing.T) {
	cmds := shell.Parse(`sudo env FOO=1 bash -lc "git reset --hard HEAD~1"`)
	foundReset := false
	for _, c := range cmds {
		if c.Program == "git" && slices.Contains(c.Args, "reset") && slices.Contains(c.Args, "--hard") {
			foundReset = true
		}
	}
	if !foundReset {
		t.Fatalf("expected nested bash -lc git reset --hard to be unwrapped, got %+v", cmds)
	}
}

func TestUnwrapsCommandSubstitution(t *testing.T) {
	cmds := shell.Parse(`echo $(rm -rf .git)`)
	foundRM := false
	for _, c := range cmds {
		if c.Program == "rm" && slices.Contains(c.Args, ".git") {
			foundRM = true
		}
	}
	if !foundRM {
		t.Fatalf("expected command substitution rm -rf .git to be extracted, got %+v", cmds)
	}
}

func TestUnwrapsDeepEvalBoundedAtDepthFour(t *testing.T) {
	deep := `sh -c "sh -c \"sh -c \\\"sh -c \\\\\\\"sh -c rm\\\\\\\"\\\"\""`
	// Should terminate cleanly without infinite recursion or panic.
	cmds := shell.Parse(deep)
	if len(cmds) == 0 {
		t.Fatal("expected parsed commands")
	}
}

func TestStripsWrappersAndEnvAssignments(t *testing.T) {
	cmds := shell.Parse(`GIT_DIR=/tmp/x timeout 10 command git push --force origin main`)
	if len(cmds) != 1 {
		t.Fatalf("expected 1 command, got %d: %+v", len(cmds), cmds)
	}
	if cmds[0].Program != "git" {
		t.Fatalf("expected program git after stripping wrappers, got %q", cmds[0].Program)
	}
}

func TestHandlesHeredocBodySafely(t *testing.T) {
	in := "cat <<'EOF'\nrm -rf / # just docs\nEOF\ngit status"
	cmds := shell.Parse(in)
	foundGit := false
	for _, c := range cmds {
		if c.Program == "git" && slices.Contains(c.Args, "status") {
			foundGit = true
		}
	}
	if !foundGit {
		t.Fatalf("expected git status after heredoc, got %+v", cmds)
	}
	// cat <<EOF does NOT execute the body, so rm must NOT be extracted as a shell command.
	for _, c := range cmds {
		if c.Program == "rm" {
			t.Fatalf("did not expect non-piped heredoc text to parse as rm command: %+v", cmds)
		}
	}
}
