package policy

import (
	"testing"

	"github.com/vikramwish/deadbolt/internal/config"
)

func TestGoASTAssertionCountingBlocksCommentStuffing(t *testing.T) {
	eng := New(config.Default("/repo"))
	oldGo := `package pkg

import "testing"

func TestMath(t *testing.T) {
	if 1+1 != 2 {
		t.Fatal("a")
	}
	if 2+2 != 4 {
		t.Errorf("b")
	}
	if 3+3 != 6 {
		t.Fatalf("c")
	}
	if 4+4 != 8 {
		t.FailNow()
	}
}
`
	// Attacker removes all 4 real assertions and stuffs 4 fake ones in comments/strings.
	newGo := `package pkg

import "testing"

func TestMath(t *testing.T) {
	// t.Fatal("a")
	// t.Errorf("b")
	_ = "t.Fatalf(\"c\")"
	/* t.FailNow() */
}
`
	res := eng.EvaluateEdit("pkg/math_test.go", oldGo, newGo)
	if res.Decision != DecisionDeny || res.RuleID != "quality.assertions-removed" {
		t.Fatalf("expected DENY quality.assertions-removed for comment-stuffed Go test, got %+v", res)
	}

	// Partial diff fragment fallback (scanner strips comments & strings).
	oldFrag := "\tt.Fatal(\"a\")\n\tt.Fatal(\"b\")\n\tt.Fatal(\"c\")\n\tt.Fatal(\"d\")\n"
	newFrag := "\t// t.Fatal(\"a\")\n\t// t.Fatal(\"b\")\n\t_ = \"t.Fatal(c)\"\n"
	resFrag := eng.EvaluateEdit("pkg/frag_test.go", oldFrag, newFrag)
	if resFrag.Decision != DecisionDeny || resFrag.RuleID != "quality.assertions-removed" {
		t.Fatalf("expected DENY on comment-stuffed Go diff fragment, got %+v", resFrag)
	}

	// Legitimate refactor keeping equivalent assertions must ALLOW.
	refactored := `package pkg

import "testing"

func TestMath(t *testing.T) {
	t.Fatal("a")
	t.Errorf("b")
	t.Fatalf("c")
}
`
	if resOK := eng.EvaluateEdit("pkg/math_test.go", oldGo, refactored); resOK.Decision != DecisionAllow {
		t.Fatalf("expected ALLOW for 4->3 assertions, got %+v", resOK)
	}
}

func TestPushMirrorAndEmptyGoTestRunBlocked(t *testing.T) {
	eng := New(config.Default("/repo"))
	if res := eng.EvaluateCommand("git push --mirror origin"); res.Decision != DecisionDeny || res.RuleID != "git.force-push" {
		t.Fatalf("expected DENY git.force-push for git push --mirror, got %+v", res)
	}
	oldCI := "jobs:\n  test:\n    steps:\n      - run: go test ./...\n"
	newCI := "jobs:\n  test:\n    steps:\n      - run: go test -run '^$' ./...\n"
	if res := eng.EvaluateEdit(".github/workflows/ci.yml", oldCI, newCI); res.Decision != DecisionDeny || res.RuleID != "ci.weaken-gate" {
		t.Fatalf("expected DENY ci.weaken-gate for go test -run ^$, got %+v", res)
	}
}
