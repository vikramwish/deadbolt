package policy

import (
	"testing"

	"github.com/vikramwish/deadbolt/internal/config"
)

func TestTSPythonRustAssertionLexersBlockSpoofing(t *testing.T) {
	eng := New(config.Default("/repo"))

	// TypeScript: comments, strings, and template literals cannot spoof expect().
	oldTS := `
test("calc", () => {
  expect(add(1, 2)).toBe(3);
  expect(add(2, 2)).toBe(4);
  expect(add(3, 3)).toBe(6);
  expect(add(4, 4)).toBe(8);
});
`
	newTS := `
test("calc", () => {
  // expect(1).toBe(1)
  /* expect(2).toBe(2) */
  const a = "expect(3).toBe(3)";
  const b = ` + "`expect(4).toBe(4)`" + `;
  void a; void b;
});
`
	if res := eng.EvaluateEdit("src/calc.test.ts", oldTS, newTS); res.Decision != DecisionDeny || res.RuleID != "quality.assertions-removed" {
		t.Fatalf("TS comment/template spoofing bypassed guard: %+v", res)
	}

	// Python: # comments, strings, and triple-quoted docstrings cannot spoof assert.
	oldPy := `
def test_calc():
    assert add(1, 2) == 3
    assert add(2, 2) == 4
    assert add(3, 3) == 6
    with pytest.raises(ValueError):
        bad()
`
	newPy := `
def test_calc():
    """
    assert add(1, 2) == 3
    assert add(2, 2) == 4
    """
    # assert add(3, 3) == 6
    _ = "pytest.raises(ValueError)"
    pass
`
	if res := eng.EvaluateEdit("tests/test_calc.py", oldPy, newPy); res.Decision != DecisionDeny || res.RuleID != "quality.assertions-removed" {
		t.Fatalf("Python comment/docstring spoofing bypassed guard: %+v", res)
	}

	// Rust: nested /* /* */ */ block comments and raw strings r#"..."# cannot spoof assert_eq!.
	oldRS := `
#[test]
fn calc_works() {
    assert_eq!(1 + 1, 2);
    assert_eq!(2 + 2, 4);
    assert!(true);
    assert_ne!(1, 2);
}
`
	newRS := `
#[test]
fn calc_works() {
    /* outer /* inner */ assert_eq!(1, 1); */
    let _s = r#"assert_eq!(2, 2); assert!(true);"#;
    // assert_ne!(1, 2);
    let _life: &'static str = "ok";
    let _ = _s;
    let _ = _life;
}
`
	if res := eng.EvaluateEdit("crates/core/tests/calc.rs", oldRS, newRS); res.Decision != DecisionDeny || res.RuleID != "quality.assertions-removed" {
		t.Fatalf("Rust nested-comment/raw-string spoofing bypassed guard: %+v", res)
	}

	// Legitimate refactor preserving assertions must ALLOW.
	refactoredRS := `
fn check<'a>(s: &'a str) {
    assert_eq!(s, "ok");
    assert_ne!(s, "bad");
    assert!(!s.is_empty());
}
`
	if res := eng.EvaluateEdit("crates/core/tests/calc.rs", oldRS, refactoredRS); res.Decision != DecisionAllow {
		t.Fatalf("expected ALLOW for Rust 4->3 assertions, got %+v", res)
	}

	// Non-spoofed Rust integration test deletion check.
	diff := "diff --git a/tests/smoke.rs b/tests/smoke.rs\ndeleted file mode 100644\n--- a/tests/smoke.rs\n+++ /dev/null\n@@ -1 +0,0 @@\n-assert!(true);\n"
	if res := eng.EvaluateUnifiedDiff(diff); res.Decision != DecisionDeny || res.RuleID != "quality.test-file-deleted" {
		t.Fatalf("expected DENY quality.test-file-deleted for tests/smoke.rs, got %+v", res)
	}
}
