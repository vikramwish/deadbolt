package policy

import "testing"

// FuzzAssertionLexers ensures malformed, unclosed comments, quotes, raw strings,
// and nested blocks never panic or loop infinitely in JS/TS, Python, or Rust scanners.
func FuzzAssertionLexers(f *testing.F) {
	f.Add("/* outer /* inner unclosed r####\"abc")
	f.Add(`"""unclosed docstring \`)
	f.Add("`unclosed template \\` ${expect(1)}")
	f.Add(`'\'' 'a' &'static str assert_eq!(1, 1)`)

	f.Fuzz(func(t *testing.T, src string) {
		if len(src) > 2048 {
			return
		}
		_ = countJSAssertions(src)
		_ = countPythonAssertions(src)
		_ = countRustAssertions(src)
	})
}
