package policy

import (
	"path/filepath"
	"regexp"
	"strings"
)

var (
	jsAssertionRe = regexp.MustCompile(`\b(?:expect\s*\(|assert(?:\.\w+)?\s*\(|should\.)`)
	pyAssertionRe = regexp.MustCompile(`\b(?:assert\b|self\.assert\w*\s*\(|pytest\.raises\s*\()`)
	rsAssertionRe = regexp.MustCompile(`\b(?:debug_)?assert(?:_eq|_ne)?\s*!\s*\(`)
)

func countJSAssertions(src string) int {
	code := stripJSCommentsAndStrings(src)
	return len(jsAssertionRe.FindAllString(code, -1))
}

func countPythonAssertions(src string) int {
	code := stripPythonCommentsAndStrings(src)
	return len(pyAssertionRe.FindAllString(code, -1))
}

func countRustAssertions(src string) int {
	code := stripRustCommentsAndStrings(src)
	return len(rsAssertionRe.FindAllString(code, -1))
}

func isJSOrTSFile(norm string) bool {
	switch strings.ToLower(filepath.Ext(norm)) {
	case ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs":
		return true
	}
	return false
}

// stripJSCommentsAndStrings blanks comments, quoted strings, and template literals
// in O(n) single-pass time so spoofed assertions cannot inflate counts.
func stripJSCommentsAndStrings(src string) string {
	n := len(src)
	out := make([]byte, 0, n)
	for i := 0; i < n; {
		c := src[i]
		if c == '/' && i+1 < n && src[i+1] == '/' {
			i += 2
			for i < n && src[i] != '\n' {
				i++
			}
			out = append(out, ' ')
			continue
		}
		if c == '/' && i+1 < n && src[i+1] == '*' {
			i += 2
			for i+1 < n && !(src[i] == '*' && src[i+1] == '/') {
				i++
			}
			if i+1 < n {
				i += 2
			} else {
				i = n
			}
			out = append(out, ' ')
			continue
		}
		if c == '\'' || c == '"' || c == '`' {
			quote := c
			i++
			for i < n {
				if src[i] == '\\' {
					i += 2
					continue
				}
				if src[i] == quote {
					i++
					break
				}
				if quote != '`' && src[i] == '\n' {
					break
				}
				i++
			}
			out = append(out, ' ')
			continue
		}
		out = append(out, c)
		i++
	}
	return string(out)
}

// stripPythonCommentsAndStrings blanks # comments, single/double quotes, and
// triple-quoted docstrings in O(n) single-pass time.
func stripPythonCommentsAndStrings(src string) string {
	n := len(src)
	out := make([]byte, 0, n)
	for i := 0; i < n; {
		c := src[i]
		if c == '#' {
			i++
			for i < n && src[i] != '\n' {
				i++
			}
			out = append(out, ' ')
			continue
		}
		if c == '\'' || c == '"' {
			if i+2 < n && src[i+1] == c && src[i+2] == c {
				quote := c
				i += 3
				for i < n {
					if src[i] == '\\' {
						i += 2
						continue
					}
					if i+2 < n && src[i] == quote && src[i+1] == quote && src[i+2] == quote {
						i += 3
						break
					}
					i++
				}
				out = append(out, ' ')
				continue
			}
			quote := c
			i++
			for i < n {
				if src[i] == '\\' {
					i += 2
					continue
				}
				if src[i] == quote || src[i] == '\n' {
					if src[i] == quote {
						i++
					}
					break
				}
				i++
			}
			out = append(out, ' ')
			continue
		}
		out = append(out, c)
		i++
	}
	return string(out)
}

// stripRustCommentsAndStrings blanks // comments, nested /* */ block comments,
// regular strings, raw strings (r#"..."# / br#"..."#), and char literals (without
// consuming Rust lifetimes like 'a).
func stripRustCommentsAndStrings(src string) string {
	n := len(src)
	out := make([]byte, 0, n)
	for i := 0; i < n; {
		c := src[i]
		if c == '/' && i+1 < n && src[i+1] == '/' {
			i += 2
			for i < n && src[i] != '\n' {
				i++
			}
			out = append(out, ' ')
			continue
		}
		if c == '/' && i+1 < n && src[i+1] == '*' {
			depth := 1
			i += 2
			for i < n && depth > 0 {
				if i+1 < n && src[i] == '/' && src[i+1] == '*' {
					depth++
					i += 2
				} else if i+1 < n && src[i] == '*' && src[i+1] == '/' {
					depth--
					i += 2
				} else {
					i++
				}
			}
			out = append(out, ' ')
			continue
		}
		// Raw string literal: r"...", r#"..."#, br"...", br#"..."#.
		if (c == 'r' || (c == 'b' && i+1 < n && src[i+1] == 'r')) && (i == 0 || !isIdentByte(src[i-1])) {
			j := i + 1
			if c == 'b' {
				j = i + 2
			}
			hashes := 0
			for j < n && src[j] == '#' {
				hashes++
				j++
			}
			if j < n && src[j] == '"' {
				i = j + 1
				for i < n {
					if src[i] == '"' {
						matched := true
						for h := 1; h <= hashes; h++ {
							if i+h >= n || src[i+h] != '#' {
								matched = false
								break
							}
						}
						if matched {
							i += hashes + 1
							break
						}
					}
					i++
				}
				out = append(out, ' ')
				continue
			}
		}
		if c == '"' {
			i++
			for i < n {
				if src[i] == '\\' {
					i += 2
					continue
				}
				if src[i] == '"' {
					i++
					break
				}
				i++
			}
			out = append(out, ' ')
			continue
		}
		if c == '\'' {
			// Distinguish char literal ('a', '\n', '\'') from lifetime ('a).
			if i+2 < n && src[i+1] != '\\' && src[i+2] == '\'' {
				i += 3
				out = append(out, ' ')
				continue
			}
			if i+3 < n && src[i+1] == '\\' {
				k := i + 2
				for k < n && k < i+8 && src[k] != '\'' && src[k] != '\n' {
					k++
				}
				if k < n && src[k] == '\'' {
					i = k + 1
					out = append(out, ' ')
					continue
				}
			}
		}
		out = append(out, c)
		i++
	}
	return string(out)
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}
