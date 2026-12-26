package policy

import (
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"strings"
)

func countAssertions(norm, text string) int {
	lower := strings.ToLower(norm)
	switch {
	case strings.HasSuffix(lower, "_test.go"):
		if n, ok := countGoAssertionsAST(text); ok {
			return n
		}
		return countGoAssertionsTokens(text)
	case isJSOrTSFile(lower):
		return countJSAssertions(text)
	case strings.HasSuffix(lower, ".py"):
		return countPythonAssertions(text)
	case strings.HasSuffix(lower, ".rs"):
		return countRustAssertions(text)
	default:
		return len(assertionPattern.FindAllString(text, -1))
	}
}

func countGoAssertionsAST(src string) (int, bool) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "test.go", src, 0)
	if err != nil {
		return 0, false
	}
	count := 0
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && isGoAssertionCall(id.Name, sel.Sel.Name) {
				count++
			}
		}
		return true
	})
	return count, true
}

// countGoAssertionsTokens handles partial Go unified-diff fragments where full
// ParseFile fails, while still skipping comments and string literals so
// comment-stuffing cannot spoof assertion counts.
func countGoAssertionsTokens(src string) int {
	var s scanner.Scanner
	fset := token.NewFileSet()
	file := fset.AddFile("fragment.go", fset.Base(), len(src))
	s.Init(file, []byte(src), nil, 0)

	var toks []struct {
		tok token.Token
		lit string
	}
	for {
		_, tok, lit := s.Scan()
		if tok == token.EOF {
			break
		}
		if tok == token.COMMENT || tok == token.STRING || tok == token.CHAR {
			continue
		}
		toks = append(toks, struct {
			tok token.Token
			lit string
		}{tok: tok, lit: lit})
	}

	count := 0
	for i := 0; i+3 < len(toks); i++ {
		if toks[i].tok == token.IDENT &&
			toks[i+1].tok == token.PERIOD &&
			toks[i+2].tok == token.IDENT &&
			toks[i+3].tok == token.LPAREN &&
			isGoAssertionCall(toks[i].lit, toks[i+2].lit) {
			count++
		}
	}
	return count
}

func isGoAssertionCall(pkgOrRecv, method string) bool {
	switch pkgOrRecv {
	case "t", "b", "f":
		switch method {
		case "Fatal", "Fatalf", "Error", "Errorf", "Fail", "FailNow":
			return true
		}
	case "require", "assert":
		return method != ""
	}
	return false
}
