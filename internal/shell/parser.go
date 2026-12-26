package shell

import (
	"path/filepath"
	"strings"
)

const maxRecurseDepth = 4

// Command represents a single parsed shell command segment with env prefixes and wrappers stripped.
type Command struct {
	Raw       string
	Program   string
	Args      []string
	Env       []string
	Redirects []string
}

// Parse extracts all commands (including unwrapped nested shells and subshells) from input.
func Parse(input string) []Command {
	var out []Command
	for _, pipe := range ParsePipelines(input) {
		out = append(out, pipe...)
	}
	return out
}

// ParsePipelines splits input into pipelines, preserving pipe adjacency and recursively
// unwrapping nested shell invocations (sh -c, bash -lc, eval, $(...), backticks).
func ParsePipelines(input string) [][]Command {
	var out [][]Command
	parseInto(input, 0, &out)
	return out
}

func parseInto(input string, depth int, out *[][]Command) {
	if depth > maxRecurseDepth || strings.TrimSpace(input) == "" {
		return
	}

	cleaned := stripLineContinuations(input)
	segments := splitShell(cleaned)

	for _, seg := range segments {
		if len(seg.pipeParts) == 0 {
			continue
		}
		pipeline := make([]Command, 0, len(seg.pipeParts))
		var nested []string

		for _, part := range seg.pipeParts {
			tokens, redirects, subs := tokenizePart(part.text)
			nested = append(nested, subs...)
			cmd, extraNested := buildCommand(part.text, tokens, redirects)
			nested = append(nested, extraNested...)

			// If an interpreter consumes a heredoc directly (e.g. `bash <<EOF`), scan its body.
			if part.heredoc != "" && isInterpreter(cmd.Program) {
				nested = append(nested, part.heredoc)
			}
			if cmd.Program != "" || len(cmd.Redirects) > 0 {
				pipeline = append(pipeline, cmd)
			}
		}

		if len(pipeline) > 0 {
			*out = append(*out, pipeline)
		}
		for _, sub := range nested {
			parseInto(sub, depth+1, out)
		}
	}
}

type rawPart struct {
	text    string
	heredoc string
}

type rawSegment struct {
	pipeParts []rawPart
}

func stripLineContinuations(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\\\n", " ")
}

type heredocSpec struct {
	delim      string
	stripTabs  bool
	partIndex  int
	segPointer *rawSegment
}

// splitShell splits a script into command pipelines respecting quotes, comments, and heredocs.
func splitShell(input string) []rawSegment {
	var segments []rawSegment
	var curSeg rawSegment
	var cur strings.Builder
	var pendingHeredocs []heredocSpec

	inSingle := false
	inDouble := false
	inComment := false
	escaped := false

	flushPart := func() int {
		text := strings.TrimSpace(cur.String())
		cur.Reset()
		if text == "" {
			return -1
		}
		curSeg.pipeParts = append(curSeg.pipeParts, rawPart{text: text})
		return len(curSeg.pipeParts) - 1
	}

	flushSeg := func() {
		flushPart()
		if len(curSeg.pipeParts) > 0 {
			segments = append(segments, curSeg)
			curSeg = rawSegment{}
		}
	}

	lines := strings.Split(input, "\n")
	for lineIdx := 0; lineIdx < len(lines); lineIdx++ {
		line := lines[lineIdx]
		if len(pendingHeredocs) > 0 {
			// Should not occur because heredoc bodies are consumed immediately below.
			pendingHeredocs = nil
		}

		inSingle = false
		inDouble = false
		inComment = false
		escaped = false
		var lineHeredocs []struct {
			delim     string
			stripTabs bool
		}

		for i := 0; i < len(line); i++ {
			ch := line[i]
			if inComment {
				break
			}
			if escaped {
				cur.WriteByte(ch)
				escaped = false
				continue
			}
			if ch == '\\' && !inSingle {
				cur.WriteByte(ch)
				escaped = true
				continue
			}
			if ch == '\'' && !inDouble {
				inSingle = !inSingle
				cur.WriteByte(ch)
				continue
			}
			if ch == '"' && !inSingle {
				inDouble = !inDouble
				cur.WriteByte(ch)
				continue
			}
			if inSingle || inDouble {
				cur.WriteByte(ch)
				continue
			}
			if ch == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t' || line[i-1] == ';') {
				inComment = true
				break
			}
			// Detect heredoc operator `<<` (not `<<<`).
			if ch == '<' && i+1 < len(line) && line[i+1] == '<' && (i+2 >= len(line) || line[i+2] != '<') {
				j := i + 2
				stripTabs := false
				if j < len(line) && line[j] == '-' {
					stripTabs = true
					j++
				}
				for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
					j++
				}
				delimStart := j
				for j < len(line) && line[j] != ' ' && line[j] != '\t' && line[j] != ';' && line[j] != '|' && line[j] != '&' && line[j] != ')' {
					j++
				}
				delim := strings.Trim(line[delimStart:j], `'"`)
				if delim != "" {
					lineHeredocs = append(lineHeredocs, struct {
						delim     string
						stripTabs bool
					}{delim: delim, stripTabs: stripTabs})
					cur.WriteString(line[i:j])
					i = j - 1
					continue
				}
			}
			// Command separators: ;, &&, ||, |, &
			if ch == ';' {
				flushSeg()
				continue
			}
			if ch == '|' {
				if i+1 < len(line) && line[i+1] == '|' {
					flushSeg()
					i++
				} else {
					flushPart()
				}
				continue
			}
			if ch == '&' {
				if i+1 < len(line) && line[i+1] == '&' {
					flushSeg()
					i++
				} else {
					flushSeg()
				}
				continue
			}
			cur.WriteByte(ch)
		}

		if len(lineHeredocs) > 0 {
			partIdx := flushPart()
			// Consume bodies of each heredoc on this line in order.
			for _, hd := range lineHeredocs {
				var body strings.Builder
				for lineIdx+1 < len(lines) {
					lineIdx++
					nextLine := lines[lineIdx]
					cmp := nextLine
					if hd.stripTabs {
						cmp = strings.TrimLeft(cmp, "\t")
					}
					if cmp == hd.delim {
						break
					}
					body.WriteString(nextLine)
					body.WriteByte('\n')
				}
				if partIdx >= 0 && partIdx < len(curSeg.pipeParts) {
					curSeg.pipeParts[partIdx].heredoc += body.String()
				}
			}
			flushSeg()
		} else {
			flushSeg()
		}
	}
	flushSeg()
	return segments
}

// tokenizePart splits a single pipeline stage into tokens, redirect targets, and embedded subshells.
func tokenizePart(s string) (tokens []string, redirects []string, subs []string) {
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	hasToken := false
	expectRedirect := false

	flush := func() {
		if !hasToken {
			return
		}
		tok := cur.String()
		cur.Reset()
		hasToken = false
		if expectRedirect {
			redirects = append(redirects, tok)
			expectRedirect = false
			return
		}
		tokens = append(tokens, tok)
	}

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			cur.WriteByte(ch)
			hasToken = true
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			hasToken = true
			continue
		}
		// Command substitution $(...) when not inside single quotes.
		if !inSingle && ch == '$' && i+1 < len(s) && s[i+1] == '(' {
			end := findMatchingParen(s, i+1)
			if end > i+1 {
				inner := s[i+2 : end]
				subs = append(subs, inner)
				cur.WriteString(s[i : end+1])
				hasToken = true
				i = end
				continue
			}
		}
		// Backtick command substitution `...` when not inside single quotes.
		if !inSingle && ch == '`' {
			end := findClosingBacktick(s, i)
			if end > i {
				inner := s[i+1 : end]
				subs = append(subs, inner)
				cur.WriteString(s[i : end+1])
				hasToken = true
				i = end
				continue
			}
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			hasToken = true
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			hasToken = true
			continue
		}
		if inSingle || inDouble {
			cur.WriteByte(ch)
			hasToken = true
			continue
		}
		if ch == ' ' || ch == '\t' || ch == '\n' {
			flush()
			continue
		}
		// Redirections: >, >>, 1>, 2>, &>, <
		if ch == '>' {
			// Drop numeric fd prefix like "2>" from current token.
			if hasToken && isAllDigits(cur.String()) {
				cur.Reset()
				hasToken = false
			} else {
				flush()
			}
			if i+1 < len(s) && s[i+1] == '>' {
				i++
			}
			// Skip fd duplication like 2>&1.
			if i+1 < len(s) && s[i+1] == '&' {
				i++
				for i+1 < len(s) && isDigit(s[i+1]) {
					i++
				}
				continue
			}
			expectRedirect = true
			continue
		}
		if ch == '<' {
			if i+1 < len(s) && s[i+1] == '<' {
				// Skip heredoc operator and its delimiter token.
				flush()
				i += 2
				if i < len(s) && s[i] == '-' {
					i++
				}
				for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
					i++
				}
				for i < len(s) && s[i] != ' ' && s[i] != '\t' {
					i++
				}
				i--
				continue
			}
			flush()
			expectRedirect = true
			continue
		}
		cur.WriteByte(ch)
		hasToken = true
	}
	flush()
	return tokens, redirects, subs
}

func findMatchingParen(s string, openIdx int) int {
	depth := 0
	inSingle := false
	inDouble := false
	escaped := false
	for i := openIdx; i < len(s); i++ {
		ch := s[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle || inDouble {
			continue
		}
		if ch == '(' {
			depth++
		} else if ch == ')' {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func findClosingBacktick(s string, start int) int {
	escaped := false
	for i := start + 1; i < len(s); i++ {
		if escaped {
			escaped = false
			continue
		}
		if s[i] == '\\' {
			escaped = true
			continue
		}
		if s[i] == '`' {
			return i
		}
	}
	return -1
}

func buildCommand(raw string, tokens, redirects []string) (Command, []string) {
	var env []string
	var nested []string
	idx := 0

	for idx < len(tokens) {
		tok := tokens[idx]
		if isEnvAssign(tok) {
			env = append(env, tok)
			idx++
			continue
		}
		base := filepath.Base(tok)
		switch base {
		case "sudo":
			idx++
			for idx < len(tokens) && strings.HasPrefix(tokens[idx], "-") {
				if takesFlagArg(tokens[idx], "-u", "-g", "-C", "-D") && idx+1 < len(tokens) {
					idx += 2
				} else {
					idx++
				}
			}
			continue
		case "env":
			idx++
			for idx < len(tokens) {
				if isEnvAssign(tokens[idx]) {
					env = append(env, tokens[idx])
					idx++
					continue
				}
				if strings.HasPrefix(tokens[idx], "-") {
					if (tokens[idx] == "-u" || tokens[idx] == "-C") && idx+1 < len(tokens) {
						idx += 2
					} else {
						idx++
					}
					continue
				}
				break
			}
			continue
		case "command", "exec", "nohup", "builtin":
			idx++
			for idx < len(tokens) && strings.HasPrefix(tokens[idx], "-") && tokens[idx] != "--" {
				idx++
			}
			if idx < len(tokens) && tokens[idx] == "--" {
				idx++
			}
			continue
		case "nice":
			idx++
			if idx < len(tokens) && tokens[idx] == "-n" && idx+1 < len(tokens) {
				idx += 2
			}
			continue
		case "timeout":
			idx++
			for idx < len(tokens) && strings.HasPrefix(tokens[idx], "-") {
				if takesFlagArg(tokens[idx], "-s", "-k") && idx+1 < len(tokens) {
					idx += 2
				} else {
					idx++
				}
			}
			if idx < len(tokens) {
				idx++ // duration argument
			}
			continue
		}
		break
	}

	if idx >= len(tokens) {
		return Command{Raw: raw, Env: env, Redirects: redirects}, nested
	}

	args := tokens[idx:]
	prog := filepath.Base(args[0])

	// Unwrap nested shell execution: sh -c "...", bash -lc "...", eval "..."
	if prog == "eval" && len(args) > 1 {
		nested = append(nested, strings.Join(args[1:], " "))
	} else if isShell(prog) {
		for i := 1; i < len(args); i++ {
			a := args[i]
			if a == "--" {
				break
			}
			if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a, 'c') && i+1 < len(args) {
				nested = append(nested, args[i+1])
				break
			}
			if !strings.HasPrefix(a, "-") {
				break
			}
		}
	}

	return Command{
		Raw:       raw,
		Program:   prog,
		Args:      args,
		Env:       env,
		Redirects: redirects,
	}, nested
}

func isEnvAssign(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	name := tok[:eq]
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isNum := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isNum {
			return false
		}
	}
	return true
}

func isShell(prog string) bool {
	switch prog {
	case "sh", "bash", "zsh", "dash", "ksh", "ash":
		return true
	}
	return false
}

func isInterpreter(prog string) bool {
	if isShell(prog) {
		return true
	}
	switch prog {
	case "python", "python3", "node", "ruby", "perl":
		return true
	}
	return false
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return false
		}
	}
	return true
}

func isDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func takesFlagArg(tok string, flags ...string) bool {
	for _, f := range flags {
		if tok == f {
			return true
		}
	}
	return false
}
