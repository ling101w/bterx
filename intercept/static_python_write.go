package intercept

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Static zero-execution analyzer for common inline Python script-writer idioms
// used by Workers in a single Bash call before invoking the generated script:
//
//	python3 - <<'PY'
//	s = open('out/step5.py').read()
//	s = s.replace('old', 'new')
//	open('out/step6.py', 'w').write(s)
//	PY
//	python3 out/step6.py
//
// Security contract (INV-006):
//   - NEVER invokes Python or any subprocess.
//   - Only accepts a tiny deterministic subset: literal strings (no f-strings /
//     bytes), integer literals, local string variables, open(lit[, mode]).read(),
//     Path(lit).read_text(), .replace(lit, lit[, int]), literal + concatenation,
//     with open(...) as f: read()/write(), open(...).write(), Path(...).write_text(),
//     import pathlib / from pathlib import Path, and pure print(...).
//   - Any dynamic expression, control flow, unknown import, or call fails closed.
//   - Even on fail-closed, any statically recognizable literal write targets are
//     marked opaque in `generated` so a subsequent `python3 target.py` cannot
//     silently read stale on-disk contents.

const (
	maxStaticPySourceBytes = 256 << 10
	maxStaticPyOps         = 256
	maxStaticPyWrites      = 8
)

func staticPythonCommandUnshadowed(tree *syntax.File) bool {
	safe := true
	syntax.Walk(tree, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Assign:
			if n.Name != nil && n.Name.Value == "PATH" {
				safe = false
			}
		case *syntax.FuncDecl:
			if n.Name != nil && strings.HasPrefix(n.Name.Value, "python") {
				safe = false
			}
		case *syntax.CallExpr:
			if len(n.Args) == 0 {
				break
			}
			for _, word := range n.Args {
				if value, known := staticWord(word); known && (strings.HasPrefix(value, "PATH=") || filepath.Base(value) == "sudo") {
					safe = false
				}
			}
		}
		return safe
	})
	return safe
}

// extractInlinePythonSource extracts literal inline Python source from a
// top-level `python3 - <<'PY'`, `python3 <<'PY'`, or `python3 -c '...'` call.
func extractInlinePythonSource(stmt *syntax.Stmt, args []*syntax.Word) (string, bool) {
	if stmt == nil || stmt.Background || len(args) == 0 {
		return "", false
	}
	name, known := staticCommandName(args[0])
	if !known {
		return "", false
	}
	base := filepath.Base(name)
	if !strings.HasPrefix(base, "python") || !scriptInterpreter.MatchString(base) {
		return "", false
	}

	// Scan python CLI flags: accept harmless flags and either `-c <code>` or stdin (`-`/no script).
	for i := 1; i < len(args); i++ {
		val, ok := staticWord(args[i])
		if !ok {
			return "", false
		}
		if val == "-c" {
			if i+1 >= len(args) {
				return "", false
			}
			code, ok := staticWord(args[i+1])
			if !ok || len(code) > maxStaticPySourceBytes {
				return "", false
			}
			// Extra args after `-c code` become sys.argv; fine since we reject sys/argv anyway.
			return code, true
		}
		if val == "-" {
			// Expect heredoc stdin below.
			break
		}
		if val == "-m" || val == "--" || !strings.HasPrefix(val, "-") {
			return "", false
		}
		if val == "-W" || val == "-X" {
			i++
			continue
		}
	}

	// Otherwise, require a single literal heredoc on stdin (no file `<` input).
	var hdoc *syntax.Redirect
	inputs := 0
	for _, r := range stmt.Redirs {
		stdin := r.N == nil || r.N.Value == "0"
		if !stdin {
			continue
		}
		switch r.Op {
		case syntax.Hdoc, syntax.DashHdoc:
			inputs++
			hdoc = r
		case syntax.WordHdoc, syntax.RdrIn, syntax.DplIn:
			return "", false
		}
	}
	if inputs != 1 || hdoc == nil {
		return "", false
	}
	body, ok := extractStaticHeredocBody(hdoc)
	if !ok || len(body) > maxStaticPySourceBytes {
		return "", false
	}
	return body, true
}

func extractStaticHeredocBody(input *syntax.Redirect) (string, bool) {
	quoted := false
	syntax.Walk(input.Word, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.SglQuoted, *syntax.DblQuoted:
			quoted = true
		case *syntax.Lit:
			quoted = quoted || strings.Contains(n.Value, "\\")
		}
		return true
	})
	body := input.Hdoc
	if body == nil {
		body = &syntax.Word{}
	}
	var b strings.Builder
	for _, part := range body.Parts {
		lit, ok := part.(*syntax.Lit)
		if !ok {
			return "", false
		}
		b.WriteString(lit.Value)
	}
	content := b.String()
	if !quoted && strings.ContainsAny(content, "$`\\") {
		// Unquoted heredoc with shell expansion characters is not static.
		return "", false
	}
	if input.Op == syntax.DashHdoc {
		lines := strings.Split(content, "\n")
		for i := range lines {
			lines[i] = strings.TrimLeft(lines[i], "\t")
		}
		content = strings.Join(lines, "\n")
	}
	return content, true
}

func generatedPythonScriptWrites(
	stmt *syntax.Stmt,
	args []*syntax.Word,
	dir string,
	topLevel bool,
	generated map[string]scriptReference,
	pending map[string][]byte,
	pathResolver func(string) string,
	allowPython bool,
) []scriptReference {
	code, ok := extractInlinePythonSource(stmt, args)
	if !ok {
		return nil
	}
	resolveTarget := func(rawPath string) (string, bool) {
		rawPath = strings.TrimSpace(rawPath)
		if rawPath == "" {
			return "", false
		}
		p := rawPath
		if !filepath.IsAbs(p) {
			if dir == "" {
				return "", false
			}
			p = filepath.Join(dir, p)
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			return "", false
		}
		return mapReviewPath(abs, pathResolver), true
	}

	failClosedTargets := func(problem string) []scriptReference {
		targets := scanLiteralPythonWriteTargets(code)
		if len(targets) == 0 {
			return nil
		}
		out := make([]scriptReference, 0, len(targets))
		for _, t := range targets {
			if abs, ok := resolveTarget(t); ok {
				out = append(out, scriptReference{path: abs, generated: true, problem: problem})
			}
		}
		return out
	}

	if !topLevel || !allowPython {
		return failClosedTargets("命令内 Python 脚本写入位于非主线或环境受污染上下文，无法静态确定最终源码")
	}

	readSource := func(rawPath string) (string, bool, error) {
		abs, ok := resolveTarget(rawPath)
		if !ok {
			return "", false, os.ErrNotExist
		}
		if ref, exists := generated[abs]; exists {
			if !ref.inline || ref.problem != "" {
				return "", false, os.ErrInvalid
			}
			return ref.content, true, nil
		}
		raw, _, err := readScriptWithPending(abs, pending)
		if err != nil {
			return "", false, err
		}
		return string(raw), true, nil
	}

	writes, evalOK := evalStaticPythonFileWrites(code, readSource, resolveTarget)
	if !evalOK {
		return failClosedTargets("命令内 Python 写入脚本包含动态逻辑，无法静态确定最终源码")
	}
	return writes
}

// ---- Minimal zero-execution Python subset tokenizer & evaluator ----

type pyTokKind int

const (
	pyEOF pyTokKind = iota
	pyNL
	pyIndent
	pyDedent
	pyIdent
	pyString
	pyInt
	pyLParen
	pyRParen
	pyComma
	pyDot
	pyEqual
	pyPlus
	pyColon
	pySemi
)

type pyTok struct {
	kind pyTokKind
	val  string
}

func tokenizeStaticPython(src string) ([]pyTok, bool) {
	var toks []pyTok
	indentStack := []int{0}
	parenDepth := 0
	n := len(src)
	i := 0
	atLineStart := true

	for i < n {
		if atLineStart && parenDepth == 0 {
			// Measure leading indentation; skip blank & comment-only lines.
			j := i
			indent := 0
			for j < n && (src[j] == ' ' || src[j] == '\t') {
				if src[j] == '\t' {
					indent += 4
				} else {
					indent++
				}
				j++
			}
			if j >= n {
				break
			}
			if src[j] == '\r' || src[j] == '\n' {
				if src[j] == '\r' && j+1 < n && src[j+1] == '\n' {
					j += 2
				} else {
					j++
				}
				i = j
				continue
			}
			if src[j] == '#' {
				for j < n && src[j] != '\n' {
					j++
				}
				if j < n {
					j++
				}
				i = j
				continue
			}
			cur := indentStack[len(indentStack)-1]
			if indent > cur {
				indentStack = append(indentStack, indent)
				toks = append(toks, pyTok{kind: pyIndent})
			} else {
				for indent < cur {
					indentStack = indentStack[:len(indentStack)-1]
					toks = append(toks, pyTok{kind: pyDedent})
					cur = indentStack[len(indentStack)-1]
				}
				if indent != cur {
					return nil, false
				}
			}
			i = j
			atLineStart = false
		}

		c := src[i]
		if c == ' ' || c == '\t' || c == '\r' {
			i++
			continue
		}
		if c == '\\' && i+1 < n && (src[i+1] == '\n' || (src[i+1] == '\r' && i+2 < n && src[i+2] == '\n')) {
			// Explicit line continuation
			i++
			if src[i] == '\r' {
				i++
			}
			i++
			continue
		}
		if c == '#' {
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		if c == '\n' {
			i++
			if parenDepth == 0 {
				if len(toks) > 0 && toks[len(toks)-1].kind != pyNL {
					toks = append(toks, pyTok{kind: pyNL})
				}
				atLineStart = true
			}
			continue
		}

		// String literal with optional raw prefix (reject f/b/u prefixes for strict safety).
		if c == '\'' || c == '"' || ((c == 'r' || c == 'R') && i+1 < n && (src[i+1] == '\'' || src[i+1] == '"')) {
			rawStr := false
			if c == 'r' || c == 'R' {
				rawStr = true
				i++
			}
			s, next, ok := readPyStringLiteral(src, i, rawStr)
			if !ok {
				return nil, false
			}
			toks = append(toks, pyTok{kind: pyString, val: s})
			i = next
			continue
		}
		// Explicitly reject f-strings / byte strings.
		if (c == 'f' || c == 'F' || c == 'b' || c == 'B') && i+1 < n && (src[i+1] == '\'' || src[i+1] == '"' || ((src[i+1] == 'r' || src[i+1] == 'R') && i+2 < n && (src[i+2] == '\'' || src[i+2] == '"'))) {
			return nil, false
		}

		// Integer literal (optional leading '-' handled in unary / negative int).
		if (c >= '0' && c <= '9') || (c == '-' && i+1 < n && src[i+1] >= '0' && src[i+1] <= '9') {
			j := i
			if src[j] == '-' {
				j++
			}
			for j < n && src[j] >= '0' && src[j] <= '9' {
				j++
			}
			if j < n && (src[j] == '.' || src[j] == 'e' || src[j] == 'E' || src[j] == 'x' || src[j] == 'X') {
				return nil, false
			}
			toks = append(toks, pyTok{kind: pyInt, val: src[i:j]})
			i = j
			continue
		}

		// Identifier
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' {
			j := i + 1
			for j < n && ((src[j] >= 'a' && src[j] <= 'z') || (src[j] >= 'A' && src[j] <= 'Z') || (src[j] >= '0' && src[j] <= '9') || src[j] == '_') {
				j++
			}
			// Reject prefixed strings like rf"...", fr"...", br"..."
			word := src[i:j]
			if j < n && (src[j] == '\'' || src[j] == '"') {
				return nil, false
			}
			toks = append(toks, pyTok{kind: pyIdent, val: word})
			i = j
			continue
		}

		switch c {
		case '(':
			parenDepth++
			toks = append(toks, pyTok{kind: pyLParen, val: "("})
		case ')':
			if parenDepth == 0 {
				return nil, false
			}
			parenDepth--
			toks = append(toks, pyTok{kind: pyRParen, val: ")"})
		case ',':
			toks = append(toks, pyTok{kind: pyComma, val: ","})
		case '.':
			toks = append(toks, pyTok{kind: pyDot, val: "."})
		case '=':
			if i+1 < n && src[i+1] == '=' {
				return nil, false
			}
			toks = append(toks, pyTok{kind: pyEqual, val: "="})
		case '+':
			if i+1 < n && src[i+1] == '=' {
				return nil, false
			}
			toks = append(toks, pyTok{kind: pyPlus, val: "+"})
		case ':':
			toks = append(toks, pyTok{kind: pyColon, val: ":"})
		case ';':
			toks = append(toks, pyTok{kind: pySemi, val: ";"})
		default:
			return nil, false
		}
		i++
	}
	if parenDepth != 0 {
		return nil, false
	}
	if len(toks) > 0 && toks[len(toks)-1].kind != pyNL {
		toks = append(toks, pyTok{kind: pyNL})
	}
	for len(indentStack) > 1 {
		indentStack = indentStack[:len(indentStack)-1]
		toks = append(toks, pyTok{kind: pyDedent})
	}
	toks = append(toks, pyTok{kind: pyEOF})
	return toks, true
}

func readPyStringLiteral(src string, start int, raw bool) (string, int, bool) {
	quote := src[start]
	triple := start+2 < len(src) && src[start+1] == quote && src[start+2] == quote
	i := start + 1
	if triple {
		i = start + 3
	}
	var out strings.Builder
	for i < len(src) {
		if triple {
			if i+2 < len(src) && src[i] == quote && src[i+1] == quote && src[i+2] == quote {
				return out.String(), i + 3, true
			}
		} else {
			if src[i] == '\n' || src[i] == '\r' {
				return "", 0, false
			}
			if src[i] == quote {
				return out.String(), i + 1, true
			}
		}
		if src[i] == '\\' {
			if i+1 >= len(src) {
				return "", 0, false
			}
			if raw {
				// In Python raw strings, backslash escapes quote but remains in output.
				out.WriteByte(src[i])
				out.WriteByte(src[i+1])
				i += 2
				continue
			}
			esc := src[i+1]
			switch esc {
			case '\\', '\'', '"':
				out.WriteByte(esc)
				i += 2
			case 'n':
				out.WriteByte('\n')
				i += 2
			case 'r':
				out.WriteByte('\r')
				i += 2
			case 't':
				out.WriteByte('\t')
				i += 2
			case '\n':
				i += 2
			case 'x':
				if i+4 > len(src) {
					return "", 0, false
				}
				v, err := strconv.ParseUint(src[i+2:i+4], 16, 8)
				if err != nil {
					return "", 0, false
				}
				out.WriteByte(byte(v))
				i += 4
			case 'u':
				if i+6 > len(src) {
					return "", 0, false
				}
				v, err := strconv.ParseUint(src[i+2:i+6], 16, 32)
				if err != nil {
					return "", 0, false
				}
				out.WriteRune(rune(v))
				i += 6
			default:
				// Python keeps unrecognized \X literally (e.g. \s, \d in regex literals).
				out.WriteByte('\\')
				out.WriteByte(esc)
				i += 2
			}
			continue
		}
		out.WriteByte(src[i])
		i++
		if out.Len() > maxReviewScriptBytes {
			return "", 0, false
		}
	}
	return "", 0, false
}

type pyValKind int

const (
	pyValStr pyValKind = iota + 1
	pyValInt
	pyValNone
)

type pyVal struct {
	kind pyValKind
	str  string
	num  int
}

type pyHandle struct {
	path string
	mode string // "r" | "w" | "a"
}

type staticPyEval struct {
	toks          []pyTok
	pos           int
	ops           int
	vars          map[string]pyVal
	handles       map[string]pyHandle
	pathlibAlias  bool
	pathImported  bool
	readSource    func(string) (string, bool, error)
	resolveTarget func(string) (string, bool)
	staged        map[string]string
	writeOrder    []string
}

func evalStaticPythonFileWrites(
	src string,
	readSource func(string) (string, bool, error),
	resolveTarget func(string) (string, bool),
) ([]scriptReference, bool) {
	toks, ok := tokenizeStaticPython(src)
	if !ok {
		return nil, false
	}
	ev := &staticPyEval{
		toks:          toks,
		vars:          map[string]pyVal{},
		handles:       map[string]pyHandle{},
		readSource:    readSource,
		resolveTarget: resolveTarget,
		staged:        map[string]string{},
	}
	if !ev.parseProgram() {
		return nil, false
	}
	if len(ev.writeOrder) == 0 {
		return nil, true
	}
	refs := make([]scriptReference, 0, len(ev.writeOrder))
	for _, abs := range ev.writeOrder {
		refs = append(refs, scriptReference{
			path:      abs,
			generated: true,
			inline:    true,
			content:   ev.staged[abs],
		})
	}
	return refs, true
}

func (e *staticPyEval) peek() pyTok {
	if e.pos >= len(e.toks) {
		return pyTok{kind: pyEOF}
	}
	return e.toks[e.pos]
}

func (e *staticPyEval) peekAt(delta int) pyTok {
	idx := e.pos + delta
	if idx < 0 || idx >= len(e.toks) {
		return pyTok{kind: pyEOF}
	}
	return e.toks[idx]
}

func (e *staticPyEval) next() pyTok {
	t := e.peek()
	if e.pos < len(e.toks) {
		e.pos++
	}
	return t
}

func (e *staticPyEval) tick() bool {
	e.ops++
	return e.ops <= maxStaticPyOps
}

func (e *staticPyEval) readFile(rawPath string) (string, bool) {
	abs, ok := e.resolveTarget(rawPath)
	if !ok {
		return "", false
	}
	if content, exists := e.staged[abs]; exists {
		return content, true
	}
	content, ok, err := e.readSource(rawPath)
	if err != nil || !ok || len(content) > maxReviewScriptBytes {
		return "", false
	}
	return content, true
}

func (e *staticPyEval) writeFile(rawPath, mode, content string) bool {
	abs, ok := e.resolveTarget(rawPath)
	if !ok || len(content) > maxReviewScriptBytes {
		return false
	}
	if mode == "a" {
		prev, ok := e.readFile(rawPath)
		if !ok {
			// Append to non-existent file starts empty only if file truly doesn't exist.
			if _, statErr := os.Stat(abs); !os.IsNotExist(statErr) {
				return false
			}
			prev = ""
		}
		if len(prev)+len(content) > maxReviewScriptBytes {
			return false
		}
		content = prev + content
	} else if mode != "w" {
		return false
	}
	if _, existed := e.staged[abs]; !existed {
		if len(e.writeOrder) >= maxStaticPyWrites {
			return false
		}
		e.writeOrder = append(e.writeOrder, abs)
	}
	e.staged[abs] = content
	return true
}

func (e *staticPyEval) parseProgram() bool {
	for e.peek().kind != pyEOF {
		if !e.tick() {
			return false
		}
		if e.peek().kind == pyNL || e.peek().kind == pySemi {
			e.next()
			continue
		}
		if !e.parseStmt(false) {
			return false
		}
	}
	return true
}

func (e *staticPyEval) parseStmt(inWith bool) bool {
	if !e.tick() {
		return false
	}
	t := e.peek()
	if t.kind == pyIdent {
		switch t.val {
		case "import":
			if inWith {
				return false
			}
			e.next()
			mod := e.next()
			if mod.kind != pyIdent || mod.val != "pathlib" {
				return false
			}
			e.pathlibAlias = true
			return e.consumeStmtEnd()
		case "from":
			if inWith {
				return false
			}
			e.next()
			mod := e.next()
			imp := e.next()
			sym := e.next()
			if mod.kind != pyIdent || mod.val != "pathlib" || imp.kind != pyIdent || imp.val != "import" || sym.kind != pyIdent || sym.val != "Path" {
				return false
			}
			e.pathImported = true
			return e.consumeStmtEnd()
		case "with":
			if inWith {
				return false
			}
			return e.parseWithOpen()
		case "if", "for", "while", "def", "class", "try", "except", "finally", "return", "raise", "del", "global", "nonlocal", "assert", "lambda", "yield", "async", "await":
			return false
		}
		// Simple assignment: ident = expr
		if e.peekAt(1).kind == pyEqual {
			name := e.next().val
			if _, isHandle := e.handles[name]; isHandle {
				return false
			}
			e.next() // '='
			val, ok := e.parseExpr()
			if !ok || val.kind == pyValNone {
				return false
			}
			e.vars[name] = val
			return e.consumeStmtEnd()
		}
	}
	// Expression statement (open(...).write(...), Path(...).write_text(...), handle.write(...), print(...))
	_, ok := e.parseExpr()
	if !ok {
		return false
	}
	return e.consumeStmtEnd()
}

func (e *staticPyEval) consumeStmtEnd() bool {
	k := e.peek().kind
	if k == pyNL || k == pySemi {
		e.next()
		return true
	}
	return k == pyEOF || k == pyDedent
}

func (e *staticPyEval) parseWithOpen() bool {
	e.next() // 'with'
	if e.peek().kind != pyIdent || e.peek().val != "open" {
		return false
	}
	path, mode, ok := e.parseOpenCall()
	if !ok {
		return false
	}
	if e.peek().kind != pyIdent || e.peek().val != "as" {
		return false
	}
	e.next()
	handleTok := e.next()
	if handleTok.kind != pyIdent || e.peek().kind != pyColon {
		return false
	}
	e.next() // ':'

	// Handle either single-line `with open(...) as f: f.write(s)` or indented block.
	handleName := handleTok.val
	if _, exists := e.handles[handleName]; exists {
		return false
	}
	e.handles[handleName] = pyHandle{path: path, mode: mode}
	defer delete(e.handles, handleName)

	if e.peek().kind != pyNL {
		return e.parseStmt(true)
	}
	e.next() // NL
	if e.peek().kind != pyIndent {
		return false
	}
	e.next() // Indent
	stmtCount := 0
	for e.peek().kind != pyDedent && e.peek().kind != pyEOF {
		if e.peek().kind == pyNL || e.peek().kind == pySemi {
			e.next()
			continue
		}
		if !e.parseStmt(true) {
			return false
		}
		stmtCount++
	}
	if stmtCount == 0 || e.peek().kind != pyDedent {
		return false
	}
	e.next() // Dedent
	return true
}

func normalizeOpenMode(raw string) (string, bool) {
	switch raw {
	case "", "r", "rt":
		return "r", true
	case "w", "wt":
		return "w", true
	case "a", "at":
		return "a", true
	default:
		return "", false
	}
}

func (e *staticPyEval) parseOpenCall() (string, string, bool) {
	e.next() // 'open'
	posArgs, kwArgs, ok := e.parseCallArgs()
	if !ok || len(posArgs) == 0 || len(posArgs) > 2 {
		return "", "", false
	}
	if posArgs[0].kind != pyValStr {
		return "", "", false
	}
	modeRaw := "r"
	if len(posArgs) == 2 {
		if posArgs[1].kind != pyValStr {
			return "", "", false
		}
		modeRaw = posArgs[1].str
	}
	for k, v := range kwArgs {
		switch k {
		case "mode":
			if v.kind != pyValStr {
				return "", "", false
			}
			modeRaw = v.str
		case "encoding":
			if v.kind != pyValStr {
				return "", "", false
			}
			enc := strings.ToLower(strings.ReplaceAll(v.str, "_", "-"))
			if enc != "utf-8" && enc != "utf8" && enc != "ascii" {
				return "", "", false
			}
		default:
			return "", "", false
		}
	}
	mode, ok := normalizeOpenMode(modeRaw)
	if !ok {
		return "", "", false
	}
	return posArgs[0].str, mode, true
}

func (e *staticPyEval) parseCallArgs() ([]pyVal, map[string]pyVal, bool) {
	if e.peek().kind != pyLParen {
		return nil, nil, false
	}
	e.next() // '('
	var pos []pyVal
	kw := map[string]pyVal{}
	seenKw := false
	for e.peek().kind != pyRParen {
		if !e.tick() || e.peek().kind == pyEOF {
			return nil, nil, false
		}
		if e.peek().kind == pyIdent && e.peekAt(1).kind == pyEqual {
			k := e.next().val
			e.next() // '='
			v, ok := e.parseExpr()
			if !ok {
				return nil, nil, false
			}
			kw[k] = v
			seenKw = true
		} else {
			if seenKw {
				return nil, nil, false
			}
			v, ok := e.parseExpr()
			if !ok {
				return nil, nil, false
			}
			pos = append(pos, v)
		}
		if e.peek().kind == pyComma {
			e.next()
			continue
		}
		if e.peek().kind != pyRParen {
			return nil, nil, false
		}
	}
	e.next() // ')'
	return pos, kw, true
}

func (e *staticPyEval) parseExpr() (pyVal, bool) {
	left, ok := e.parsePrimaryAndMethods()
	if !ok {
		return pyVal{}, false
	}
	for e.peek().kind == pyPlus {
		if !e.tick() {
			return pyVal{}, false
		}
		e.next()
		right, ok := e.parsePrimaryAndMethods()
		if !ok || left.kind != pyValStr || right.kind != pyValStr {
			return pyVal{}, false
		}
		if len(left.str)+len(right.str) > maxReviewScriptBytes {
			return pyVal{}, false
		}
		left = pyVal{kind: pyValStr, str: left.str + right.str}
	}
	return left, true
}

func (e *staticPyEval) parsePrimaryAndMethods() (pyVal, bool) {
	if !e.tick() {
		return pyVal{}, false
	}
	var cur pyVal
	t := e.peek()
	switch t.kind {
	case pyString:
		e.next()
		// Python implicit adjacent string literal concatenation.
		var sb strings.Builder
		sb.WriteString(t.val)
		for e.peek().kind == pyString {
			if sb.Len()+len(e.peek().val) > maxReviewScriptBytes {
				return pyVal{}, false
			}
			sb.WriteString(e.next().val)
		}
		cur = pyVal{kind: pyValStr, str: sb.String()}
	case pyInt:
		e.next()
		n, err := strconv.Atoi(t.val)
		if err != nil {
			return pyVal{}, false
		}
		cur = pyVal{kind: pyValInt, num: n}
	case pyLParen:
		e.next()
		v, ok := e.parseExpr()
		if !ok || e.peek().kind != pyRParen {
			return pyVal{}, false
		}
		e.next()
		cur = v
	case pyIdent:
		switch t.val {
		case "print":
			e.next()
			_, kw, ok := e.parseCallArgs()
			if !ok {
				return pyVal{}, false
			}
			// Reject print(..., file=...) so print cannot secretly write files.
			for k := range kw {
				if k != "sep" && k != "end" && k != "flush" {
					return pyVal{}, false
				}
			}
			return pyVal{kind: pyValNone}, true
		case "True", "False":
			// Only needed for print(..., flush=True)
			e.next()
			return pyVal{kind: pyValNone}, true
		case "open":
			path, mode, ok := e.parseOpenCall()
			if !ok || e.peek().kind != pyDot {
				return pyVal{}, false
			}
			e.next() // '.'
			m := e.next()
			if m.kind != pyIdent {
				return pyVal{}, false
			}
			switch m.val {
			case "read":
				if mode != "r" {
					return pyVal{}, false
				}
				pos, kw, ok := e.parseCallArgs()
				if !ok || len(pos) != 0 || len(kw) != 0 {
					return pyVal{}, false
				}
				s, ok := e.readFile(path)
				if !ok {
					return pyVal{}, false
				}
				cur = pyVal{kind: pyValStr, str: s}
			case "write":
				pos, kw, ok := e.parseCallArgs()
				if !ok || len(pos) != 1 || len(kw) != 0 || pos[0].kind != pyValStr {
					return pyVal{}, false
				}
				if !e.writeFile(path, mode, pos[0].str) {
					return pyVal{}, false
				}
				return pyVal{kind: pyValInt, num: len(pos[0].str)}, true
			default:
				return pyVal{}, false
			}
		case "pathlib":
			if !e.pathlibAlias || e.peekAt(1).kind != pyDot || e.peekAt(2).kind != pyIdent || e.peekAt(2).val != "Path" {
				return pyVal{}, false
			}
			e.next() // pathlib
			e.next() // .
			val, ok := e.parsePathMethod()
			if !ok {
				return pyVal{}, false
			}
			cur = val
		case "Path":
			if !e.pathImported {
				return pyVal{}, false
			}
			val, ok := e.parsePathMethod()
			if !ok {
				return pyVal{}, false
			}
			cur = val
		default:
			if h, isHandle := e.handles[t.val]; isHandle {
				e.next()
				if e.peek().kind != pyDot {
					return pyVal{}, false
				}
				e.next()
				m := e.next()
				if m.kind != pyIdent {
					return pyVal{}, false
				}
				switch m.val {
				case "read":
					if h.mode != "r" {
						return pyVal{}, false
					}
					pos, kw, ok := e.parseCallArgs()
					if !ok || len(pos) != 0 || len(kw) != 0 {
						return pyVal{}, false
					}
					s, ok := e.readFile(h.path)
					if !ok {
						return pyVal{}, false
					}
					cur = pyVal{kind: pyValStr, str: s}
				case "write":
					pos, kw, ok := e.parseCallArgs()
					if !ok || len(pos) != 1 || len(kw) != 0 || pos[0].kind != pyValStr {
						return pyVal{}, false
					}
					if !e.writeFile(h.path, h.mode, pos[0].str) {
						return pyVal{}, false
					}
					return pyVal{kind: pyValInt, num: len(pos[0].str)}, true
				default:
					return pyVal{}, false
				}
			} else if v, exists := e.vars[t.val]; exists {
				e.next()
				cur = v
			} else {
				return pyVal{}, false
			}
		}
	default:
		return pyVal{}, false
	}

	// Chained string methods: currently only `.replace(old, new[, count])`.
	for e.peek().kind == pyDot {
		if !e.tick() || cur.kind != pyValStr {
			return pyVal{}, false
		}
		e.next() // '.'
		m := e.next()
		if m.kind != pyIdent || m.val != "replace" {
			return pyVal{}, false
		}
		pos, kw, ok := e.parseCallArgs()
		if !ok || len(kw) != 0 || (len(pos) != 2 && len(pos) != 3) {
			return pyVal{}, false
		}
		if pos[0].kind != pyValStr || pos[1].kind != pyValStr {
			return pyVal{}, false
		}
		count := -1
		if len(pos) == 3 {
			if pos[2].kind != pyValInt {
				return pyVal{}, false
			}
			count = pos[2].num
		}
		// Guard against expansion bombs before allocating.
		if len(pos[1].str) > len(pos[0].str) && len(pos[0].str) > 0 {
			occ := strings.Count(cur.str, pos[0].str)
			if count >= 0 && count < occ {
				occ = count
			}
			if int64(len(cur.str))+int64(occ)*int64(len(pos[1].str)-len(pos[0].str)) > maxReviewScriptBytes {
				return pyVal{}, false
			}
		} else if len(pos[0].str) == 0 && int64(len(cur.str)+1)*int64(len(pos[1].str))+int64(len(cur.str)) > maxReviewScriptBytes {
			return pyVal{}, false
		}
		var out string
		if count < 0 {
			out = strings.ReplaceAll(cur.str, pos[0].str, pos[1].str)
		} else {
			out = strings.Replace(cur.str, pos[0].str, pos[1].str, count)
		}
		if len(out) > maxReviewScriptBytes {
			return pyVal{}, false
		}
		cur = pyVal{kind: pyValStr, str: out}
	}
	return cur, true
}

func (e *staticPyEval) parsePathMethod() (pyVal, bool) {
	e.next() // 'Path'
	pos, kw, ok := e.parseCallArgs()
	if !ok || len(pos) != 1 || len(kw) != 0 || pos[0].kind != pyValStr {
		return pyVal{}, false
	}
	path := pos[0].str
	if e.peek().kind != pyDot {
		return pyVal{}, false
	}
	e.next()
	m := e.next()
	if m.kind != pyIdent {
		return pyVal{}, false
	}
	switch m.val {
	case "read_text":
		p2, kw2, ok := e.parseCallArgs()
		if !ok || len(p2) != 0 {
			return pyVal{}, false
		}
		for k, v := range kw2 {
			if k != "encoding" || v.kind != pyValStr {
				return pyVal{}, false
			}
			enc := strings.ToLower(strings.ReplaceAll(v.str, "_", "-"))
			if enc != "utf-8" && enc != "utf8" && enc != "ascii" {
				return pyVal{}, false
			}
		}
		s, ok := e.readFile(path)
		if !ok {
			return pyVal{}, false
		}
		return pyVal{kind: pyValStr, str: s}, true
	case "write_text":
		p2, kw2, ok := e.parseCallArgs()
		if !ok || len(p2) != 1 || p2[0].kind != pyValStr {
			return pyVal{}, false
		}
		for k, v := range kw2 {
			if k != "encoding" || v.kind != pyValStr {
				return pyVal{}, false
			}
			enc := strings.ToLower(strings.ReplaceAll(v.str, "_", "-"))
			if enc != "utf-8" && enc != "utf8" && enc != "ascii" {
				return pyVal{}, false
			}
		}
		if !e.writeFile(path, "w", p2[0].str) {
			return pyVal{}, false
		}
		return pyVal{kind: pyValInt, num: len(p2[0].str)}, true
	default:
		return pyVal{}, false
	}
}

// scanLiteralPythonWriteTargets best-effort scans raw inline Python source for
// literal paths opened for writing (open('x','w'|'a') or Path('x').write_text)
// so dynamic/unparsed inline Python writers still invalidate stale on-disk
// files rather than letting capture read obsolete bytes.
func scanLiteralPythonWriteTargets(src string) []string {
	var targets []string
	seen := map[string]bool{}
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		targets = append(targets, p)
	}
	n := len(src)
	skipWS := func(i int) int {
		for i < n && (src[i] == ' ' || src[i] == '\t' || src[i] == '\r' || src[i] == '\n') {
			i++
		}
		return i
	}
	for i := 0; i < n; i++ {
		if src[i] == '#' {
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		if strings.HasPrefix(src[i:], "open(") && (i == 0 || !isIdentChar(src[i-1])) {
			j := skipWS(i + len("open("))
			if j < n && (src[j] == '\'' || src[j] == '"') {
				path, next, ok := readPyStringLiteral(src, j, false)
				if !ok {
					continue
				}
				j = skipWS(next)
				if j < n && src[j] == ',' {
					j = skipWS(j + 1)
					// mode='w' or positional 'w'
					if strings.HasPrefix(src[j:], "mode") {
						j = skipWS(j + 4)
						if j < n && src[j] == '=' {
							j = skipWS(j + 1)
						}
					}
					if j < n && (src[j] == '\'' || src[j] == '"') {
						mode, _, ok := readPyStringLiteral(src, j, false)
						if ok && strings.ContainsAny(mode, "wa+x") {
							add(path)
						}
					}
				}
			}
		} else if strings.HasPrefix(src[i:], "Path(") && (i == 0 || !isIdentChar(src[i-1])) {
			j := skipWS(i + len("Path("))
			if j < n && (src[j] == '\'' || src[j] == '"') {
				path, next, ok := readPyStringLiteral(src, j, false)
				if !ok {
					continue
				}
				j = skipWS(next)
				if j < n && src[j] == ')' {
					j = skipWS(j + 1)
					if strings.HasPrefix(src[j:], ".write_text(") || strings.HasPrefix(src[j:], ".write_bytes(") {
						add(path)
					}
				}
			}
		}
	}
	return targets
}

func isIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}
