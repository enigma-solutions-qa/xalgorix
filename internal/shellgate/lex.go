package shellgate

import (
	"strings"
	"unicode/utf8"
)

// dynMark stands in for any part of a word whose value is not known when the
// command line is analysed ($var, $(cmd), a glob, a brace expansion ...). A word
// that carries it can never be read as a fixed destination.
const dynMark = '�'

type partKind uint8

const (
	partLit partKind = iota // literal text
	partVar                 // $NAME / ${NAME}: resolvable when NAME is a tracked literal
	partDyn                 // anything else that expands at run time
)

type part struct {
	kind partKind
	s    string // the text, or the variable name
	dq   bool   // inside double quotes (not word-split, not globbed)
	q    bool   // quoted or escaped in any way
}

// word is one shell word with its quoting preserved just far enough to tell what
// is fixed text and what is not.
type word struct {
	parts []part
	glob  bool     // an unquoted * ? [ is present
	brace bool     // an unquoted brace expansion is present
	subs  []string // command / process substitution bodies, analysed recursively
}

func (w word) quoted() bool {
	for _, p := range w.parts {
		if p.q {
			return true
		}
	}
	return false
}

// literal returns the word's text when every part is fixed.
func (w word) literal() (string, bool) {
	var b strings.Builder
	for _, p := range w.parts {
		if p.kind != partLit {
			return "", false
		}
		b.WriteString(p.s)
	}
	return b.String(), true
}

// unquotedLiteral returns the text only when the word is an unquoted literal
// (the form a reserved word must have).
func (w word) unquotedLiteral() (string, bool) {
	var b strings.Builder
	for _, p := range w.parts {
		if p.kind != partLit || p.q {
			return "", false
		}
		b.WriteString(p.s)
	}
	return b.String(), true
}

// resolve returns the word's text with every part that is not a tracked literal
// replaced by dynMark, and whether any part was replaced.
func (w word) resolve(vars map[string]string) (string, bool) {
	var b strings.Builder
	dynamic := false
	for _, p := range w.parts {
		switch p.kind {
		case partLit:
			b.WriteString(p.s)
		case partVar:
			v, ok := vars[p.s]
			if ok && (p.dq || !strings.ContainsAny(v, " \t\n*?[")) {
				b.WriteString(v)
				continue
			}
			b.WriteRune(dynMark)
			dynamic = true
		default:
			b.WriteRune(dynMark)
			dynamic = true
		}
	}
	return b.String(), dynamic
}

type redirect struct {
	op     string
	fd     string
	target word
	here   *heredoc
}

type heredoc struct {
	delim     string
	quoted    bool
	stripTabs bool
	body      string
	read      bool
}

type assign struct {
	name   string
	value  word
	plusEq bool
}

// simple is one simple command: leading assignments, the words (program first),
// and the redirections.
type simple struct {
	assigns       []assign
	words         []word
	redirs        []redirect
	sepBefore     string // the operator that preceded it ("" at the start)
	sepAfter      string // the operator that ended it ("" at the end)
	control       bool   // inside or after a group / compound-command construct
	writesUnknown bool   // an expansion here can assign shell variables
	opaque        []string
}

type lexResult struct {
	cmds    []simple
	opaque  []string
	hasLoop bool // a for/while/until loop: a later assignment can reach an earlier command
}

type lexer struct {
	s        string
	i        int
	res      lexResult
	cur      simple
	has      bool // cur has any content
	cmdStart bool
	sep      string
	control  bool
	cond     bool // inside [[ ... ]]
	pending  []*heredoc
}

func lex(src string) lexResult {
	l := &lexer{s: src, cmdStart: true}
	for l.i < len(l.s) {
		before := l.i
		l.step()
		if l.i == before {
			l.opaque("input the shell parser could not advance over")
			l.i++
		}
	}
	l.flush("")
	for _, h := range l.pending {
		if !h.read {
			l.res.opaque = append(l.res.opaque, "a here-document has no body")
		}
	}
	return l.res
}

// opaque records a reason the line cannot be analysed. It attaches to the
// command being built when there is one.
func (l *lexer) opaque(msg string) {
	if l.has {
		l.cur.opaque = append(l.cur.opaque, msg)
		return
	}
	l.res.opaque = append(l.res.opaque, msg)
}

func (l *lexer) flush(after string) {
	if l.has {
		l.cur.sepAfter = after
		l.cur.sepBefore = l.sep
		l.cur.control = l.control
		l.res.cmds = append(l.res.cmds, l.cur)
	} else if len(l.cur.opaque) > 0 {
		l.res.opaque = append(l.res.opaque, l.cur.opaque...)
	}
	l.cur = simple{}
	l.has = false
	l.cmdStart = true
	l.sep = after
}

func isMeta(c byte, cond bool) bool {
	switch c {
	case ' ', '\t', '\n', ';':
		return true
	case '&', '|', '(', ')', '<', '>':
		return !cond
	}
	return false
}

func (l *lexer) step() {
	c := l.s[l.i]
	switch {
	case c == ' ' || c == '\t' || c == '\r':
		l.i++
	case c == '\\' && l.i+1 < len(l.s) && l.s[l.i+1] == '\n':
		l.i += 2
	case c == '\n':
		l.flush("\n")
		l.i++
		l.readHeredocBodies()
	case c == '#' && l.atWordStart():
		for l.i < len(l.s) && l.s[l.i] != '\n' {
			l.i++
		}
	case c == ';':
		if strings.HasPrefix(l.s[l.i:], ";;") {
			l.opaque("a case statement")
			l.i += 2
			l.flush(";;")
			return
		}
		l.i++
		l.flush(";")
	case c == '&' && !l.cond:
		switch {
		case strings.HasPrefix(l.s[l.i:], "&&"):
			l.i += 2
			l.flush("&&")
			l.control = true
		case strings.HasPrefix(l.s[l.i:], "&>>"):
			l.i += 3
			l.redirect("&>>", "")
		case strings.HasPrefix(l.s[l.i:], "&>"):
			l.i += 2
			l.redirect("&>", "")
		default:
			l.i++
			l.flush("&")
			l.control = true
		}
	case c == '|' && !l.cond:
		switch {
		case strings.HasPrefix(l.s[l.i:], "||"):
			l.i += 2
			l.flush("||")
			l.control = true
		case strings.HasPrefix(l.s[l.i:], "|&"):
			l.i += 2
			l.flush("|&")
		default:
			l.i++
			l.flush("|")
		}
	case c == '(' && !l.cond:
		l.openParen()
	case c == ')' && !l.cond:
		l.i++
		l.flush(")")
		l.control = true
	case (c == '<' || c == '>') && !l.cond:
		if l.i+1 < len(l.s) && l.s[l.i+1] == '(' {
			l.wordToken()
			return
		}
		l.redirect("", "")
	default:
		if c >= '0' && c <= '9' && !l.cond {
			j := l.i
			for j < len(l.s) && l.s[j] >= '0' && l.s[j] <= '9' {
				j++
			}
			if j < len(l.s) && (l.s[j] == '<' || l.s[j] == '>') && !(j+1 < len(l.s) && l.s[j+1] == '(') {
				fd := l.s[l.i:j]
				l.i = j
				l.redirect("", fd)
				return
			}
		}
		l.wordToken()
	}
}

func (l *lexer) atWordStart() bool {
	if l.i == 0 {
		return true
	}
	switch l.s[l.i-1] {
	case ' ', '\t', '\n', ';', '&', '|', '(', ')':
		return true
	}
	return false
}

func (l *lexer) openParen() {
	if l.cmdStart && strings.HasPrefix(l.s[l.i:], "((") {
		// bash reads "((" as arithmetic only when the parenthesis that closes the
		// inner "(" is followed at once by another ")". Anything else is a subshell
		// that starts with a subshell, e.g. ((cmd) | (cmd)): it runs commands, so it
		// falls through to the ordinary "(" below, which the loop then meets twice.
		if bodyEnd, closeEnd, ok := arithEnd(l.s[l.i:], 2); ok {
			body := l.s[l.i+2 : l.i+bodyEnd]
			l.i += closeEnd
			if !arithSafe(body) {
				l.opaque(arithRefusal)
			}
			w := word{parts: []part{{kind: partLit, s: "(("}}}
			l.cur.words = append(l.cur.words, w)
			l.cur.writesUnknown = true
			l.has = true
			l.cmdStart = false
			return
		}
	}
	if l.has && len(l.cur.words) > 0 {
		l.opaque("a function definition or an unparsable '('")
	}
	l.i++
	l.flush("(")
	l.control = true
}

func (l *lexer) redirect(op string, fd string) {
	if op == "" {
		op = l.readRedirOp()
	}
	for l.i < len(l.s) && (l.s[l.i] == ' ' || l.s[l.i] == '\t') {
		l.i++
	}
	if l.i >= len(l.s) || strings.IndexByte("\n;&|)", l.s[l.i]) >= 0 {
		l.opaque("a redirection with no target")
		return
	}
	w, _ := l.readWord()
	r := redirect{op: op, fd: fd, target: w}
	if op == "<<" || op == "<<-" {
		if hasNonLit(w) {
			l.opaque("a here-document whose delimiter is built from an expansion")
		}
		lit, _ := w.literal()
		h := &heredoc{delim: lit, quoted: w.quoted(), stripTabs: op == "<<-"}
		r.here = h
		l.pending = append(l.pending, h)
	}
	l.cur.redirs = append(l.cur.redirs, r)
	l.has = true
}

func hasNonLit(w word) bool {
	for _, p := range w.parts {
		if p.kind != partLit {
			return true
		}
	}
	return false
}

func (l *lexer) readRedirOp() string {
	rest := l.s[l.i:]
	for _, op := range []string{"<<<", "<<-", "<<", "<&", "<>", "<", ">>", ">&", ">|", ">"} {
		if strings.HasPrefix(rest, op) {
			l.i += len(op)
			return op
		}
	}
	l.i++
	return rest[:1]
}

// readHeredocBodies reads the bodies of the here-documents opened on the line
// that just ended.
func (l *lexer) readHeredocBodies() {
	for _, h := range l.pending {
		if h.read {
			continue
		}
		h.read = true
		var body strings.Builder
		for l.i < len(l.s) {
			end := strings.IndexByte(l.s[l.i:], '\n')
			var line string
			if end < 0 {
				line = l.s[l.i:]
				l.i = len(l.s)
			} else {
				line = l.s[l.i : l.i+end]
				l.i += end + 1
			}
			cmp := line
			if h.stripTabs {
				cmp = strings.TrimLeft(cmp, "\t")
			}
			if cmp == h.delim {
				break
			}
			body.WriteString(line)
			body.WriteByte('\n')
		}
		// bash accepts a here-document the input ends inside (with a warning): the
		// rest of the input is then the body, which is what is kept here.
		h.body = body.String()
	}
	l.pending = l.pending[:0]
}

var reservedOpeners = map[string]bool{
	"if": true, "then": true, "else": true, "elif": true, "do": true,
	"while": true, "until": true, "!": true, "{": true,
}

var reservedClosers = map[string]bool{"fi": true, "done": true, "}": true, "esac": true}

func (l *lexer) wordToken() {
	w, _ := l.readWord()
	if len(w.parts) == 0 {
		return
	}
	if l.cmdStart {
		if text, ok := w.unquotedLiteral(); ok {
			switch {
			case reservedOpeners[text]:
				if text == "while" || text == "until" {
					l.res.hasLoop = true
				}
				l.control = true
				l.flush(text)
				return
			case reservedClosers[text]:
				l.control = true
				l.flush(text)
				return
			case text == "case" || text == "select" || text == "function" || text == "coproc":
				l.opaque("the shell construct '" + text + "'")
			case text == "for":
				l.res.hasLoop = true
				l.control = true
			case text == "[[":
				l.cond = true
			}
		}
		if name, val, plus, ok := splitAssign(w); ok {
			l.cur.assigns = append(l.cur.assigns, assign{name: name, value: val, plusEq: plus})
			l.has = true
			return
		}
		l.cmdStart = false
	}
	if l.cond {
		if text, ok := w.unquotedLiteral(); ok && text == "]]" {
			l.cond = false
		}
	}
	l.cur.words = append(l.cur.words, w)
	l.has = true
}

// splitAssign recognises NAME=value / NAME+=value at the start of a command.
func splitAssign(w word) (name string, val word, plus bool, ok bool) {
	if len(w.parts) == 0 {
		return
	}
	first := w.parts[0]
	if first.kind != partLit || first.q {
		return
	}
	eq := strings.IndexByte(first.s, '=')
	if eq <= 0 {
		return
	}
	lhs := first.s[:eq]
	if strings.HasSuffix(lhs, "+") {
		plus = true
		lhs = lhs[:len(lhs)-1]
	}
	if !isIdent(lhs) {
		return
	}
	val = word{subs: w.subs}
	if rest := first.s[eq+1:]; rest != "" {
		val.parts = append(val.parts, part{kind: partLit, s: rest})
	}
	val.parts = append(val.parts, w.parts[1:]...)
	return lhs, val, plus, true
}

func isIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// readWord reads one word starting at l.i, up to an unquoted metacharacter.
func (l *lexer) readWord() (word, string) {
	start := l.i
	var w word
	var lit strings.Builder
	litQ := false
	flushLit := func() {
		if lit.Len() > 0 {
			w.parts = append(w.parts, part{kind: partLit, s: lit.String(), q: litQ})
			lit.Reset()
		}
		litQ = false
	}
	addLit := func(s string, q bool) {
		if lit.Len() > 0 && litQ != q {
			flushLit()
		}
		litQ = q
		lit.WriteString(s)
	}
	quotedAny := false
loop:
	for l.i < len(l.s) {
		c := l.s[l.i]
		if isMeta(c, l.cond) {
			if (c == '<' || c == '>') && l.i+1 < len(l.s) && l.s[l.i+1] == '(' {
				flushLit()
				end, ok := matchParen(l.s, l.i+2)
				if !ok {
					l.opaque("a process substitution that cannot be parsed")
					l.i = len(l.s)
					break loop
				}
				w.subs = append(w.subs, l.s[l.i+2:end])
				w.parts = append(w.parts, part{kind: partDyn, s: "procsub"})
				l.i = end + 1
				continue
			}
			break loop
		}
		switch c {
		case '\\':
			if l.i+1 >= len(l.s) {
				addLit("\\", true)
				l.i++
				continue
			}
			if l.s[l.i+1] == '\n' {
				l.i += 2
				continue
			}
			_, size := utf8.DecodeRuneInString(l.s[l.i+1:])
			addLit(l.s[l.i+1:l.i+1+size], true)
			l.i += 1 + size
		case '\'':
			end := strings.IndexByte(l.s[l.i+1:], '\'')
			if end < 0 {
				l.opaque("an unterminated quote")
				l.i = len(l.s)
				break loop
			}
			flushLit()
			w.parts = append(w.parts, part{kind: partLit, s: l.s[l.i+1 : l.i+1+end], q: true})
			l.i += end + 2
		case '"':
			flushLit()
			l.i++
			l.readDouble(&w)
		case '`':
			flushLit()
			l.backtick(&w, false)
		case '$':
			flushLit()
			l.dollar(&w, false, &quotedAny)
		case '*', '?':
			addLit(string(c), false)
			w.glob = true
			l.i++
		case '[':
			addLit("[", false)
			for j := l.i + 1; j < len(l.s) && !isMeta(l.s[j], l.cond); j++ {
				if l.s[j] == ']' {
					w.glob = true
					break
				}
			}
			l.i++
		default:
			r, size := utf8.DecodeRuneInString(l.s[l.i:])
			if r == dynMark {
				flushLit()
				w.parts = append(w.parts, part{kind: partDyn, s: "mark"})
			} else {
				addLit(l.s[l.i:l.i+size], false)
			}
			l.i += size
		}
	}
	flushLit()
	w.brace = hasBraceExpansion(w)
	return w, l.s[start:l.i]
}

func hasBraceExpansion(w word) bool {
	var b strings.Builder
	for _, p := range w.parts {
		if p.kind == partLit && !p.q {
			b.WriteString(p.s)
		} else {
			b.WriteByte(0)
		}
	}
	s := b.String()
	for i := strings.IndexByte(s, '{'); i >= 0; {
		j := strings.IndexByte(s[i:], '}')
		if j < 0 {
			return false
		}
		inner := s[i+1 : i+j]
		if strings.Contains(inner, ",") || strings.Contains(inner, "..") {
			return true
		}
		next := strings.IndexByte(s[i+1:], '{')
		if next < 0 {
			return false
		}
		i += 1 + next
	}
	return false
}

func (l *lexer) readDouble(w *word) {
	var lit strings.Builder
	flush := func() {
		if lit.Len() > 0 {
			w.parts = append(w.parts, part{kind: partLit, s: lit.String(), dq: true, q: true})
			lit.Reset()
		}
	}
	empty := true
	for l.i < len(l.s) {
		c := l.s[l.i]
		switch c {
		case '"':
			l.i++
			flush()
			if empty && !hasPartsAfter(w) {
				// An empty "" is still a word.
				w.parts = append(w.parts, part{kind: partLit, s: "", dq: true, q: true})
			}
			return
		case '\\':
			if l.i+1 < len(l.s) {
				n := l.s[l.i+1]
				switch n {
				case '$', '`', '"', '\\':
					lit.WriteByte(n)
					empty = false
					l.i += 2
					continue
				case '\n':
					l.i += 2
					continue
				}
			}
			lit.WriteByte('\\')
			empty = false
			l.i++
		case '$':
			flush()
			empty = false
			dummy := false
			l.dollar(w, true, &dummy)
		case '`':
			flush()
			empty = false
			l.backtick(w, true)
		default:
			r, size := utf8.DecodeRuneInString(l.s[l.i:])
			empty = false
			if r == dynMark {
				flush()
				w.parts = append(w.parts, part{kind: partDyn, s: "mark", dq: true, q: true})
			} else {
				lit.WriteString(l.s[l.i : l.i+size])
			}
			l.i += size
		}
	}
	l.opaque("an unterminated quote")
}

// hasPartsAfter is a placeholder kept simple: a word that already has parts does
// not need an empty marker part.
func hasPartsAfter(w *word) bool { return len(w.parts) > 0 }

func (l *lexer) backtick(w *word, dq bool) {
	j := l.i + 1
	var body strings.Builder
	for j < len(l.s) && l.s[j] != '`' {
		if l.s[j] == '\\' && j+1 < len(l.s) {
			switch l.s[j+1] {
			case '`', '\\', '$':
				body.WriteByte(l.s[j+1])
				j += 2
				continue
			}
		}
		body.WriteByte(l.s[j])
		j++
	}
	if j >= len(l.s) {
		l.opaque("an unterminated backtick substitution")
		l.i = len(l.s)
		return
	}
	text := body.String()
	if hasHeredocMarker(text) {
		l.opaque("a here-document inside a command substitution")
	}
	w.subs = append(w.subs, text)
	w.parts = append(w.parts, part{kind: partDyn, s: "cmdsub", dq: dq, q: dq})
	l.i = j + 1
}

// dollar handles an expansion that starts at l.i ('$').
func (l *lexer) dollar(w *word, dq bool, quotedAny *bool) {
	rest := l.s[l.i:]
	add := func(k partKind, s string) {
		w.parts = append(w.parts, part{kind: k, s: s, dq: dq, q: dq})
	}
	// "$((" is arithmetic only when the parenthesis closing the inner "(" is
	// followed at once by another ")"; otherwise it is a command substitution
	// whose first command is a subshell, e.g. $((cmd) | (cmd)).
	arithBody, arithClose, isArith := "", 0, false
	if strings.HasPrefix(rest, "$((") {
		if bodyEnd, closeEnd, ok := arithEnd(rest, 3); ok {
			arithBody, arithClose, isArith = rest[3:bodyEnd], closeEnd, true
		}
	}
	switch {
	case isArith:
		if !arithSafe(arithBody) {
			l.opaque(arithRefusal)
		}
		add(partDyn, "arith")
		l.i += arithClose
	case strings.HasPrefix(rest, "$["):
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			l.opaque("an arithmetic expansion that is not closed")
			l.i = len(l.s)
			return
		}
		if !arithSafe(rest[2:end]) {
			l.opaque(arithRefusal)
		}
		add(partDyn, "arith")
		l.i += end + 1
	case strings.HasPrefix(rest, "$("):
		end, ok := matchParen(l.s, l.i+2)
		if !ok {
			l.opaque("a command substitution that cannot be parsed")
			l.i = len(l.s)
			return
		}
		w.subs = append(w.subs, l.s[l.i+2:end])
		add(partDyn, "cmdsub")
		l.i = end + 1
	case strings.HasPrefix(rest, "${"):
		end := matchBrace(l.s, l.i+2)
		if end < 0 {
			l.opaque("a parameter expansion that is not closed")
			l.i = len(l.s)
			return
		}
		body := l.s[l.i+2 : end]
		l.i = end + 1
		if isIdent(body) {
			add(partVar, body)
			return
		}
		if why := paramRisk(body); why != "" {
			l.opaque(why)
		}
		w.subs = append(w.subs, nestedSubs(body)...)
		if writesParam(body) {
			l.cur.writesUnknown = true
		}
		add(partDyn, "param")
	case strings.HasPrefix(rest, "$'") && !dq:
		end := ansiCEnd(rest[2:])
		if end < 0 {
			l.opaque("an unterminated $'...' string")
			l.i = len(l.s)
			return
		}
		w.parts = append(w.parts, part{kind: partLit, s: decodeANSIC(rest[2 : 2+end]), q: true})
		*quotedAny = true
		l.i += 2 + end + 1
	case strings.HasPrefix(rest, "$\"") && !dq:
		l.i += 2
		l.readDouble(w)
		*quotedAny = true
	default:
		if len(rest) >= 2 {
			c := rest[1]
			switch {
			case c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
				j := 2
				for j < len(rest) && (rest[j] == '_' || (rest[j] >= 'a' && rest[j] <= 'z') || (rest[j] >= 'A' && rest[j] <= 'Z') || (rest[j] >= '0' && rest[j] <= '9')) {
					j++
				}
				add(partVar, rest[1:j])
				l.i += j
				return
			case (c >= '0' && c <= '9') || strings.IndexByte("@*#?-$!", c) >= 0:
				add(partDyn, "special")
				l.i += 2
				return
			}
		}
		// A lone '$' is a literal dollar sign.
		w.parts = append(w.parts, part{kind: partLit, s: "$", dq: dq, q: dq})
		l.i++
	}
}

// writesParam reports whether a ${...} body can assign (${X:=v}, ${X=v}).
func writesParam(body string) bool {
	i := 0
	for i < len(body) && (body[i] == '_' || (body[i] >= 'a' && body[i] <= 'z') || (body[i] >= 'A' && body[i] <= 'Z') || (body[i] >= '0' && body[i] <= '9')) {
		i++
	}
	if i == 0 {
		return false
	}
	rest := body[i:]
	return strings.HasPrefix(rest, ":=") || strings.HasPrefix(rest, "=")
}

func hasHeredocMarker(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		if s[i] == '<' && s[i+1] == '<' && !(i+2 < len(s) && s[i+2] == '<') && !(i > 0 && s[i-1] == '<') {
			return true
		}
	}
	return false
}

// matchParen finds the ')' closing a '(' whose body starts at i. It fails (and
// the caller treats the command as opaque) on anything it cannot follow exactly.
func matchParen(s string, i int) (int, bool) {
	depth := 1
	for i < len(s) {
		switch c := s[i]; c {
		case '\\':
			i += 2
			continue
		case '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return 0, false
			}
			i += j + 2
			continue
		case '"':
			j, ok := matchDouble(s, i+1)
			if !ok {
				return 0, false
			}
			i = j + 1
			continue
		case '`':
			j := i + 1
			for j < len(s) && s[j] != '`' {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(s) {
				return 0, false
			}
			i = j + 1
			continue
		case '$':
			if i+1 < len(s) && s[i+1] == '(' {
				j, ok := matchParen(s, i+2)
				if !ok {
					return 0, false
				}
				i = j + 1
				continue
			}
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i, true
			}
		case '#':
			if i == 0 || strings.IndexByte(" \t\n;&|(", s[i-1]) >= 0 {
				for i < len(s) && s[i] != '\n' {
					i++
				}
				continue
			}
		case '<':
			if i+1 < len(s) && s[i+1] == '<' && !(i+2 < len(s) && s[i+2] == '<') && !(i > 0 && s[i-1] == '<') {
				return 0, false // a here-document in a substitution: cannot be followed
			}
		}
		i++
	}
	return 0, false
}

// matchDouble finds the closing '"' of a double-quoted string whose body starts
// at i.
func matchDouble(s string, i int) (int, bool) {
	for i < len(s) {
		switch s[i] {
		case '\\':
			i += 2
			continue
		case '"':
			return i, true
		case '$':
			if i+1 < len(s) && s[i+1] == '(' {
				j, ok := matchParen(s, i+2)
				if !ok {
					return 0, false
				}
				i = j + 1
				continue
			}
		case '`':
			j := i + 1
			for j < len(s) && s[j] != '`' {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(s) {
				return 0, false
			}
			i = j + 1
			continue
		}
		i++
	}
	return 0, false
}

// matchBrace finds the '}' closing a "${" whose body starts at i, or -1.
func matchBrace(s string, i int) int {
	depth := 1
	for i < len(s) {
		switch s[i] {
		case '\\':
			i += 2
			continue
		case '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return -1
			}
			i += j + 2
			continue
		case '"':
			j, ok := matchDouble(s, i+1)
			if !ok {
				return -1
			}
			i = j + 1
			continue
		case '$':
			if i+1 < len(s) && s[i+1] == '{' {
				j := matchBrace(s, i+2)
				if j < 0 {
					return -1
				}
				i = j + 1
				continue
			}
			if i+1 < len(s) && s[i+1] == '(' {
				j, ok := matchParen(s, i+2)
				if !ok {
					return -1
				}
				i = j + 1
				continue
			}
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
		i++
	}
	return -1
}

// nestedSubs returns the bodies of the $(...) and `...` substitutions found in
// text that is not itself a command line (an arithmetic or ${...} body).
func nestedSubs(s string) []string {
	var out []string
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '$' && i+1 < len(s) && s[i+1] == '(':
			if end, ok := matchParen(s, i+2); ok {
				out = append(out, s[i+2:end])
				i = end
			} else {
				out = append(out, s[i:]) // unparsable: let the analyser see (and refuse) it
				return out
			}
		case s[i] == '`':
			if j := strings.IndexByte(s[i+1:], '`'); j >= 0 {
				out = append(out, s[i+1:i+1+j])
				i += j + 1
			} else {
				out = append(out, s[i:])
				return out
			}
		}
	}
	return out
}

func ansiCEnd(s string) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '\'':
			return i
		}
	}
	return -1
}

// decodeANSIC decodes the body of a $'...' string.
func decodeANSIC(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'a':
			b.WriteByte(7)
		case 'b':
			b.WriteByte(8)
		case 'e', 'E':
			b.WriteByte(27)
		case 'f':
			b.WriteByte(12)
		case 'v':
			b.WriteByte(11)
		case '\\', '\'', '"', '?':
			b.WriteByte(s[i])
		case 'x':
			n, used := hexRun(s[i+1:], 2)
			if used == 0 {
				b.WriteString("\\x")
			} else {
				b.WriteByte(byte(n))
				i += used
			}
		case 'u', 'U':
			max := 4
			if s[i] == 'U' {
				max = 8
			}
			n, used := hexRun(s[i+1:], max)
			if used == 0 {
				b.WriteByte('\\')
				b.WriteByte(s[i])
			} else {
				b.WriteRune(rune(n))
				i += used
			}
		case '0', '1', '2', '3', '4', '5', '6', '7':
			n, used := 0, 0
			for used < 3 && i+used < len(s) && s[i+used] >= '0' && s[i+used] <= '7' {
				n = n*8 + int(s[i+used]-'0')
				used++
			}
			b.WriteByte(byte(n))
			i += used - 1
		default:
			b.WriteByte('\\')
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func hexRun(s string, max int) (int, int) {
	n, used := 0, 0
	for used < max && used < len(s) {
		c := s[used]
		var d int
		switch {
		case c >= '0' && c <= '9':
			d = int(c - '0')
		case c >= 'a' && c <= 'f':
			d = int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = int(c-'A') + 10
		default:
			return n, used
		}
		n = n*16 + d
		used++
	}
	return n, used
}
