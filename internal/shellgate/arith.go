package shellgate

import "strings"

// Bash evaluates arithmetic, array subscripts and a few other expansions by
// re-reading the text they are given as an expression, and an expression can hold
// a command substitution: with x='a[$(cmd)]', $((x)), ${arr[x]}, [[ x -eq 1 ]],
// let x, declare -i and ${!x} all run cmd, although "cmd" appears in the command
// line only inside single quotes where a reader takes it for data. A static
// reader cannot follow that, so every context that evaluates a value is accepted
// only when the value is a literal number.

const arithRefusal = "an arithmetic expression that is not a plain number is evaluated by the shell and can run a command hidden in a variable or array index"

// arithEnd reads a "((" / "$((" whose body starts at s[from]. bash takes it as
// arithmetic only when the parenthesis that closes the inner "(" is followed at
// once by another ")". It returns the end of the body, the offset just past the
// closing "))", and whether the text is arithmetic at all.
func arithEnd(s string, from int) (bodyEnd, closeEnd int, ok bool) {
	depth := 1
	for i := from; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return 0, 0, false
			}
			i += j + 1
		case '"':
			j, good := matchDouble(s, i+1)
			if !good {
				return 0, 0, false
			}
			i = j
		case '`':
			j := i + 1
			for j < len(s) && s[j] != '`' {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(s) {
				return 0, 0, false
			}
			i = j
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				if i+1 < len(s) && s[i+1] == ')' {
					return i, i + 2, true
				}
				return 0, 0, false
			}
		}
	}
	return 0, 0, false
}

// arithSafe reports whether an arithmetic body is made only of numbers and
// operators: nothing in it is looked up, expanded or evaluated further.
func arithSafe(body string) bool {
	i := 0
	for i < len(body) {
		c := body[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n':
			i++
		case strings.IndexByte("+-*/%<>=!&|^~?:(),", c) >= 0:
			i++
		case isAlnumByte(c) || c == '#' || c == '_' || c == '@':
			j := i
			for j < len(body) && (isAlnumByte(body[j]) || body[j] == '#' || body[j] == '_' || body[j] == '@') {
				j++
			}
			if !numberToken(body[i:j]) {
				return false
			}
			i = j
		default:
			return false
		}
	}
	return true
}

func isAlnumByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// numberToken accepts 12, 0x1f and 2#101.
func numberToken(t string) bool {
	if t == "" {
		return false
	}
	allDec := func(s string) bool {
		if s == "" {
			return false
		}
		for i := 0; i < len(s); i++ {
			if s[i] < '0' || s[i] > '9' {
				return false
			}
		}
		return true
	}
	if allDec(t) {
		return true
	}
	if len(t) > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X') {
		for i := 2; i < len(t); i++ {
			c := t[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
		return true
	}
	if i := strings.IndexByte(t, '#'); i > 0 {
		if !allDec(t[:i]) {
			return false
		}
		for _, c := range []byte(t[i+1:]) {
			if !isAlnumByte(c) {
				return false
			}
		}
		return i+1 < len(t)
	}
	return false
}

// subscriptsSafe reports whether every [..] group in text holds a plain number
// (or @ / *), so evaluating it as an array index cannot run anything.
func subscriptsSafe(text string) bool {
	for i := 0; i < len(text); i++ {
		if text[i] != '[' {
			continue
		}
		j := strings.IndexByte(text[i+1:], ']')
		if j < 0 {
			return false
		}
		sub := text[i+1 : i+1+j]
		if sub != "@" && sub != "*" && !arithSafe(sub) {
			return false
		}
		i += j + 1
	}
	return true
}

// paramRisk reports why a ${...} expansion body is evaluated in a way the gate
// cannot follow, or "" when it is plain.
func paramRisk(body string) string {
	if strings.HasSuffix(body, "@P") {
		return "${var@P} expands prompt escapes and runs command substitutions found in the value"
	}
	if strings.HasPrefix(body, "!") {
		rest := body[1:]
		listing := strings.HasSuffix(rest, "*") || strings.HasSuffix(rest, "@") || strings.HasSuffix(rest, "[@]") || strings.HasSuffix(rest, "[*]")
		if !listing {
			return "${!var} evaluates the value of a variable as another variable's name, which can carry an array index that runs a command"
		}
	}
	name := strings.TrimLeft(body, "!#")
	i := 0
	for i < len(name) && (name[i] == '_' || isAlnumByte(name[i])) {
		i++
	}
	rest := name[i:]
	if strings.HasPrefix(rest, "[") {
		j := strings.IndexByte(rest, ']')
		if j < 0 {
			return "an array index that is not closed"
		}
		sub := rest[1:j]
		if sub != "@" && sub != "*" && !arithSafe(sub) {
			return arithRefusal
		}
		rest = rest[j+1:]
	}
	if strings.HasPrefix(rest, ":") && len(rest) > 1 && strings.IndexByte("-=+?", rest[1]) < 0 {
		// ${var:offset:length}: both are arithmetic expressions.
		for _, part := range strings.SplitN(rest[1:], ":", 2) {
			if !arithSafe(part) {
				return arithRefusal
			}
		}
	}
	return ""
}
