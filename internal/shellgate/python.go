package shellgate

import (
	"strings"
)

// AnalyzePython reads a Python program the way Analyze reads a command line.
// Python is never provably local (it can open a socket or load a module in more
// ways than a reader can follow), so the result always carries an Unrecognized
// entry; what it adds is the literal destinations, and the reasons a program is
// refused even for an authorized scan: it starts a process, loads code
// dynamically, or uses a network library with no literal target.
func AnalyzePython(code string) Result {
	a := &analyzer{}
	if len(code) > maxCommandBytes {
		a.opaque("the program is too long to analyse")
		return a.res
	}
	end := a.begin("python", RunPython, nil)
	a.python(code)
	end()
	return a.res
}

type pyTok struct {
	kind byte // 'i' identifier, 's' string, 'f' f-string, '.' attribute dot
	s    string
}

// pyBanned identifiers start a process, load code dynamically, or change file
// modes (which would let a later command run something that was written here).
var pyBanned = set("subprocess system popen execl execle execlp execlpe execv execve execvp execvpe spawnl spawnle spawnlp spawnlpe spawnv spawnve spawnvp spawnvpe posix_spawn posix_spawnp startfile fork forkpty pty pexpect ptyprocess plumbum delegator envoy commands popen2 popen3 ctypes cffi __import__ importlib imp runpy eval exec compile execfile __builtins__ builtins globals locals vars getattr setattr delattr breakpoint code codeop pdb chmod fchmod lchmod symlink shutil tarfile webbrowser sh pwn invoke fabric pymetasploit3")

var pyAllowedDunder = set("__name__ __main__ __file__ __doc__ __init__ __str__ __repr__ __len__ __iter__ __next__ __enter__ __exit__ __call__ __eq__ __hash__ __getitem__ __setitem__ __contains__ __version__ __all__ __future__")

// pyNetLibs are modules and functions that open network connections.
var pyNetLibs = set("requests httpx aiohttp socket ssl websocket websockets ftplib telnetlib smtplib poplib imaplib paramiko scapy pysnmp impacket nclib socks pycurl treq mechanize selenium playwright asyncssh netmiko pymysql psycopg2 pymongo redis ldap3 smbprotocol open_connection create_connection urlopen urlretrieve xmlrpc dns nmap masscan shodan censys")

var pyUrllibNet = set("request urlopen urlretrieve URLopener FancyURLopener build_opener install_opener HTTPHandler")

func (a *analyzer) python(code string) {
	a.res.Python = true
	a.unrecognized("python code")
	toks := pyTokens(code)

	idents := map[string]bool{}
	for i, t := range toks {
		if t.kind == 'x' || t.kind == 'u' {
			if t.kind == 'x' {
				a.opaque("python code uses a non-ASCII identifier, which Python normalizes to another name")
			} else {
				a.opaque("python code has an f-string expression the gate cannot follow")
			}
			continue
		}
		if t.kind != 'i' {
			continue
		}
		idents[t.s] = true
		switch {
		case pyBanned[t.s]:
			a.opaque("python code uses " + t.s + ", which can start a process, load code dynamically or change file modes")
		case strings.HasPrefix(t.s, "__") && strings.HasSuffix(t.s, "__") && !pyAllowedDunder[t.s]:
			a.opaque("python code uses " + t.s + ", which can reach internals the gate cannot read")
		}
		if t.s == "os" && i+2 < len(toks) && toks[i+1].kind == '.' && toks[i+2].kind == 'i' {
			switch toks[i+2].s {
			case "open", "mkfifo", "mknod", "umask", "setuid", "setgid", "kill", "killpg", "putenv":
				a.opaque("python code uses os." + toks[i+2].s + ", which can create an executable or change the environment")
			}
		}
	}

	usesNet := false
	for id := range idents {
		if pyNetLibs[id] {
			usesNet = true
		}
	}
	if idents["urllib"] || idents["urllib2"] || idents["urllib3"] {
		if idents["urllib2"] || idents["urllib3"] {
			usesNet = true
		}
		for id := range pyUrllibNet {
			if idents[id] {
				usesNet = true
			}
		}
	}
	if idents["http"] && (idents["client"] || idents["HTTPConnection"] || idents["HTTPSConnection"]) {
		usesNet = true
	}
	if !usesNet {
		return
	}

	found := 0
	for _, t := range toks {
		if t.kind != 's' && t.kind != 'f' {
			continue
		}
		hosts, dyn := scanDestinations(t.s, false)
		for _, h := range hosts {
			found++
			a.host(h)
		}
		if dyn {
			a.opaque("python code builds a destination at run time")
		}
	}
	if found == 0 && len(a.res.Opaque) == 0 {
		a.opaque("python code uses a network library but names no literal destination, so the gate cannot read where it connects")
	}
}

// pyTokens is a small Python tokenizer: identifiers and string literals outside
// comments, with {expression} parts of f-strings turned into dynMark in the
// string text and their identifiers scanned as code.
func pyTokens(src string) []pyTok {
	var out []pyTok
	i := 0
	for i < len(src) {
		c := src[i]
		switch {
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '"' || c == '\'':
			text, n := pyString(src[i:])
			out = append(out, pyTok{kind: 's', s: text})
			i += n
		case isPyIdentStart(c):
			j := i
			for j < len(src) && isPyIdentPart(src[j]) {
				j++
			}
			word := src[i:j]
			if hasNonASCII(word) {
				out = append(out, pyTok{kind: 'x', s: word})
				i = j
				continue
			}
			// A string prefix (r, b, u, f, rb, fr ...) is part of the literal.
			if j < len(src) && (src[j] == '"' || src[j] == '\'') && len(word) <= 2 && isStringPrefix(word) {
				raw := strings.ContainsAny(word, "rR")
				text, n := pyString(src[j:])
				if strings.ContainsAny(word, "fF") {
					lit, exprs, closed := splitFString(text)
					out = append(out, pyTok{kind: 'f', s: lit})
					if !closed {
						out = append(out, pyTok{kind: 'u'})
					}
					for _, ex := range exprs {
						out = append(out, pyTokens(ex)...)
					}
				} else {
					_ = raw
					out = append(out, pyTok{kind: 's', s: text})
				}
				i = j + n
				continue
			}
			out = append(out, pyTok{kind: 'i', s: word})
			i = j
		case c == '.':
			out = append(out, pyTok{kind: '.'})
			i++
		default:
			i++
		}
	}
	return out
}

func isPyIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}

func isPyIdentPart(c byte) bool { return isPyIdentStart(c) || (c >= '0' && c <= '9') }

func isStringPrefix(w string) bool {
	switch strings.ToLower(w) {
	case "r", "u", "b", "f", "br", "rb", "fr", "rf":
		return true
	}
	return false
}

// pyString reads the string literal at the start of s (which begins with a quote)
// and returns its text and the number of bytes consumed.
func pyString(s string) (string, int) {
	q := s[0]
	triple := len(s) >= 3 && s[1] == q && s[2] == q
	i := 1
	if triple {
		i = 3
	}
	start := i
	for i < len(s) {
		if s[i] == '\\' {
			i += 2
			continue
		}
		if triple {
			if i+2 < len(s) && s[i] == q && s[i+1] == q && s[i+2] == q {
				return s[start:i], i + 3
			}
		} else if s[i] == q {
			return s[start:i], i + 1
		} else if s[i] == '\n' {
			return s[start:i], i // an unterminated literal ends at the line
		}
		i++
	}
	if start > len(s) {
		start = len(s)
	}
	return s[start:], len(s)
}

// splitFString returns the literal text of an f-string body with each {expr}
// replaced by dynMark, and the expressions themselves.
func splitFString(body string) (string, []string, bool) {
	closed := true
	var lit strings.Builder
	var exprs []string
	for i := 0; i < len(body); i++ {
		c := body[i]
		switch {
		case c == '{' && i+1 < len(body) && body[i+1] == '{':
			lit.WriteByte('{')
			i++
		case c == '}' && i+1 < len(body) && body[i+1] == '}':
			lit.WriteByte('}')
			i++
		case c == '{':
			depth := 1
			j := i + 1
			for j < len(body) && depth > 0 {
				switch body[j] {
				case '{':
					depth++
				case '}':
					depth--
				}
				j++
			}
			end := j
			if depth == 0 {
				end = j - 1
			} else {
				closed = false
			}
			exprs = append(exprs, body[i+1:end])
			lit.WriteRune(dynMark)
			i = j - 1
		default:
			lit.WriteByte(c)
		}
	}
	return lit.String(), exprs, closed
}

func hasNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}
