// Package effect says what a call that reaches a target does to it: read it,
// change it, or act on it in a way that can destroy data or take it over.
//
// The typed capability layer declares this per capability (capability.Effect)
// and its gate holds a mutating capability for an operator's approval and runs
// an intrusive one only with an operator present. The other doors to a target
// (the request tools, the scan's browser, the shell) carry no declaration: what
// they do depends on the call. This package reads it from the call, with the
// same three words, so the same hold can be applied (internal/enforce, effect
// holds).
//
// Every rule here fails towards the hold. A method the reader does not know, a
// browser command it has no entry for, a request whose effective method is
// hidden behind an override: each is classed as changing the target, never as
// read-only.
package effect

import (
	"net/url"
	"sort"
	"strings"
	"unicode"
)

// Class is the effect of one call on the target. The values and their names
// match capability.Effect.
type Class int

const (
	// ReadOnly observes the target without changing its state.
	ReadOnly Class = iota
	// Mutating changes state on the target, or cannot be shown not to.
	Mutating
	// Intrusive can destroy data, take the target over or disrupt it.
	Intrusive
)

func (c Class) String() string {
	switch c {
	case ReadOnly:
		return "read-only"
	case Mutating:
		return "mutating"
	case Intrusive:
		return "intrusive"
	}
	return "unknown"
}

// Max returns the more severe of two classes.
func Max(a, b Class) Class {
	if b > a {
		return b
	}
	return a
}

// SafeMethod reports whether an HTTP method is one a server must not change
// state for (RFC 9110 "safe" methods the HTTP tools can send). m must be upper
// case.
func SafeMethod(m string) bool {
	switch m {
	case "GET", "HEAD", "OPTIONS":
		return true
	}
	return false
}

// HTTP is one HTTP request reduced to what its effect turns on. Method is the
// method as the tool will send it ("" is GET). Body and Headers are the raw
// argument texts: they are searched, never parsed, so a malformed value cannot
// hide anything from the reader.
type HTTP struct {
	Method  string
	URL     string
	Body    string
	Headers string
}

// overrideHeaders are request headers some frameworks read the real method
// from. A request that carries one is acted on as a method this reader cannot
// see.
var overrideHeaders = []string{"x-http-method-override", "x-http-method", "x-method-override"}

// Classify returns the request's class and, for anything but read-only, why.
//
//	GET, HEAD, OPTIONS with no body                     read-only
//	POST, PUT, PATCH, any other method; a body on a
//	  read-only method; a read-only method on a URL
//	  that names a destructive action                   mutating
//	DELETE; a method override (header or _method
//	  field); a state-changing method on a URL that
//	  names a destructive action                        intrusive
func (h HTTP) Classify() (Class, string) {
	class, why, _ := h.ClassifyAction()
	return class, why
}

// ClassifyAction is Classify, and also returns the destructive action word the
// URL names when the class turned on it ("" otherwise). The word is part of what
// an approval covers, so approving one such request does not release another
// that names a different action.
func (h HTTP) ClassifyAction() (class Class, why, action string) {
	m := strings.ToUpper(strings.TrimSpace(h.Method))
	if m == "" {
		m = "GET"
	}
	lowHeaders := strings.ToLower(h.Headers)
	for _, name := range overrideHeaders {
		if strings.Contains(lowHeaders, name) {
			return Intrusive, "it carries a method-override header (" + name + "), so the method the server acts on is not the one sent", ""
		}
	}
	if overrideField(h.URL, h.Body) {
		return Intrusive, "it carries a _method field, so the method the server acts on is not the one sent", ""
	}
	if m == "DELETE" {
		return Intrusive, "DELETE removes data on the target", ""
	}
	word := DestructiveAction(h.URL)
	if !SafeMethod(m) {
		if word != "" {
			return Intrusive, m + ` to a URL that names a destructive action ("` + word + `")`, word
		}
		switch m {
		case "POST", "PUT", "PATCH":
			return Mutating, m + " changes state on the target", ""
		}
		return Mutating, m + " is not a read-only method", ""
	}
	if word != "" {
		return Mutating, `its URL names a destructive action ("` + word + `"), which a server may carry out on a ` + m + " as well", word
	}
	if strings.TrimSpace(h.Body) != "" {
		return Mutating, "it sends a body with " + m + ", which a read-only request has no use for", ""
	}
	return ReadOnly, "", ""
}

// overrideField reports a _method field in the query string or in a body: the
// form field several frameworks take the real method from.
func overrideField(rawURL, body string) bool {
	if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil {
		for k := range u.Query() {
			if strings.EqualFold(k, "_method") {
				return true
			}
		}
	}
	return strings.Contains(strings.ToLower(body), "_method")
}

// destructiveWords are path and action words that name an operation which
// removes or disables something. It is a short list of the plain cases, not a
// model of any application: a destructive endpoint with another name is held
// only by its method.
var destructiveWords = map[string]bool{
	"delete": true, "remove": true, "destroy": true, "drop": true, "purge": true,
	"wipe": true, "erase": true, "truncate": true, "reset": true, "flush": true,
	"clear": true, "shutdown": true, "reboot": true, "restart": true, "kill": true,
	"terminate": true, "uninstall": true, "deactivate": true, "revoke": true,
}

// actionKeys are query fields whose value commonly names the operation.
var actionKeys = map[string]bool{
	"action": true, "cmd": true, "command": true, "op": true, "operation": true,
	"do": true, "task": true, "method": true,
}

// DestructiveAction returns the destructive word a URL names, or "". It looks
// at the words of the path (split at separators and at lower-to-upper case
// changes, after percent-decoding), at the query field names, and at the value
// of a field that names an action. Other query values are data, not operations,
// and are not read: a search for the word "delete" is still a search.
func DestructiveAction(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return ""
	}
	for _, w := range words(u.Path) {
		if destructiveWords[w] {
			return w
		}
	}
	// In the order of the field names, so the same URL always names the same
	// word: the word is part of what an approval covers.
	q := u.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, w := range words(k) {
			if destructiveWords[w] {
				return w
			}
		}
		if actionKeys[strings.ToLower(k)] {
			for _, v := range q[k] {
				for _, w := range words(v) {
					if destructiveWords[w] {
						return w
					}
				}
			}
		}
	}
	return ""
}

// words splits s into lower-case words at every character that is not a letter
// or a digit, and where a lower-case letter is followed by an upper-case one
// (deleteUser, resetPassword).
func words(s string) []string {
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	var prev rune
	for _, r := range s {
		switch {
		case !unicode.IsLetter(r) && !unicode.IsDigit(r):
			flush()
		case unicode.IsUpper(r) && unicode.IsLower(prev):
			flush()
			cur = append(cur, r)
		default:
			cur = append(cur, r)
		}
		prev = r
	}
	flush()
	return out
}

// Browser actions: the groups a browser command falls into. An approval covers
// one group, because the commands in it do the same thing to the page.
const (
	// BrowserInteract is input a user gives a page: a click, typed text, a
	// chosen option, a submitted form.
	BrowserInteract = "interact"
	// BrowserScript is code the call supplies and the page runs.
	BrowserScript = "script"
	// BrowserProbe is the browser's own injection check.
	BrowserProbe = "injection-check"
	// BrowserOpen is a page load whose URL is held for what it names (a
	// destructive action, a method override), as the same URL is when a request
	// tool sends it.
	BrowserOpen = "open"
)

var browserReadOnly = map[string]bool{
	// Opening a page is a GET: what the page then asks for is held at the
	// browser's egress to the engagement scope.
	"launch": true, "goto": true, "new_tab": true, "discover_client_routes": true,
	// Reading what is open.
	"snapshot": true, "scroll": true, "screenshot": true, "get_html": true, "get_cookies": true,
	"get_url": true, "wait": true, "iframe": true, "main_frame": true, "extract_links": true,
	"switch_tab": true,
	// The browser's own state, not the target's.
	"set_cookie": true, "save_session": true, "load_session": true, "list_sessions": true, "close": true,
}

var browserInteract = map[string]bool{"click": true, "type": true, "submit": true, "select": true, "fill_form": true}

// BrowserCommand classifies one browser command. rawURL is the URL the command
// opens, when it opens one. action is the group an approval covers ("" for a
// read-only command).
func BrowserCommand(command, rawURL string) (class Class, action, why string) {
	cmd := strings.ToLower(strings.TrimSpace(command))
	switch {
	case cmd == "":
		// No command, and none the tool can recover: it refuses the call itself.
		return ReadOnly, "", ""
	case browserInteract[cmd]:
		return Mutating, BrowserInteract, "a click, typed input or a submitted form can change state on the target"
	case cmd == "execute_js":
		return Mutating, BrowserScript, "a script run in the page can send any request the page can"
	case cmd == "verify_xss" || cmd == "verify_path_template_xss":
		return Mutating, BrowserProbe, "it injects a test value into the page, which the application may store"
	case browserReadOnly[cmd]:
		if scheme, _, ok := strings.Cut(strings.TrimSpace(rawURL), ":"); ok && strings.EqualFold(scheme, "data") {
			return Mutating, BrowserScript, "it opens a document written in the call itself, whose script can send any request"
		}
		return ReadOnly, "", ""
	}
	return Mutating, cmd, "it is not a browser command this gate knows to be read-only"
}
