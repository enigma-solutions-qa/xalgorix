package shellgate

import (
	"regexp"
	"strings"

	"golang.org/x/net/publicsuffix"
)

var (
	urlRe       = regexp.MustCompile("(?i)[a-z][a-z0-9+.\\-]{1,15}://[^\\s'\"<>`]*")
	bracketV6Re = regexp.MustCompile(`\[[0-9A-Fa-f:.]+\](?::\d{1,5})?`)
	splitRe     = regexp.MustCompile("[\\s\"'<>(){},;=&|\\\\!#$^~`]+")
	ipv4Re      = regexp.MustCompile(`^(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?$`)
	cidrRe      = regexp.MustCompile(`^(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}$`)
	ipRangeRe   = regexp.MustCompile(`^[\d*,\-]+(?:\.[\d*,\-]+){3}$`)
	hostPortRe  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.\-]*:\d{1,5}$`)
	fqdnRe      = regexp.MustCompile(`^(?:[A-Za-z0-9_](?:[A-Za-z0-9_\-]*[A-Za-z0-9_])?\.)+[A-Za-z][A-Za-z0-9\-]*\.?$`)
	portListRe  = regexp.MustCompile(`^[0-9,\-]+$`)
	hostCharsRe = regexp.MustCompile(`^[A-Za-z0-9_.\-:\[\]%*,]+$`)
)

// fileExtTLD are real top-level domains that are far more often a file extension
// in a command line (script.py, run.sh, archive.zip, notes.md). A bare word that
// ends in one of them is not read as a host unless the program is a known
// network tool that takes hosts as plain arguments.
var fileExtTLD = set("py sh pl pm md rs gz zip mov so cc ps")

// internalTLD are the non-ICANN suffixes internal networks and labs use.
var internalTLD = set("local internal lan home corp intranet localdomain test example invalid localhost")

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.Fields(s) {
		m[f] = true
	}
	return m
}

// scanDestinations finds the network destinations written inside text (one
// argument, a here-document body, a Python string): URLs, host:port, IPv4/CIDR,
// bracketed IPv6, user@host, and dotted names under a real top-level domain. A
// URL whose authority is built from an expansion cannot be read, and sets
// dynamic. Hosts are returned as written so the scope check sees ports.
func scanDestinations(text string, bareNames bool) (hosts []string, dynamic bool) {
	seen := map[string]bool{}
	add := func(h string) {
		h = strings.TrimSpace(h)
		if h != "" && !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	rest := text
	for _, loc := range urlRe.FindAllStringIndex(text, -1) {
		raw := text[loc[0]:loc[1]]
		scheme := strings.ToLower(raw[:strings.Index(raw, "://")])
		after := raw[strings.Index(raw, "://")+3:]
		rest = rest[:loc[0]] + strings.Repeat(" ", loc[1]-loc[0]) + rest[loc[1]:]
		if scheme == "file" {
			continue
		}
		after = strings.TrimLeft(after, `/\`)
		auth := after
		if j := strings.IndexAny(auth, `/?#\`); j >= 0 {
			auth = auth[:j]
		}
		if strings.ContainsRune(auth, dynMark) {
			dynamic = true
			continue
		}
		if strings.TrimSpace(auth) == "" {
			continue
		}
		add(strings.TrimRight(raw, ".,;:)]}'\""))
	}
	for _, loc := range bracketV6Re.FindAllStringIndex(rest, -1) {
		add(rest[loc[0]:loc[1]])
		rest = rest[:loc[0]] + strings.Repeat(" ", loc[1]-loc[0]) + rest[loc[1]:]
	}
	for _, tok := range splitRe.Split(rest, -1) {
		tok = strings.Trim(tok, ".,:;")
		if tok == "" || strings.ContainsRune(tok, dynMark) {
			continue
		}
		if h, ok := tokenHost(tok, bareNames); ok {
			add(h)
		}
	}
	return hosts, dynamic
}

var schemeStartRe = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.\-]{1,15}://`)

// literalURL reads a word that is a URL whose scheme and authority are literal
// text and whose path or query is built from an expansion (http://host/api/$id).
// What an expansion supplies comes after the authority, so it cannot change which
// host is reached; the destinations returned stop where the expansion starts. A
// word that is not such a URL (an expansion in the scheme, the host, the port or
// the user information, or no URL at all) is not read: ok is false.
func literalURL(text string) (hosts []string, ok bool) {
	loc := schemeStartRe.FindStringIndex(text)
	if loc == nil || !strings.ContainsRune(text, dynMark) || strings.ContainsAny(text, " \t\r\n") {
		// A word with white space in it may be a list that the program splits.
		return nil, false
	}
	after := text[loc[1]:]
	end := strings.IndexAny(after, `/?#\`)
	if end < 0 || strings.ContainsRune(after[:end], dynMark) {
		return nil, false
	}
	found, dyn := scanDestinations(text, true)
	if dyn || len(found) == 0 {
		return nil, false
	}
	for _, h := range found {
		if i := strings.IndexRune(h, dynMark); i >= 0 {
			h = h[:i]
		}
		hosts = append(hosts, h)
	}
	return hosts, true
}

// tokenHost reads one whitespace/punctuation-delimited token as a destination.
func tokenHost(tok string, bareNames bool) (string, bool) {
	if i := strings.LastIndexByte(tok, '@'); i >= 0 {
		tok = tok[i+1:]
	}
	if tok == "" {
		return "", false
	}
	if cidrRe.MatchString(tok) || ipRangeRe.MatchString(tok) && strings.Count(tok, ".") == 3 {
		return tok, true
	}
	path := ""
	if i := strings.IndexByte(tok, '/'); i >= 0 {
		tok, path = tok[:i], tok[i:]
	}
	_ = path
	if tok == "" {
		return "", false
	}
	switch {
	case ipv4Re.MatchString(tok):
		return tok, true
	case hostPortRe.MatchString(tok):
		host := tok[:strings.LastIndexByte(tok, ':')]
		if portListRe.MatchString(host) && !strings.Contains(host, ".") {
			return "", false // 12:30, 80:443 — not a host
		}
		return tok, true
	}
	// scp-style host:path (no digits-only tail) — keep the host.
	if i := strings.IndexByte(tok, ':'); i > 0 && !strings.Contains(tok[i+1:], ":") {
		tok = tok[:i]
	}
	if tok == "localhost" {
		return tok, true
	}
	if !fqdnRe.MatchString(tok) {
		return "", false
	}
	name := strings.ToLower(strings.TrimSuffix(tok, "."))
	suffix, icann := publicsuffix.PublicSuffix(name)
	last := name[strings.LastIndexByte(name, '.')+1:]
	switch {
	case suffix == name:
		return "", false // a bare suffix (".com") is not a host
	case icann, internalTLD[last], strings.Contains(suffix, "."):
	default:
		return "", false
	}
	if !bareNames && fileExtTLD[last] {
		return "", false
	}
	return tok, true
}

// positionalCandidate reads a plain positional argument of a network tool as a
// destination: any name that is not obviously a port, a path or a flag value is
// one, including single-label names (juice-shop, router) that no pattern could
// tell from a word.
func positionalCandidate(text string) (string, bool) {
	t := strings.TrimSpace(text)
	if t == "" || t == "-" || strings.HasPrefix(t, "-") {
		return "", false
	}
	if allDigits(t) {
		if len(t) <= 5 {
			return "", false // a port
		}
		return t, true // a decimal-encoded address (curl http://3232235777/)
	}
	if portListRe.MatchString(t) && !strings.Contains(t, ".") && len(t) <= 24 {
		return "", false // a port list
	}
	if strings.HasPrefix(t, "/") || strings.HasPrefix(t, "./") || strings.HasPrefix(t, "../") || strings.HasPrefix(t, "~") {
		return "", false
	}
	if strings.ContainsAny(t, " \t\n") {
		return "", false
	}
	t = strings.TrimPrefix(t, "@")
	if i := strings.LastIndexByte(t, '@'); i >= 0 {
		t = t[i+1:]
	}
	if cidrRe.MatchString(t) {
		return t, true
	}
	if strings.Contains(t, "://") {
		return t, true
	}
	if i := strings.IndexByte(t, '/'); i >= 0 {
		t = t[:i]
	}
	if i := strings.IndexByte(t, ':'); i > 0 && !strings.Contains(t[i+1:], ":") && !allDigits(t[i+1:]) {
		t = t[:i] // host:path
	}
	if t == "" || !hostCharsRe.MatchString(t) {
		return "", false
	}
	return t, true
}

func allDigits(s string) bool {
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
