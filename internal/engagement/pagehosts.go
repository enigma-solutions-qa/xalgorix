package engagement

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
)

// Page-dependency hosts.
//
// A page chooses its own destinations: the scripts, styles, fonts and frames it
// pulls in, the redirects it follows, the requests its scripts make. The scan's
// browser is held to the engagement scope, so a page that loads its framework
// from a CDN does not render, and a sign-in that goes through a third party is
// refused, unless that host is named as a target, which also lets every tool
// attack it.
//
// Engagement.PageHosts is the narrower grant: hosts the scan's BROWSER may
// connect to when a page asks for them. They are not targets. Scope.Contains
// never reads them, so no typed capability, shell command, request tool or
// browser navigation can be aimed at one. The only code that honours them is the
// check on what a page asks the browser for (enforce.JudgePageDestination, at the
// browser's egress proxy).
//
// Entry syntax (Engagement.PageHosts):
//
//	cdn.example.net        that host, on the web ports 80 and 443 only
//	cdn.example.net:8443   that host, on that port only
//
// A host is matched exactly: no wildcard, no subdomains, no "www." equivalence,
// no address, no scheme or path. What the grant cannot do is limit what a page
// sends: a script running in a page may send any request to a listed host, and
// over HTTPS the egress proxy sees the host name and nothing else.

// MaxPageHosts is the most page-dependency hosts one engagement may list. A
// longer list is not honoured at all.
const MaxPageHosts = 20

// maxPageHostLen is the longest host name DNS allows, and maxPageHostLabelLen
// the longest label (the part between two dots).
const (
	maxPageHostLen      = 253
	maxPageHostLabelLen = 63
)

// pageHostName is a DNS host name: dot-separated labels of letters, digits,
// hyphens and underscores, none starting or ending with a hyphen.
var pageHostName = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$`)

// pageHost is one parsed page-dependency entry.
type pageHost struct {
	host string
	port string // "" = the web ports (80 and 443)
}

func (p pageHost) String() string {
	if p.port == "" {
		return p.host
	}
	return net.JoinHostPort(p.host, p.port)
}

// ports are the ports the entry lets the browser connect to.
func (p pageHost) ports() []string {
	if p.port == "" {
		return []string{"80", "443"}
	}
	return []string{p.port}
}

func (p pageHost) allows(host, port string) bool {
	if host != p.host {
		return false
	}
	for _, allowed := range p.ports() {
		if port == allowed {
			return true
		}
	}
	return false
}

// parsePageHost reads one entry. The error says what is wrong with it in terms
// an operator can act on.
func parsePageHost(raw string) (pageHost, error) {
	s := strings.TrimSpace(raw)
	shown := strconv.Quote(s)
	switch {
	case s == "":
		return pageHost{}, errors.New("an entry is empty")
	case len(s) > maxPageHostLen+len(":65535"):
		return pageHost{}, errors.New("an entry is longer than a host name can be")
	}
	// A browser asks for a name in ASCII, an internationalized one in its xn--
	// form, so that is how a name is listed. This comes before the entry is
	// lower-cased: Unicode case mapping never decides what an entry means.
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return pageHost{}, fmt.Errorf("%s has non-ASCII characters: write the name as the browser requests it (its xn-- form)", shown)
		}
	}
	s = strings.ToLower(s)
	switch {
	case strings.Contains(s, "://"):
		return pageHost{}, fmt.Errorf("%s is a URL: write the host name only, such as cdn.example.net", shown)
	case strings.ContainsAny(s, "*?"):
		return pageHost{}, fmt.Errorf("%s is a pattern: each host is named exactly, wildcards are not accepted", shown)
	case strings.HasPrefix(s, "domain:"):
		return pageHost{}, fmt.Errorf("%s names a whole domain: each host is named exactly", shown)
	case strings.ContainsAny(s, `/\#@`):
		return pageHost{}, fmt.Errorf("%s is not a host name: write the host only, without a path or a user name", shown)
	case strings.ContainsAny(s, "[]"):
		return pageHost{}, fmt.Errorf("%s is an address: a page-dependency host is given by name", shown)
	case strings.Count(s, ":") > 1:
		return pageHost{}, fmt.Errorf("%s is not a host name: write the host, or host:port", shown)
	}

	p := pageHost{host: s}
	if i := strings.IndexByte(s, ':'); i >= 0 {
		p.host = s[:i]
		port := s[i+1:]
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return pageHost{}, fmt.Errorf("%s has an invalid port: use a number from 1 to 65535", shown)
		}
		p.port = port
	}
	p.host = strings.TrimSuffix(p.host, ".")
	switch {
	case p.host == "":
		return pageHost{}, fmt.Errorf("%s names no host", shown)
	case len(p.host) > maxPageHostLen:
		return pageHost{}, errors.New("an entry is longer than a host name can be")
	case net.ParseIP(p.host) != nil || scopeguard.LooksNumericIPv4(p.host):
		return pageHost{}, fmt.Errorf("%s is an address: a page-dependency host is given by name", shown)
	case hasLongLabel(p.host):
		return pageHost{}, fmt.Errorf("%s is not a host name: a part between dots is longer than %d characters", shown, maxPageHostLabelLen)
	case !pageHostName.MatchString(p.host):
		return pageHost{}, fmt.Errorf("%s is not a host name: use letters, digits, hyphens and dots only", shown)
	}
	// The name must mean one thing to every client: each destination the entry
	// allows has to be read, by the reading the scope matcher uses, as the host
	// that was written. ("http" would not be: "http:80" reads as a URL.)
	for _, port := range p.ports() {
		readings := scopeguard.ReadingHosts(net.JoinHostPort(p.host, port))
		if len(readings) == 0 {
			return pageHost{}, fmt.Errorf("%s cannot be read as a host name", shown)
		}
		for _, h := range readings {
			if h != p.host {
				return pageHost{}, fmt.Errorf("%s cannot be read as one host name", shown)
			}
		}
	}
	return p, nil
}

func hasLongLabel(host string) bool {
	for _, label := range strings.Split(host, ".") {
		if len(label) > maxPageHostLabelLen {
			return true
		}
	}
	return false
}

// NormalizePageHosts validates an operator's page-dependency list and returns it
// in the form it is stored: lower case, without a trailing dot, blanks and
// duplicates dropped, order kept. It returns an error, and no list, when any
// entry is not an exact host name (with an optional port) or when there are more
// than MaxPageHosts.
func NormalizePageHosts(raw []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, r := range raw {
		if strings.TrimSpace(r) == "" {
			continue
		}
		p, err := parsePageHost(r)
		if err != nil {
			return nil, err
		}
		if c := p.String(); !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	if len(out) > MaxPageHosts {
		return nil, fmt.Errorf("%d hosts are listed and at most %d are accepted", len(out), MaxPageHosts)
	}
	return out, nil
}

// CheckPageHosts reports the first page-dependency host that the scope makes
// misleading or useless, so a launch can refuse it instead of recording a grant
// that does not mean what the operator thinks:
//
//   - a host the scope already holds as a target. The browser can already load
//     from it, and every tool can attack it, which is the opposite of what
//     listing it as a page dependency says;
//   - a host an exclusion covers. An exclusion always wins, so the browser could
//     never load from it.
//
// hosts must be a list NormalizePageHosts returned.
func (s Scope) CheckPageHosts(hosts []string) error {
	for _, raw := range hosts {
		p, err := parsePageHost(raw)
		if err != nil {
			return err
		}
		for _, port := range p.ports() {
			dest := net.JoinHostPort(p.host, port)
			tgt, ok := readTarget(dest)
			if !ok {
				return fmt.Errorf("%s cannot be read as a host name", strconv.Quote(raw))
			}
			if _, pattern, hit := s.excludes(tgt); hit {
				return fmt.Errorf("%s is excluded from the scope (%s), and an exclusion always wins: the browser could never load from it. Remove it from the page-dependency hosts or drop the exclusion", raw, pattern)
			}
			if v := s.Contains(dest); v.In {
				return fmt.Errorf("%s is already a target (%s on port %s is %s): the browser can load from it, and every tool may attack it. A page-dependency host is one that must not be attacked, so it cannot also be a target. Remove it from one of the two", raw, p.host, port, v.Reason)
			}
		}
	}
	return nil
}

// PageDependency reports whether the scan's browser may connect to destination
// because the engagement lists its host as a page dependency. destination is the
// "host:port" a page asked for, as it was requested and before any DNS lookup.
//
// It answers one question only and must be used for that one: what a page asks
// the scan's browser for. It says nothing about targets, and a caller that judges
// a tool call's own destination must not consult it.
//
// It never widens on a doubt: a destination that names no port, a host an
// exclusion covers, a destination two clients would read differently, an entry
// that does not parse and a list longer than MaxPageHosts all match nothing.
func (e *Engagement) PageDependency(destination string) Verdict {
	if e == nil || len(e.PageHosts) == 0 {
		return Verdict{Reason: "the engagement lists no page-dependency host"}
	}
	if len(e.PageHosts) > MaxPageHosts {
		return Verdict{Reason: "the engagement lists more page-dependency hosts than are accepted (" + strconv.Itoa(MaxPageHosts) + "), so none is honoured"}
	}
	tgt, ok := readTarget(destination)
	if !ok {
		return Verdict{Reason: "cannot read a host from destination " + strconv.Quote(strings.TrimSpace(destination))}
	}
	if tgt.port == "" {
		return Verdict{Reason: "destination " + strconv.Quote(strings.TrimSpace(destination)) + " names no port"}
	}
	if h, pattern, hit := e.Scope.excludes(tgt); hit {
		return Verdict{Reason: "target " + h + " is excluded from the engagement scope (" + pattern + ")"}
	}
	var entries []pageHost
	for _, raw := range e.PageHosts {
		if p, err := parsePageHost(raw); err == nil {
			entries = append(entries, p)
		}
	}
	matched := ""
	for _, h := range tgt.hosts {
		hit := ""
		for _, p := range entries {
			if p.allows(h, tgt.port) {
				hit = p.String()
				break
			}
		}
		if hit == "" {
			return Verdict{Reason: h + " on port " + tgt.port + " is not a page-dependency host of the engagement"}
		}
		matched = hit
	}
	return Verdict{In: true, Matched: matched, Reason: "page dependency via " + matched}
}
