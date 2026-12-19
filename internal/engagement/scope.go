package engagement

import (
	"net"
	"path"
	"strconv"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
)

// Verdict is the outcome of testing one target against a Scope.
type Verdict struct {
	In      bool   // the target lies inside the scope
	Matched string // the scope entry that admitted it (set only when In)
	Reason  string // operator-readable explanation; always set
}

// Contains reports whether target lies inside the scope. It is the deterministic
// scope check the execution layer consults before a capability touches a target;
// it never consults DNS, so a name an attacker controls cannot talk its way in.
//
// Entry syntax (Scope.Targets):
//
//	example.com          exactly that host (www.example.com is the same site)
//	example.com:8443     that host on that port only (a port pins the entry)
//	https://example.com  the host; an explicit port in the URL pins it
//	*.example.com        example.com and every subdomain (product wildcard form)
//	domain:example.com   example.com and every subdomain
//	203.0.113.7          exactly that address
//	203.0.113.0/24       every address in the range (IP targets only)
//
// Scope.Exclude uses the same syntax, plus the wildcard-scan pattern forms
// ("staging", "dev-*": a whole label, or a glob over the host or one label). An
// exclusion always wins, and an excluded host also excludes its subdomains.
//
// A target is read the way every client may read it (scopeguard.ReadingHosts: a
// backslash, userinfo, numeric IPv4 forms, full-width digits). It is in scope
// only when EVERY reading is, so a URL that two parsers disagree about cannot be
// aimed at an out-of-scope host while an in-scope one is shown.
//
// An entry that cannot be parsed matches nothing: a malformed scope entry can
// narrow the scope but never widen it.
func (s Scope) Contains(target string) Verdict {
	if !s.NonEmpty() {
		return Verdict{Reason: "the engagement scope has no in-scope target"}
	}
	tgt, ok := readTarget(target)
	if !ok {
		return Verdict{Reason: "cannot read a host from target " + strconv.Quote(strings.TrimSpace(target))}
	}

	// Exclusions first, against every reading.
	if h, pattern, hit := s.excludes(tgt); hit {
		return Verdict{Reason: "target " + h + " is excluded from the engagement scope (" + pattern + ")"}
	}

	var entries []entry
	for _, raw := range s.Targets {
		if e, parsed := parseEntry(raw); parsed {
			entries = append(entries, e)
		}
	}
	matched := ""
	for _, h := range tgt.hosts {
		hit := ""
		for _, e := range entries {
			if e.matches(h, tgt.port, false) {
				hit = e.raw
				break
			}
		}
		if hit == "" {
			why := "target " + h + " is not in the engagement scope"
			if entriesNameHost(entries, h) {
				if tgt.port != "" {
					why += " (port " + tgt.port + " is not one the scope allows for that host)"
				} else {
					why += " (the scope pins this host to a port, and this call names none: it would reach every port)"
				}
			}
			return Verdict{Reason: why}
		}
		matched = hit
	}
	return Verdict{In: true, Matched: matched, Reason: "in scope via " + matched}
}

// excludes reports whether an exclusion covers any reading of tgt, and if so the
// host and the exclusion that matched. It is the one exclusion test: Contains
// applies it to a target, PageDependency to what a page asks the browser for.
func (s Scope) excludes(tgt scopedTarget) (host, pattern string, hit bool) {
	for _, raw := range s.Exclude {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		e, parsed := parseEntry(raw)
		for _, h := range tgt.hosts {
			if (parsed && e.matches(h, tgt.port, true)) || labelPatternMatches(h, raw) {
				return h, strings.TrimSpace(raw), true
			}
		}
	}
	return "", "", false
}

// target is one target string reduced to what scope matching needs.
type scopedTarget struct {
	hosts []string // canonical hosts, one per way a client may read the target
	port  string   // the port a client would connect to; "" when unknown
}

func readTarget(raw string) (scopedTarget, bool) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return scopedTarget{}, false
	}
	seen := map[string]bool{}
	var hosts []string
	for _, h := range scopeguard.ReadingHosts(t) {
		if h != "" && !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 {
		return scopedTarget{}, false
	}
	return scopedTarget{hosts: hosts, port: portOf(t, true)}, true
}

// portOf returns the port written in t (a URL, host:port or [v6]:port), or, when
// withDefault is set and t is a URL without one, its scheme's default port.
func portOf(raw string, withDefault bool) string {
	t := strings.TrimSpace(raw)
	scheme := ""
	if i := strings.Index(t, "://"); i > 0 {
		scheme = strings.ToLower(t[:i])
		t = t[i+3:]
	}
	if j := strings.IndexAny(t, `/?#\`); j >= 0 {
		t = t[:j]
	}
	if j := strings.LastIndexByte(t, '@'); j >= 0 {
		t = t[j+1:]
	}
	if _, p, err := net.SplitHostPort(t); err == nil && p != "" {
		return p
	}
	if withDefault {
		switch scheme {
		case "http", "ws":
			return "80"
		case "https", "wss":
			return "443"
		}
	}
	return ""
}

// entry is one parsed scope entry.
type entry struct {
	raw    string
	domain bool       // the host and everything below it
	host   string     // canonical host (or domain for domain entries)
	ip     net.IP     // an exact address
	cidr   *net.IPNet // an address range
	port   string     // "" = any port
}

func parseEntry(raw string) (entry, bool) {
	e := entry{raw: strings.TrimSpace(raw)}
	s := strings.ToLower(e.raw)
	switch {
	case strings.HasPrefix(s, "domain:"):
		e.domain = true
		s = strings.TrimSpace(strings.TrimPrefix(s, "domain:"))
	case strings.HasPrefix(s, "*."):
		e.domain = true
		s = strings.TrimPrefix(s, "*.")
	}
	if s == "" {
		return e, false
	}
	if !e.domain && !strings.Contains(s, "://") && strings.Contains(s, "/") {
		if _, n, err := net.ParseCIDR(s); err == nil {
			e.cidr = n
			return e, true
		}
	}
	readings := scopeguard.ReadingHosts(s)
	uniq := map[string]bool{}
	for _, h := range readings {
		if h != "" {
			uniq[h] = true
		}
	}
	if len(uniq) != 1 {
		return e, false // unreadable, or read two ways: matches nothing
	}
	for h := range uniq {
		e.host = h
	}
	e.port = portOf(s, false)
	if ip := net.ParseIP(e.host); ip != nil {
		if e.domain {
			return e, false // "domain:203.0.113.7" names no domain
		}
		e.ip = ip
	}
	return e, true
}

// matches reports whether the entry covers host:port. exclusion switches to the
// wider reading used for exclusions: a host entry also covers its subdomains, and
// a port-pinned entry also covers a target that names no port (a scan of it would
// reach the excluded port).
func (e entry) matches(host, port string, exclusion bool) bool {
	if e.port != "" && e.port != port && !(exclusion && port == "") {
		return false
	}
	hostIP := net.ParseIP(host)
	switch {
	case e.cidr != nil:
		return hostIP != nil && e.cidr.Contains(hostIP)
	case e.ip != nil:
		return hostIP != nil && e.ip.Equal(hostIP)
	case hostIP != nil:
		return false // a name entry never matches an address (no DNS here)
	case e.domain:
		return host == e.host || strings.HasSuffix(host, "."+e.host)
	case exclusion:
		return host == e.host || strings.HasSuffix(host, "."+e.host)
	default:
		return host == e.host || strings.TrimPrefix(host, "www.") == strings.TrimPrefix(e.host, "www.")
	}
}

// entriesNameHost reports whether any entry covers host on some port, to tell an
// operator "wrong port" apart from "unknown host".
func entriesNameHost(entries []entry, host string) bool {
	for _, e := range entries {
		if e.port != "" && e.matches(host, e.port, false) {
			return true
		}
	}
	return false
}

// labelPatternMatches is the wildcard-scan exclusion pattern: a pattern with a
// glob metacharacter (*, ?, [) is matched against the whole host and against each
// dot-separated label; one without is a whole-label match ("staging" covers
// staging.example.com and api.staging.example.com, not staginghost.example.com).
// It mirrors the web layer's subdomainMatchesExclusion so a pattern an operator
// already uses to skip subdomains is honoured identically at execution time.
func labelPatternMatches(host, pattern string) bool {
	p := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(pattern)), ".")
	if host == "" || p == "" || strings.ContainsAny(p, "/:@") || net.ParseIP(host) != nil {
		return false
	}
	labels := strings.Split(host, ".")
	if strings.ContainsAny(p, "*?[") {
		if ok, err := path.Match(p, host); err == nil && ok {
			return true
		}
		for _, l := range labels {
			if ok, err := path.Match(p, l); err == nil && ok {
				return true
			}
		}
		return false
	}
	for _, l := range labels {
		if l == p {
			return true
		}
	}
	return false
}
