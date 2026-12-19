package engagement

import (
	"strings"
	"testing"
)

func TestScopeContains(t *testing.T) {
	cases := []struct {
		name    string
		scope   Scope
		target  string
		want    bool
		reasonH string // substring expected in Reason ("" = don't care)
	}{
		// --- exact hosts ---
		{"exact host", Scope{Targets: []string{"app.example.com"}}, "app.example.com", true, "app.example.com"},
		{"exact host, upper case target", Scope{Targets: []string{"app.example.com"}}, "APP.Example.COM", true, ""},
		{"exact host, URL target", Scope{Targets: []string{"app.example.com"}}, "https://app.example.com/login?x=1", true, ""},
		{"exact host does not cover siblings", Scope{Targets: []string{"app.example.com"}}, "api.example.com", false, "not in the engagement scope"},
		{"exact host does not cover children", Scope{Targets: []string{"app.example.com"}}, "x.app.example.com", false, ""},
		{"suffix lookalike", Scope{Targets: []string{"example.com"}}, "evilexample.com", false, ""},
		{"suffix lookalike 2", Scope{Targets: []string{"example.com"}}, "example.com.evil.test", false, ""},
		{"www is the same site", Scope{Targets: []string{"example.com"}}, "www.example.com", true, ""},
		{"www entry covers apex", Scope{Targets: []string{"www.example.com"}}, "example.com", true, ""},
		{"empty target", Scope{Targets: []string{"example.com"}}, "", false, "cannot read a host"},
		{"empty scope", Scope{}, "example.com", false, "no in-scope target"},
		{"blank-only scope", Scope{Targets: []string{"  ", ""}}, "example.com", false, "no in-scope target"},

		// --- ports ---
		{"unpinned entry covers any port", Scope{Targets: []string{"example.com"}}, "example.com:8443", true, ""},
		{"host:port entry pins", Scope{Targets: []string{"lab.test:3100"}}, "lab.test:3100", true, ""},
		{"host:port entry rejects other port", Scope{Targets: []string{"lab.test:3100"}}, "lab.test:22", false, "port 22 is not one the scope allows"},
		{"host:port entry rejects portless target", Scope{Targets: []string{"lab.test:3100"}}, "lab.test", false, "pins this host to a port"},
		{"host:port entry rejects another port and says which", Scope{Targets: []string{"lab.test:3100"}}, "lab.test:22", false, "port 22 is not one the scope allows"},
		{"URL entry with explicit port pins", Scope{Targets: []string{"http://lab.test:3100"}}, "http://lab.test:3100/rest", true, ""},
		{"URL entry with explicit port rejects other", Scope{Targets: []string{"http://lab.test:3100"}}, "lab.test:3101", false, ""},
		{"URL entry without port is host-level", Scope{Targets: []string{"https://lab.test"}}, "lab.test:8080", true, ""},
		{"scheme default port counts as the pin", Scope{Targets: []string{"lab.test:443"}}, "https://lab.test/", true, ""},
		{"scheme default port mismatch", Scope{Targets: []string{"lab.test:443"}}, "http://lab.test/", false, ""},

		// --- wildcard / domain ---
		{"wildcard covers subdomain", Scope{Targets: []string{"*.example.com"}}, "api.example.com", true, "*.example.com"},
		{"wildcard covers deep subdomain", Scope{Targets: []string{"*.example.com"}}, "a.b.example.com", true, ""},
		{"wildcard covers apex (product semantic)", Scope{Targets: []string{"*.example.com"}}, "example.com", true, ""},
		{"wildcard does not cover lookalike", Scope{Targets: []string{"*.example.com"}}, "evilexample.com", false, ""},
		{"wildcard does not cover suffix-trick", Scope{Targets: []string{"*.example.com"}}, "example.com.evil.test", false, ""},
		{"domain: covers subdomain", Scope{Targets: []string{"domain:example.com"}}, "x.example.com:8080", true, ""},
		{"domain: covers apex", Scope{Targets: []string{"domain:example.com"}}, "https://example.com", true, ""},
		{"domain: with IP is meaningless", Scope{Targets: []string{"domain:203.0.113.7"}}, "203.0.113.7", false, ""},

		// --- addresses ---
		{"exact IP", Scope{Targets: []string{"203.0.113.7"}}, "203.0.113.7", true, ""},
		{"exact IP other", Scope{Targets: []string{"203.0.113.7"}}, "203.0.113.8", false, ""},
		{"IP in URL", Scope{Targets: []string{"203.0.113.7"}}, "http://203.0.113.7:8080/x", true, ""},
		{"CIDR covers", Scope{Targets: []string{"203.0.113.0/24"}}, "203.0.113.200", true, ""},
		{"CIDR excludes outside", Scope{Targets: []string{"203.0.113.0/24"}}, "203.0.114.1", false, ""},
		{"CIDR never matches a name (no DNS)", Scope{Targets: []string{"203.0.113.0/24"}}, "lab.test", false, ""},
		{"name entry never matches an address", Scope{Targets: []string{"lab.test"}}, "203.0.113.7", false, ""},
		{"numeric IPv4 form is read as the client reads it", Scope{Targets: []string{"10.0.0.0/8"}}, "0x0a.1", true, ""},
		{"decimal IPv4 form of loopback is not 10/8", Scope{Targets: []string{"10.0.0.0/8"}}, "2130706433", false, ""},
		{"IPv6 exact", Scope{Targets: []string{"2001:db8::1"}}, "[2001:db8::1]:8443", true, ""},
		{"IPv6 CIDR", Scope{Targets: []string{"2001:db8::/32"}}, "2001:db8:1::5", true, ""},

		// --- parser-disagreement tricks must not widen the scope ---
		{"userinfo does not smuggle a host", Scope{Targets: []string{"allowed.example.com"}}, "http://allowed.example.com@evil.test/", false, ""},
		{"backslash does not smuggle a host", Scope{Targets: []string{"allowed.example.com"}}, `http://evil.test\@allowed.example.com/`, false, ""},
		{"unparseable scope entry matches nothing", Scope{Targets: []string{"http://", "::::"}}, "example.com", false, ""},

		// --- exclusions ---
		{"exclude exact host", Scope{Targets: []string{"*.example.com"}, Exclude: []string{"admin.example.com"}}, "admin.example.com", false, "excluded"},
		{"exclude also covers its subdomains", Scope{Targets: []string{"*.example.com"}, Exclude: []string{"admin.example.com"}}, "x.admin.example.com", false, "excluded"},
		{"exclude leaves siblings", Scope{Targets: []string{"*.example.com"}, Exclude: []string{"admin.example.com"}}, "www.example.com", true, ""},
		{"exclude whole-label pattern", Scope{Targets: []string{"*.example.com"}, Exclude: []string{"staging"}}, "api.staging.example.com", false, "excluded"},
		{"whole-label pattern is not a substring match", Scope{Targets: []string{"*.example.com"}, Exclude: []string{"staging"}}, "staginghost.example.com", true, ""},
		{"exclude glob label pattern", Scope{Targets: []string{"*.example.com"}, Exclude: []string{"dev-*"}}, "dev-api.example.com", false, "excluded"},
		{"exclude glob on the whole host", Scope{Targets: []string{"*.example.com"}, Exclude: []string{"*.internal.example.com"}}, "db.internal.example.com", false, "excluded"},
		{"exclude CIDR", Scope{Targets: []string{"10.0.0.0/8"}, Exclude: []string{"10.1.0.0/16"}}, "10.1.2.3", false, "excluded"},
		{"exclude CIDR leaves the rest", Scope{Targets: []string{"10.0.0.0/8"}, Exclude: []string{"10.1.0.0/16"}}, "10.2.2.3", true, ""},
		{"pinned exclusion covers that port", Scope{Targets: []string{"lab.test"}, Exclude: []string{"lab.test:22"}}, "lab.test:22", false, "excluded"},
		{"pinned exclusion leaves other ports", Scope{Targets: []string{"lab.test"}, Exclude: []string{"lab.test:22"}}, "lab.test:8080", true, ""},
		{"pinned exclusion covers a portless target (a scan would reach it)", Scope{Targets: []string{"lab.test"}, Exclude: []string{"lab.test:22"}}, "lab.test", false, "excluded"},
		{"label patterns never match addresses", Scope{Targets: []string{"10.0.0.0/8"}, Exclude: []string{"10"}}, "10.1.2.3", true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := tc.scope.Contains(tc.target)
			if v.In != tc.want {
				t.Fatalf("Contains(%q) in=%v want %v (reason: %s)", tc.target, v.In, tc.want, v.Reason)
			}
			if v.Reason == "" {
				t.Errorf("Contains(%q): Reason must always be set", tc.target)
			}
			if tc.reasonH != "" && !strings.Contains(v.Reason, tc.reasonH) {
				t.Errorf("Contains(%q) reason %q lacks %q", tc.target, v.Reason, tc.reasonH)
			}
			if v.In && v.Matched == "" {
				t.Errorf("an in-scope verdict must name the entry that admitted it")
			}
		})
	}
}

// A malformed entry may narrow the scope but must never widen it.
func TestScopeContainsMalformedEntriesNeverWiden(t *testing.T) {
	s := Scope{Targets: []string{"lab.test"}, Exclude: []string{"", "  ", "http://"}}
	if !s.Contains("lab.test").In {
		t.Fatal("blank/unparseable exclude entries must be ignored, not exclude everything")
	}
	if s.Contains("other.test").In {
		t.Fatal("scope widened by a malformed exclude entry")
	}
}

func TestEngagementOperational(t *testing.T) {
	auth := &Authorization{AuthorizedBy: "ops", Attestation: "RoE-1"}
	scope := Scope{Targets: []string{"lab.test"}}
	cases := []struct {
		name string
		e    *Engagement
		want bool
	}{
		{"nil", nil, false},
		{"draft but authorized", &Engagement{Status: StatusDraft, Authorization: auth, Scope: scope}, false},
		{"active and authorized", &Engagement{Status: StatusActive, Authorization: auth, Scope: scope}, true},
		{"completed", &Engagement{Status: StatusCompleted, Authorization: auth, Scope: scope}, false},
		{"aborted", &Engagement{Status: StatusAborted, Authorization: auth, Scope: scope}, false},
		{"active, no attestation", &Engagement{Status: StatusActive, Authorization: &Authorization{AuthorizedBy: "ops"}, Scope: scope}, false},
		{"active, no scope", &Engagement{Status: StatusActive, Authorization: auth}, false},
		{"active, no authorization", &Engagement{Status: StatusActive, Scope: scope}, false},
	}
	for _, tc := range cases {
		if got := tc.e.Operational(); got != tc.want {
			t.Errorf("%s: Operational() = %v, want %v", tc.name, got, tc.want)
		}
	}
}
