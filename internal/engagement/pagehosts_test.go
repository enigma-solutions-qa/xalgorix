package engagement

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// Every name here is under a reserved documentation or ".invalid"/".test" domain
// and nothing in this file resolves or connects to anything.

func TestNormalizePageHostsAcceptsExactHostNames(t *testing.T) {
	got, err := NormalizePageHosts([]string{
		"cdn.example.net",
		"  CDN.Example.NET.  ",  // the same host: case, trailing dot, blanks
		"cdn.example.net:8443",  // a pinned port is its own entry
		"cdn.example.net.:8443", // and the same one again
		"",
		"   ",
		"fonts",                  // a single-label name (an internal host)
		"my_assets.example.net",  // an underscore, as real names have
		"xn--bcher-kva.example",  // an internationalized name in the form a browser requests
		"login.example.org:443",  // pinning one of the web ports narrows to it
		"a-1.b-2.example.net:80", // hyphens inside labels
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"cdn.example.net", "cdn.example.net:8443", "fonts", "my_assets.example.net",
		"xn--bcher-kva.example", "login.example.org:443", "a-1.b-2.example.net:80",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("normalized list:\n got %q\nwant %q", got, want)
	}

	// Nothing listed is nothing stored, and not an error.
	for _, empty := range [][]string{nil, {}, {"", "  "}} {
		if got, err := NormalizePageHosts(empty); err != nil || got != nil {
			t.Fatalf("NormalizePageHosts(%q) = %q, %v; want nil, nil", empty, got, err)
		}
	}
}

func TestNormalizePageHostsRejectsEverythingThatIsNotOneExactHost(t *testing.T) {
	long := strings.Repeat("a", 64) // one label longer than DNS allows
	var longName []string
	for i := 0; i < 64; i++ {
		longName = append(longName, "abc")
	}
	cases := []struct {
		entry string
		want  string // substring of the error
	}{
		// --- more than one host ---
		{"*.example.net", "wildcards are not accepted"},
		{"cdn*.example.net", "wildcards are not accepted"},
		{"cdn?.example.net", "wildcards are not accepted"},
		{"domain:example.net", "names a whole domain"},
		{"DOMAIN:example.net", "names a whole domain"},
		// --- more than a host ---
		{"https://cdn.example.net", "is a URL"},
		{"http://cdn.example.net:8080/lib.js", "is a URL"},
		{"//cdn.example.net", "not a host name"},
		{"cdn.example.net/lib.js", "without a path"},
		{`cdn.example.net\lib.js`, "without a path"},
		{"cdn.example.net#x", "without a path"},
		{"user@cdn.example.net", "without a path or a user name"},
		{"user:pw@cdn.example.net", "without a path or a user name"},
		// --- an address ---
		{"203.0.113.7", "is an address"},
		{"203.0.113.7:443", "is an address"},
		{"[2001:db8::1]", "is an address"},
		{"[2001:db8::1]:443", "is an address"},
		{"2001:db8::1", "host, or host:port"},
		{"2130706433", "is an address"}, // 127.0.0.1 as one number
		{"0x7f.1", "is an address"},
		{"127.1", "is an address"},
		{"0177.0.0.1:80", "is an address"},
		// --- not a name a browser would request ---
		{"bücher.example", "non-ASCII"},
		{"cdn.exаmple.net", "non-ASCII"}, // a Cyrillic "а"
		{"-cdn.example.net", "not a host name"},
		{"cdn-.example.net", "not a host name"},
		{"cdn..example.net", "not a host name"},
		{".example.net", "not a host name"},
		{"cdn example.net", "not a host name"},
		{"cdn,example.net", "not a host name"},
		{"cdn.example.net;x", "not a host name"},
		{"cdn.example.net%2e", "not a host name"},
		{long + ".example.net", "not a host name"},
		{strings.Join(longName, "."), "longer than a host name can be"},
		{"..", "not a host name"},
		{".", "names no host"},
		// --- ports ---
		{"cdn.example.net:", "invalid port"},
		{"cdn.example.net:0", "invalid port"},
		{"cdn.example.net:65536", "invalid port"},
		{"cdn.example.net:080", "invalid port"},
		{"cdn.example.net:+80", "invalid port"},
		{"cdn.example.net:https", "invalid port"},
		{"cdn.example.net:80-90", "invalid port"},
		{"cdn.example.net:80:443", "host, or host:port"},
		{":443", "names no host"},
		// --- a name a client would read as something else ---
		{"http:80", "cannot be read as one host name"},
		{"http", "cannot be read as one host name"},
		{"https", "cannot be read as one host name"},
		{"ws:8080", "cannot be read as one host name"},
	}
	for _, tc := range cases {
		got, err := NormalizePageHosts([]string{"cdn.example.org", tc.entry})
		if err == nil {
			t.Errorf("%q was accepted as %q", tc.entry, got)
			continue
		}
		if got != nil {
			t.Errorf("%q: a rejected list still returned %q", tc.entry, got)
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: error %q does not say %q", tc.entry, err, tc.want)
		}
	}
}

func TestNormalizePageHostsHasASmallMaximum(t *testing.T) {
	var hosts []string
	for i := 0; i < MaxPageHosts; i++ {
		hosts = append(hosts, fmt.Sprintf("dep%d.example.net", i))
	}
	got, err := NormalizePageHosts(hosts)
	if err != nil || len(got) != MaxPageHosts {
		t.Fatalf("%d hosts: %d accepted, err %v", MaxPageHosts, len(got), err)
	}
	// Duplicates do not count towards the maximum.
	if got, err := NormalizePageHosts(append(append([]string(nil), hosts...), "DEP0.example.net.", "dep1.example.net")); err != nil || len(got) != MaxPageHosts {
		t.Fatalf("%d hosts and two duplicates: %d accepted, err %v", MaxPageHosts, len(got), err)
	}
	got, err = NormalizePageHosts(append(hosts, "one-more.example.net"))
	if err == nil || got != nil {
		t.Fatalf("%d hosts were accepted: %q", MaxPageHosts+1, got)
	}
	if !strings.Contains(err.Error(), "21 hosts are listed and at most 20 are accepted") {
		t.Fatalf("error does not give the maximum: %v", err)
	}
	if MaxPageHosts != 20 {
		t.Fatalf("MaxPageHosts = %d: the dashboard copy and its own check say 20", MaxPageHosts)
	}
}

// A page-dependency host is a host that must not be attacked, so the launch
// refuses one the scope already holds as a target, and one an exclusion makes
// unreachable.
func TestCheckPageHostsRefusesTargetsAndExcludedHosts(t *testing.T) {
	cases := []struct {
		name  string
		scope Scope
		host  string
		want  string // "" = accepted; otherwise a substring of the error
	}{
		{"another host", Scope{Targets: []string{"shop.example.com"}}, "cdn.example.net", ""},
		{"a sibling of the target", Scope{Targets: []string{"shop.example.com"}}, "static.example.com", ""},
		{"the target itself", Scope{Targets: []string{"shop.example.com"}}, "shop.example.com", "is already a target"},
		{"the target, as a URL in the scope", Scope{Targets: []string{"https://shop.example.com/app"}}, "shop.example.com", "is already a target"},
		{"the target's www form", Scope{Targets: []string{"shop.example.com"}}, "www.shop.example.com", "is already a target"},
		{"a pinned port of an any-port target", Scope{Targets: []string{"shop.example.com"}}, "shop.example.com:8443", "is already a target"},
		{"under a domain target", Scope{Targets: []string{"domain:example.com"}}, "cdn.example.com", "is already a target"},
		{"under a wildcard target", Scope{Targets: []string{"*.example.com"}}, "cdn.example.com:8443", "is already a target"},
		// A target pinned to a port leaves the host's other ports outside the scope.
		{"the web ports of a port-pinned target", Scope{Targets: []string{"shop.example.com:3000"}}, "shop.example.com", ""},
		{"the pinned port of a port-pinned target", Scope{Targets: []string{"shop.example.com:3000"}}, "shop.example.com:3000", "is already a target"},
		{"port 443 of a target pinned to 443", Scope{Targets: []string{"shop.example.com:443"}}, "shop.example.com", "on port 443"},
		// A name is never matched against an address range (no DNS here).
		{"an address-range scope", Scope{Targets: []string{"10.0.0.0/8", "192.0.2.10"}}, "cdn.example.net", ""},

		{"an excluded host", Scope{Targets: []string{"shop.example.com"}, Exclude: []string{"cdn.example.net"}}, "cdn.example.net", "is excluded from the scope (cdn.example.net)"},
		{"below an excluded host", Scope{Targets: []string{"shop.example.com"}, Exclude: []string{"example.net"}}, "cdn.example.net", "is excluded from the scope (example.net)"},
		{"an excluded label", Scope{Targets: []string{"shop.example.com"}, Exclude: []string{"cdn"}}, "cdn.example.net", "an exclusion always wins"},
		{"an excluded label pattern", Scope{Targets: []string{"shop.example.com"}, Exclude: []string{"cd*"}}, "cdn.example.net:8443", "an exclusion always wins"},
		{"an excluded domain", Scope{Targets: []string{"shop.example.com"}, Exclude: []string{"domain:example.net"}}, "cdn.example.net", "is excluded from the scope"},
		{"excluded on its pinned port", Scope{Targets: []string{"shop.example.com"}, Exclude: []string{"cdn.example.net:8443"}}, "cdn.example.net:8443", "is excluded from the scope"},
		{"excluded on another port only", Scope{Targets: []string{"shop.example.com"}, Exclude: []string{"cdn.example.net:8443"}}, "cdn.example.net", ""},
		// Excluded and a target at once: the exclusion is what the operator is told.
		{"excluded target", Scope{Targets: []string{"domain:example.com"}, Exclude: []string{"cdn.example.com"}}, "cdn.example.com", "is excluded from the scope"},
	}
	for _, tc := range cases {
		hosts, err := NormalizePageHosts([]string{tc.host})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		err = tc.scope.CheckPageHosts(hosts)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: refused: %v", tc.name, err)
		case tc.want != "" && err == nil:
			t.Errorf("%s: %q was accepted for scope %+v", tc.name, tc.host, tc.scope)
		case tc.want != "" && !strings.Contains(err.Error(), tc.want):
			t.Errorf("%s: error %q does not say %q", tc.name, err, tc.want)
		}
	}

	// An entry that is not in the stored form is an error here too.
	if err := (Scope{Targets: []string{"shop.example.com"}}).CheckPageHosts([]string{"*.example.net"}); err == nil {
		t.Fatal("CheckPageHosts accepted a wildcard")
	}
	if err := (Scope{}).CheckPageHosts(nil); err != nil {
		t.Fatalf("no page hosts: %v", err)
	}
}

func pageEngagement(hosts []string, exclude ...string) *Engagement {
	return &Engagement{ID: "eng-page", Scope: Scope{Targets: []string{"shop.example.com"}, Exclude: exclude}, PageHosts: hosts}
}

func TestPageDependencyMatchesExactHostAndPortOnly(t *testing.T) {
	e := pageEngagement([]string{"cdn.example.net", "login.example.org:8443"})
	cases := []struct {
		dest    string
		want    bool
		matched string
		reason  string // substring of Reason ("" = don't care)
	}{
		{"cdn.example.net:443", true, "cdn.example.net", "page dependency via cdn.example.net"},
		{"cdn.example.net:80", true, "cdn.example.net", ""},
		{"CDN.Example.NET:443", true, "cdn.example.net", ""},
		{"cdn.example.net.:443", true, "cdn.example.net", ""}, // the trailing-dot spelling of the same name
		{"login.example.org:8443", true, "login.example.org:8443", ""},

		// A bare entry is the web ports and nothing else.
		{"cdn.example.net:8443", false, "", "cdn.example.net on port 8443 is not a page-dependency host"},
		{"cdn.example.net:22", false, "", "not a page-dependency host"},
		{"cdn.example.net:8080", false, "", ""},
		// A pinned entry is that port and nothing else.
		{"login.example.org:443", false, "", "login.example.org on port 443 is not a page-dependency host"},
		{"login.example.org:80", false, "", ""},
		// A destination that names no port matches nothing.
		{"cdn.example.net", false, "", "names no port"},
		{"", false, "", "cannot read a host"},
		{"   ", false, "", "cannot read a host"},

		// Exact names: nothing above, below or beside a listed host.
		{"www.cdn.example.net:443", false, "", "not a page-dependency host"},
		{"a.cdn.example.net:443", false, "", ""},
		{"example.net:443", false, "", ""},
		{"evilcdn.example.net:443", false, "", ""},
		{"cdn.example.net.evil.test:443", false, "", ""},
		{"cdn.example.net.evil.test:80", false, "", ""},
		{"cdn-example.net:443", false, "", ""},
		{"other.example.net:443", false, "", ""},
		// The target itself is not a page dependency (the scope decides it).
		{"shop.example.com:443", false, "", ""},
		// Addresses are never listed, so never matched.
		{"203.0.113.7:443", false, "", ""},
		{"[2001:db8::1]:443", false, "", ""},
		{"127.0.0.1:9137", false, "", ""},
		// A destination two clients would read as two hosts needs both listed.
		{`http://cdn.example.net\@evil.test/`, false, "", "evil.test"},
		{"http://evil.test#@cdn.example.net/", false, "", ""},
		{"cdn.example.net@evil.test:443", false, "", "evil.test"},
	}
	for _, tc := range cases {
		v := e.PageDependency(tc.dest)
		if v.In != tc.want || v.Matched != tc.matched {
			t.Errorf("PageDependency(%q) = %+v, want In=%v Matched=%q", tc.dest, v, tc.want, tc.matched)
		}
		if tc.reason != "" && !strings.Contains(v.Reason, tc.reason) {
			t.Errorf("PageDependency(%q) reason %q does not say %q", tc.dest, v.Reason, tc.reason)
		}
		if !v.In && v.Reason == "" {
			t.Errorf("PageDependency(%q) refused without a reason", tc.dest)
		}
	}
}

func TestPageDependencyNeverWidensOnADoubt(t *testing.T) {
	// No engagement, no list.
	var none *Engagement
	if v := none.PageDependency("cdn.example.net:443"); v.In {
		t.Fatalf("a nil engagement allowed a page dependency: %+v", v)
	}
	if v := pageEngagement(nil).PageDependency("cdn.example.net:443"); v.In || !strings.Contains(v.Reason, "lists no page-dependency host") {
		t.Fatalf("an engagement without a list: %+v", v)
	}

	// An exclusion always wins, whatever the list says: by host, by parent, by
	// label pattern and by port.
	for _, ex := range []string{"cdn.example.net", "example.net", "domain:example.net", "cdn", "cd*", "cdn.example.net:443"} {
		v := pageEngagement([]string{"cdn.example.net"}, ex).PageDependency("cdn.example.net:443")
		if v.In || !strings.Contains(v.Reason, "is excluded from the engagement scope") {
			t.Errorf("exclusion %q did not win: %+v", ex, v)
		}
	}
	// An exclusion pinned to another port leaves the listed ports alone.
	if v := pageEngagement([]string{"cdn.example.net"}, "cdn.example.net:8443").PageDependency("cdn.example.net:443"); !v.In {
		t.Errorf("an exclusion of port 8443 refused port 443: %+v", v)
	}

	// A stored list longer than the maximum is not honoured at all: not trimmed
	// to its first entries.
	var many []string
	for i := 0; i <= MaxPageHosts; i++ {
		many = append(many, fmt.Sprintf("dep%d.example.net", i))
	}
	if v := pageEngagement(many).PageDependency("dep0.example.net:443"); v.In || !strings.Contains(v.Reason, "none is honoured") {
		t.Errorf("a list of %d entries was honoured: %+v", len(many), v)
	}
	if v := pageEngagement(many[:MaxPageHosts]).PageDependency("dep19.example.net:443"); !v.In {
		t.Errorf("a list of %d entries was not honoured: %+v", MaxPageHosts, v)
	}

	// A stored entry that is not an exact host (an engagement file edited by
	// hand) matches nothing; the valid entries beside it still do.
	e := pageEngagement([]string{
		"*.example.net", "domain:example.net", "https://cdn.example.net", "cdn.example.net/x", "example.net:*",
		"203.0.113.7", "0.0.0.0/0", "", "ok.example.net",
	})
	for _, dest := range []string{
		"cdn.example.net:443", "a.example.net:443", "example.net:443", "example.net:80", "203.0.113.7:443",
		"anything.test:443", "shop.example.org:80",
	} {
		if v := e.PageDependency(dest); v.In {
			t.Errorf("a malformed stored entry admitted %s: %+v", dest, v)
		}
	}
	if v := e.PageDependency("ok.example.net:443"); !v.In {
		t.Errorf("the valid entry beside the malformed ones was dropped: %+v", v)
	}
}

// The list is not part of the scope: nothing that asks whether a host is a
// target ever sees a page-dependency host.
func TestPageHostsAreNotTargets(t *testing.T) {
	e := pageEngagement([]string{"cdn.example.net", "login.example.org:8443"})
	for _, target := range []string{
		"cdn.example.net", "cdn.example.net:443", "cdn.example.net:80", "https://cdn.example.net/lib.js",
		"http://cdn.example.net/", "www.cdn.example.net", "login.example.org:8443", "https://login.example.org:8443/",
	} {
		if v := e.Scope.Contains(target); v.In {
			t.Errorf("Scope.Contains(%q) = %+v: a page-dependency host was read as a target", target, v)
		}
	}
	if !e.Scope.Contains("https://shop.example.com/").In {
		t.Fatal("the target itself is no longer in scope")
	}
	// An engagement whose only "scope" is a page host has no scope.
	only := &Engagement{PageHosts: []string{"cdn.example.net"}, Authorization: authd()}
	if only.Scope.NonEmpty() || only.Authorized() || only.Activate() == nil {
		t.Fatal("page hosts made an engagement without targets authorized")
	}
}

func TestPageHostsAreStoredWithTheEngagementNotInItsScope(t *testing.T) {
	s := NewStore(t.TempDir())
	e := &Engagement{Name: "Shop", Scope: Scope{Targets: []string{"shop.example.com"}},
		PageHosts: []string{"cdn.example.net", "login.example.org:8443"}, Authorization: authd()}
	if err := s.Create(e); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(e.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.PageHosts, e.PageHosts) || !reflect.DeepEqual(got.Scope.Targets, []string{"shop.example.com"}) {
		t.Fatalf("round trip: %+v", got)
	}
	if !got.PageDependency("cdn.example.net:443").In || got.Scope.Contains("cdn.example.net:443").In {
		t.Fatalf("the stored engagement reads its page hosts differently: %+v", got)
	}

	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if string(doc["page_hosts"]) != `["cdn.example.net","login.example.org:8443"]` {
		t.Fatalf("page_hosts in the stored engagement: %s", doc["page_hosts"])
	}
	if strings.Contains(string(doc["scope"]), "cdn.example.net") {
		t.Fatalf("a page host is inside the stored scope: %s", doc["scope"])
	}
	// An engagement without the list is stored exactly as before.
	plain, _ := json.Marshal(&Engagement{Name: "x", Scope: Scope{Targets: []string{"shop.example.com"}}})
	if strings.Contains(string(plain), "page_hosts") {
		t.Fatalf("an engagement without page hosts stores the field: %s", plain)
	}
}
