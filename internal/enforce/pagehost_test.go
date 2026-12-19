package enforce

import (
	"errors"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/capability"
	"github.com/xalgord/xalgorix/v4/internal/engagement"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
	"github.com/xalgord/xalgorix/v4/internal/shellgate"
)

// Every destination is a non-resolvable ".invalid" name and nothing here sends a
// request or runs a command.

// The strict own-machine check of a page-dependency host resolves the name it
// is given, so the tests of this package get a resolver that asks nobody. It
// knows one name, which points at this machine.
func init() {
	scopeguard.SetLookupHost(func(host string) ([]string, error) {
		if host == "loop.invalid" {
			return []string{"127.0.0.1"}, nil
		}
		return nil, errors.New("no such host")
	})
}

// pageEngagement is an active, authorized engagement whose one target is
// lab.invalid and which lists pageHosts as page dependencies.
func pageEngagement(t *testing.T, id string, pageHosts []string, exclude ...string) *engagement.Engagement {
	t.Helper()
	e := activeEngagement(t, id, []string{"lab.invalid"}, exclude...)
	e.PageHosts = pageHosts
	return e
}

// pageCall is what the browser's egress check asks: one "host:port" a page named.
func pageCall(dest string) RequestCall {
	return RequestCall{Tool: "browser", Kind: RequestBrowserID, Destinations: []string{dest}}
}

func TestPageDestinationIsAllowedAsAPageDependencyAndAuditedAsOne(t *testing.T) {
	enf, sink := shellEnf(pageEngagement(t, "eng-pg", []string{"cdn.invalid", "sso.invalid:8443"}))

	for dest, entry := range map[string]string{
		"cdn.invalid:443":  "cdn.invalid",
		"cdn.invalid:80":   "cdn.invalid",
		"CDN.invalid:443":  "cdn.invalid",
		"sso.invalid:8443": "sso.invalid:8443",
	} {
		c := pageCall(dest)
		v := enf.JudgePageDestination(c)
		if !v.Allowed || !v.PageDependency || v.Matched != entry || v.Mode != PageDependencyMode || v.Reason != "" || v.Target != dest {
			t.Fatalf("%s: %+v", dest, v)
		}
		enf.AuditRequest(c, "browser connection to "+dest, "ctx-1", v.RequestVerdict)
		recs := sink.Records()
		r := recs[len(recs)-1]
		if r.Capability != RequestBrowserID || r.Tool != "browser" || r.Discipline != "request" || r.Effect != "unclassified" ||
			r.Action != "allow" || r.Status != "allowed" || !r.Executed || r.Mode != "page-dependency" ||
			r.Target != dest || r.EngagementID != "eng-pg" || r.ScanID != "scan-1" || r.ContextID != "ctx-1" ||
			len(r.Argv) != 1 || r.Argv[0] != "browser connection to "+dest || r.Time.IsZero() {
			t.Fatalf("%s: audit record: %+v", dest, r)
		}
		for _, want := range []string{
			"allowed as a page dependency of engagement eng-pg (" + entry + ")",
			"a page asked the scan's browser for " + dest,
			"It is not a target, and no tool may be aimed at it",
		} {
			if !strings.Contains(r.Reason, want) {
				t.Fatalf("%s: audit reason %q does not say %q", dest, r.Reason, want)
			}
		}
	}

	// A destination inside the targets is an ordinary allow: not a page dependency.
	v := enf.JudgePageDestination(pageCall("lab.invalid:443"))
	if !v.Allowed || v.PageDependency || v.Matched != "" || v.Mode != "active" {
		t.Fatalf("a target: %+v", v)
	}
	enf.AuditRequest(pageCall("lab.invalid:443"), "browser connection to lab.invalid:443", "ctx-1", v.RequestVerdict)
	recs := sink.Records()
	if r := recs[len(recs)-1]; r.Mode != "active" || !strings.Contains(r.Reason, "authorized by engagement eng-pg") ||
		strings.Contains(r.Reason, "page dependency") {
		t.Fatalf("a target's audit record: %+v", r)
	}

	// Everything else keeps the refusal the scope gives, word for word.
	for _, dest := range []string{
		"other.invalid:443",   // not listed
		"cdn.invalid:8443",    // a bare entry is ports 80 and 443
		"cdn.invalid:22",      //
		"sso.invalid:443",     // a pinned entry is that port
		"www.cdn.invalid:443", // exact names only
		"a.cdn.invalid:443",   //
		"cdn.invalid.evil.invalid:443",
		"cdn.invalid", // no port
		"203.0.113.7:443",
	} {
		v := enf.JudgePageDestination(pageCall(dest))
		plain := enf.JudgeRequest(pageCall(dest))
		if v.Allowed || v.PageDependency || v.Matched != "" || v.Reason == "" || v.RequestVerdict != plain {
			t.Errorf("%s: %+v (the scope alone says %+v)", dest, v, plain)
		}
		if !strings.Contains(v.Reason, "outside the authorized scope of engagement eng-pg") {
			t.Errorf("%s: reason %q", dest, v.Reason)
		}
	}
}

// A page dependency needs everything a target needs, apart from being a target.
func TestPageDependencyNeedsAnAuthorizedActiveEngagement(t *testing.T) {
	hosts := []string{"cdn.invalid"}
	refused := func(name string, enf *Enforcement, want string) {
		t.Helper()
		v := enf.JudgePageDestination(pageCall("cdn.invalid:443"))
		if v.Allowed || v.PageDependency || !strings.Contains(v.Reason, want) {
			t.Errorf("%s: %+v, want a refusal saying %q", name, v, want)
		}
	}

	var none *Enforcement
	refused("a nil Enforcement", none, "no authorized engagement")
	refused("no engagement", &Enforcement{}, "no authorized engagement")

	draft := pageEngagement(t, "eng-d", hosts)
	draft.Status = engagement.StatusDraft
	refused("a draft engagement", &Enforcement{Engagement: draft}, "not active")

	for _, st := range []engagement.Status{engagement.StatusCompleted, engagement.StatusAborted} {
		ended := pageEngagement(t, "eng-e", hosts)
		ended.Status = st
		refused("an engagement that is "+string(st), &Enforcement{Engagement: ended}, "not active")
	}

	unauth := pageEngagement(t, "eng-n", hosts)
	unauth.Authorization = nil
	refused("an engagement without an authorization", &Enforcement{Engagement: unauth}, "no valid authorization")

	half := pageEngagement(t, "eng-h", hosts)
	half.Authorization = &engagement.Authorization{AuthorizedBy: "ops"}
	refused("an engagement without an attestation", &Enforcement{Engagement: half}, "no valid authorization")

	// Page hosts are not a scope: an engagement that lists them and no target
	// authorizes nothing.
	noScope := pageEngagement(t, "eng-s", hosts)
	noScope.Scope = engagement.Scope{}
	refused("an engagement with page hosts and no target", &Enforcement{Engagement: noScope}, "no in-scope target")

	passiveScan := &Enforcement{Engagement: pageEngagement(t, "eng-p", hosts), Passive: func() bool { return true }}
	refused("a passive scan", passiveScan, "passive-only scan")

	// The floor is the same while only the scan's reconnaissance is passive-only.
	reconFloor := &Enforcement{Engagement: pageEngagement(t, "eng-r", hosts),
		Passive: func() bool { return true }, PassiveRecon: func() bool { return true }}
	refused("passive-only reconnaissance", reconFloor, PassiveReconLead)
	if v := reconFloor.JudgePageDestination(pageCall("lab.invalid:443")); v.Allowed {
		t.Errorf("the target itself under the passive floor: %+v", v)
	}

	passiveEng := pageEngagement(t, "eng-q", hosts)
	passiveEng.Mode = "passive"
	refused("a passive-only engagement", &Enforcement{Engagement: passiveEng}, "engagement eng-q is passive-only")

	// The same engagement, valid, allows it: the cases above fail for their own
	// reason, not because the list is not read.
	if v := (&Enforcement{Engagement: pageEngagement(t, "eng-ok", hosts)}).JudgePageDestination(pageCall("cdn.invalid:443")); !v.Allowed || !v.PageDependency {
		t.Fatalf("a valid engagement: %+v", v)
	}
}

// What an installation lets a scan target on its own machine does not reach a
// page dependency. The guard a scan carries can be relaxed for targets (the
// self-hosted local-targets opt-in, a provisioned loopback port); a listed host
// on the scanner's own machine is refused all the same, and the refusal says why.
func TestAPageHostIsNeverTheScannersOwnMachine(t *testing.T) {
	eng := pageEngagement(t, "eng-own", []string{"localhost", "localhost:8080", "app.localhost", "loop.invalid", "cdn.invalid"})
	enf, sink := shellEnf(eng)
	// The guard of an installation that allows local targets: to it, loopback is
	// not "the operator's own machine".
	enf.LocalGuard = func(string) bool { return false }

	for _, dest := range []string{"localhost:80", "localhost:443", "localhost:8080", "app.localhost:443", "loop.invalid:443"} {
		c := pageCall(dest)
		v := enf.JudgePageDestination(c)
		if v.Allowed || v.PageDependency || v.Mode == PageDependencyMode {
			t.Fatalf("%s is the scanner's own machine and was allowed as a page dependency: %+v", dest, v)
		}
		for _, want := range []string{
			"target " + dest + " is the operator's own machine",
			"Engagement eng-own lists ",
			"a page dependency is never the scanner's own machine, whatever this installation lets a scan target",
			"browser (request that reaches " + dest + ") is refused",
		} {
			if !strings.Contains(v.Reason, want) {
				t.Fatalf("%s: the refusal %q does not say %q", dest, v.Reason, want)
			}
		}
		enf.AuditRequest(c, "browser connection to "+dest, "ctx-1", v.RequestVerdict)
		recs := sink.Records()
		if r := recs[len(recs)-1]; r.Action != "refuse" || r.Executed || r.Target != dest || !strings.Contains(r.Reason, "never the scanner's own machine") {
			t.Fatalf("%s: audit record: %+v", dest, r)
		}
	}

	// A listed host that is somewhere else is still let through.
	if v := enf.JudgePageDestination(pageCall("cdn.invalid:443")); !v.Allowed || !v.PageDependency {
		t.Fatalf("a listed host elsewhere: %+v", v)
	}
	// The relaxed guard still does what it is for: an application on the
	// scanner's own machine that is a TARGET is reached, as a target.
	local, _ := shellEnf(activeEngagement(t, "eng-local", []string{"localhost:3000"}))
	local.LocalGuard = func(string) bool { return false }
	if v := local.JudgePageDestination(pageCall("localhost:3000")); !v.Allowed || v.PageDependency {
		t.Fatalf("a local target of an installation that allows them: %+v", v)
	}
}

// The operator's own machine and an exclusion win over the list.
func TestPageDependencyNeverBeatsTheOwnMachineGuardOrAnExclusion(t *testing.T) {
	// The own-machine guard: a listed name that is the operator's machine (the
	// guard resolves names; here it is told which one).
	eng := pageEngagement(t, "eng-l", []string{"dash.invalid", "cdn.invalid", "dash.invalid:9137"})
	enf, _ := shellEnf(eng)
	enf.LocalGuard = func(target string) bool { return strings.Contains(target, "dash.invalid") }
	for _, dest := range []string{"dash.invalid:443", "dash.invalid:9137"} {
		v := enf.JudgePageDestination(pageCall(dest))
		if v.Allowed || v.PageDependency || !strings.Contains(v.Reason, "operator's own machine or the dashboard's listener") {
			t.Fatalf("%s is the operator's machine and is listed: %+v", dest, v)
		}
	}
	if v := enf.JudgePageDestination(pageCall("cdn.invalid:443")); !v.Allowed || !v.PageDependency {
		t.Fatalf("the guard refused a host it does not name: %+v", v)
	}

	// An exclusion: such a list is refused at launch (Scope.CheckPageHosts), and
	// an engagement that carries one anyway still does not let the host through.
	for _, ex := range []string{"cdn.invalid", "domain:invalid", "cdn", "cdn.invalid:443"} {
		enf, _ := shellEnf(pageEngagement(t, "eng-x", []string{"cdn.invalid"}, ex))
		v := enf.JudgePageDestination(pageCall("cdn.invalid:443"))
		if v.Allowed || v.PageDependency {
			t.Errorf("exclusion %q did not win: %+v", ex, v)
		}
	}
	enf, _ = shellEnf(pageEngagement(t, "eng-x", []string{"cdn.invalid"}, "cdn.invalid"))
	if v := enf.JudgePageDestination(pageCall("cdn.invalid:443")); !strings.Contains(v.Reason, "is excluded from the engagement scope (cdn.invalid)") {
		t.Fatalf("the refusal does not name the exclusion: %q", v.Reason)
	}

	// A call that is not one readable destination a page named is not judged as
	// a page dependency at all.
	enf, _ = shellEnf(pageEngagement(t, "eng-c", []string{"cdn.invalid"}))
	for name, c := range map[string]RequestCall{
		"a forbidden call":    {Tool: "browser", Kind: RequestBrowserID, Destinations: []string{"cdn.invalid:443"}, Forbidden: "it is not allowed"},
		"an unreadable call":  {Tool: "browser", Kind: RequestBrowserID, Destinations: []string{"cdn.invalid:443"}, Unreadable: "the destination cannot be read"},
		"two destinations":    {Tool: "browser", Kind: RequestBrowserID, Destinations: []string{"lab.invalid:443", "cdn.invalid:443"}},
		"the same host twice": {Tool: "browser", Kind: RequestBrowserID, Destinations: []string{"cdn.invalid:443", "cdn.invalid:80"}},
		"a blank destination": {Tool: "browser", Kind: RequestBrowserID, Destinations: []string{"  "}},
	} {
		v := enf.JudgePageDestination(c)
		if v.PageDependency || v.Mode == PageDependencyMode || v.RequestVerdict != enf.JudgeRequest(c) {
			t.Errorf("%s: %+v", name, v)
		}
		if name != "a blank destination" && v.Allowed {
			t.Errorf("%s was allowed: %+v", name, v)
		}
	}
	// No destination at all is the call that acts on the open page: allowed by
	// the engagement as before, and not as a page dependency.
	if v := enf.JudgePageDestination(RequestCall{Tool: "browser", Kind: RequestBrowserID}); !v.Allowed || v.PageDependency {
		t.Fatalf("a call without a destination: %+v", v)
	}
}

// A listed host is never the target of a tool: every other entry point reads the
// engagement's targets and gives the same answer with the list as without it.
func TestAPageHostIsNeverAToolTarget(t *testing.T) {
	with, sink := shellEnf(pageEngagement(t, "eng-t", []string{"cdn.invalid", "sso.invalid:8443"}))
	without, _ := shellEnf(pageEngagement(t, "eng-t", nil))

	// The request tools, a browser navigation, a browser proxy, a redirect hop
	// and even the egress's own call when it is judged as a request.
	requests := []RequestCall{
		httpReq("http_request", "https://cdn.invalid/lib.js"),
		httpReq("http_request", "http://cdn.invalid/"),
		httpReq("send_request", "https://cdn.invalid:443/"),
		httpReq("http_redirect", "https://cdn.invalid/landing"),
		httpReq("verify_xss", "https://sso.invalid:8443/login?q=1"),
		{Tool: "browser_action", Kind: RequestBrowserID, Destinations: []string{"https://cdn.invalid/"}},
		{Tool: "browser_action", Kind: RequestBrowserID, Destinations: []string{"https://lab.invalid/", "http://cdn.invalid:80"}},
		{Tool: "page_agent", Kind: RequestBrowserID, Destinations: []string{"https://sso.invalid:8443/"}},
		pageCall("cdn.invalid:443"),
		pageCall("sso.invalid:8443"),
	}
	for _, c := range requests {
		v := with.JudgeRequest(c)
		if v.Allowed || !strings.Contains(v.Reason, "outside the authorized scope of engagement eng-t") {
			t.Errorf("JudgeRequest(%s %v) with the list: %+v", c.Tool, c.Destinations, v)
		}
		if v != without.JudgeRequest(c) {
			t.Errorf("JudgeRequest(%s %v) differs with the list: %+v", c.Tool, c.Destinations, v)
		}
		if v.Mode == PageDependencyMode {
			t.Errorf("JudgeRequest(%s %v) used the page-dependency mode", c.Tool, c.Destinations)
		}
	}

	// A typed capability, through the gate that runs it.
	ex := &recExec{}
	port := mustCap(t, "network.port_scan")
	for _, host := range []string{"cdn.invalid", "sso.invalid"} {
		if ok, why := with.Authorize(port, host); ok || !strings.Contains(why, "outside the authorized scope of engagement eng-t") {
			t.Errorf("Authorize(port scan, %s) = %v %q", host, ok, why)
		}
		rr := capability.Run(port, map[string]string{"host": host}, with.Apply(capability.EngagementCtx{ContextID: "scan-1"}, false), ex.run)
		if rr.Status != capability.StatusRefused {
			t.Errorf("port scan of %s: %v (%s)", host, rr.Status, rr.Decision.Reason)
		}
	}
	if ex.n() != 0 {
		t.Fatalf("a refused capability reached the executor %d time(s)", ex.n())
	}
	if rr := capability.Run(port, map[string]string{"host": "lab.invalid"}, with.Apply(capability.EngagementCtx{ContextID: "scan-1"}, false), ex.run); rr.Status == capability.StatusRefused {
		t.Fatalf("the target itself was refused: %s", rr.Decision.Reason)
	}

	// The shell and Python.
	for _, tc := range []struct{ tool, text string }{
		{"terminal_execute", "curl -s https://cdn.invalid/lib.js"},
		{"terminal_execute", "nmap -sV cdn.invalid"},
		{"terminal_execute", "nuclei -u https://sso.invalid:8443/"},
		{"terminal_execute", "curl -s https://lab.invalid/ && wget http://cdn.invalid/x"},
		{"python_action", "import requests\nrequests.get('https://cdn.invalid/lib.js')"},
	} {
		analyze := shellgate.Analyze
		if tc.tool == "python_action" {
			analyze = shellgate.AnalyzePython
		}
		v := with.JudgeShell(tc.tool, analyze(tc.text))
		if v.Allowed || !strings.Contains(v.Reason, "outside the authorized scope") {
			t.Errorf("%s %q with the list: allowed=%v reason=%q", tc.tool, tc.text, v.Allowed, v.Reason)
		}
		if w := without.JudgeShell(tc.tool, analyze(tc.text)); w.Allowed != v.Allowed || w.Reason != v.Reason {
			t.Errorf("%s %q differs with the list:\n with    %q\n without %q", tc.tool, tc.text, v.Reason, w.Reason)
		}
	}
	if v := with.JudgeShell("terminal_execute", shellgate.Analyze("curl -s https://lab.invalid/")); !v.Allowed {
		t.Fatalf("the target itself was refused through the shell: %s", v.Reason)
	}

	// None of the judgements above wrote a page-dependency record.
	for _, r := range sink.Records() {
		if r.Mode == PageDependencyMode {
			t.Fatalf("a tool call was audited as a page dependency: %+v", r)
		}
	}
}
