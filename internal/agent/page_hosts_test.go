package agent

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/effect"
	"github.com/xalgord/xalgorix/v4/internal/enforce"
	"github.com/xalgord/xalgorix/v4/internal/engagement"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
	"github.com/xalgord/xalgorix/v4/internal/tools"
	"github.com/xalgord/xalgorix/v4/internal/tools/httpclient"
)

// These tests hold the page-dependency hosts of an engagement to the one place
// they count: what a page asks the scan's browser for. Every name is a
// non-resolvable ".invalid" name with DNS stubbed, nothing is sent, and no
// browser is started: the guard chain and the egress check are called directly,
// and the address of the "open page" is supplied by the test.

// pageHostAgent is a specialist scan's agent whose engagement has one target,
// lab.invalid, and lists pageHosts as page dependencies.
func pageHostAgent(t *testing.T, id string, pageHosts ...string) (*Agent, *enforce.MemorySink) {
	t.Helper()
	sink := &enforce.MemorySink{}
	eng := authzEngagement(t, id, "lab.invalid")
	eng.PageHosts = pageHosts
	return shellGateAgent(t, "active", &enforce.Enforcement{ScanID: "scan-" + id, Engagement: eng, Audit: sink}), sink
}

// openPage makes the scan's browser appear to have the documents at urls open
// (none = no page at all) and returns a counter of how often it was asked.
func openPage(t *testing.T, open bool, urls ...string) *int {
	t.Helper()
	asked := 0
	prev := openDocumentURLs
	openDocumentURLs = func(string) ([]string, bool) {
		asked++
		return urls, open
	}
	t.Cleanup(func() { openDocumentURLs = prev })
	return &asked
}

// heldForApproval reports whether a gate's refusal is a hold for an operator's
// approval and not a refusal of where the call goes. A tree that holds
// state-changing calls for an operator asks that question last, only about a
// call that authorization, scope and the open-page rule have already released.
// These tests ask whether those rules let a call through, so for them a held
// call has been let through. On a tree without such a hold this is never true.
func heldForApproval(reason string) bool {
	return strings.Contains(reason, "APPROVAL HOLD")
}

// pageDependencyRecords are the audit records of connections allowed as page
// dependencies.
func pageDependencyRecords(sink *enforce.MemorySink) []enforce.Record {
	var out []enforce.Record
	for _, r := range sink.Records() {
		if r.Mode == enforce.PageDependencyMode {
			out = append(out, r)
		}
	}
	return out
}

// The feature: a listed host is let through at the browser's egress, and the
// audit trail says it was let through as a page dependency.
func TestPageHostIsAllowedAtTheBrowserEgressAndAuditedAsAPageDependency(t *testing.T) {
	a, sink := pageHostAgent(t, "eng-pg", "cdn.invalid", "sso.invalid:8443")

	for i := 0; i < 30; i++ { // a page asks for its CDN many times
		if err := a.checkBrowserDestination("cdn.invalid:443"); err != nil {
			t.Fatalf("a listed host was refused at the egress: %v", err)
		}
	}
	for _, d := range []string{"cdn.invalid:80", "sso.invalid:8443", "CDN.invalid:443"} {
		if err := a.checkBrowserDestination(d); err != nil {
			t.Fatalf("%s: %v", d, err)
		}
	}
	// A target is allowed as before, and is not a page dependency.
	if err := a.checkBrowserDestination("lab.invalid:443"); err != nil {
		t.Fatalf("the target: %v", err)
	}

	recs := requestRecords(sink)
	if len(recs) != 4 {
		t.Fatalf("one record per destination allowed as a page dependency, none for the target: %d records %+v", len(recs), recs)
	}
	for i, dest := range []string{"cdn.invalid:443", "cdn.invalid:80", "sso.invalid:8443", "CDN.invalid:443"} {
		r := recs[i]
		if r.Tool != "browser" || r.Capability != enforce.RequestBrowserID || r.Discipline != "request" ||
			r.Action != "allow" || r.Status != "allowed" || !r.Executed || r.Mode != enforce.PageDependencyMode ||
			r.Target != dest || r.EngagementID != "eng-pg" || r.ScanID != "scan-eng-pg" || r.ContextID != a.scanCtx.ID ||
			len(r.Argv) != 1 || r.Argv[0] != "browser connection to "+dest {
			t.Fatalf("page-dependency record %d: %+v", i, r)
		}
		if !strings.Contains(r.Reason, "allowed as a page dependency of engagement eng-pg") ||
			!strings.Contains(r.Reason, "It is not a target, and no tool may be aimed at it") {
			t.Fatalf("page-dependency record %d does not say what it is: %q", i, r.Reason)
		}
	}

	// Everything the list does not name exactly is refused as before, once each
	// in the audit trail, with the text a page can read unchanged.
	refused := []string{
		"cdn.invalid:8443",      // a bare entry is ports 80 and 443
		"sso.invalid:443",       // a pinned entry is that port
		"www.cdn.invalid:443",   // exact names: nothing beside,
		"a.cdn.invalid:443",     // below,
		"invalid:443",           // or above a listed host
		"elsewhere.invalid:443", // an unlisted third party
		"127.0.0.1:9137",        // the dashboard
	}
	for _, d := range refused {
		for i := 0; i < 3; i++ {
			err := a.checkBrowserDestination(d)
			if err == nil {
				t.Fatalf("%s was allowed", d)
			}
			if want := "the scan's authorization does not cover " + d + ": it is outside the engagement scope, or the scan has no authorized engagement."; err.Error() != want {
				t.Fatalf("%s: the text a page can read changed: %q", d, err)
			}
		}
	}
	recs = requestRecords(sink)
	if len(recs) != 4+len(refused) {
		t.Fatalf("refused destinations are audited once each: %d records", len(recs))
	}
	for i, d := range refused {
		if r := recs[4+i]; r.Action != "refuse" || r.Executed || r.Target != d || r.Mode == enforce.PageDependencyMode {
			t.Fatalf("refusal record for %s: %+v", d, r)
		}
	}
}

// The other half: a listed host is not a target. Every tool that names it as its
// own destination is refused, exactly as it is without the list.
func TestPageHostIsRefusedAsTheDestinationOfEveryTool(t *testing.T) {
	with, sink := pageHostAgent(t, "eng-tool", "cdn.invalid", "sso.invalid:8443")
	without, _ := pageHostAgent(t, "eng-tool")

	named := 0
	for _, host := range []string{"cdn.invalid", "sso.invalid:8443"} {
		for _, c := range requestCalls(host) {
			// batch_probe carries its URLs in a JSON list the chain does not
			// read: each request it sends is judged where it is sent
			// (gateRawRequest, below).
			namesHost := strings.Contains(fmt.Sprint(c.args), host) && c.tool != "batch_probe"
			reason, blocked := runGate(with, c.tool, c.args)
			_, blockedWithout := runGate(without, c.tool, c.args)
			if blocked != blockedWithout {
				t.Errorf("%s %v: blocked=%v with the list and %v without it", c.tool, c.args, blocked, blockedWithout)
			}
			if !namesHost {
				// A call that names no destination (a click in the open page, a
				// probe of a ledger hypothesis) needs the engagement, which is there.
				if blocked && !heldForApproval(reason) {
					t.Errorf("%s %v names no host and was blocked: %s", c.tool, c.args, reason)
				}
				continue
			}
			named++
			if !blocked || !strings.HasPrefix(reason, requestGateBlockPrefix) ||
				!strings.Contains(reason, "outside the authorized scope of engagement eng-tool") {
				t.Errorf("%s %v: blocked=%v reason=%q", c.tool, c.args, blocked, reason)
			}
		}
	}
	if named < 30 {
		t.Fatalf("only %d calls named the listed host: the table of request tools changed", named)
	}

	// More ways to name it: a browser proxy, a redirect hop, a request a
	// verify/probe tool resolved by itself, a new tab, a schemeless URL.
	for _, c := range []struct {
		tool string
		args map[string]string
	}{
		{"browser_action", map[string]string{"command": "launch", "url": "https://lab.invalid/", "proxy": "http://cdn.invalid:80"}},
		{"browser_action", map[string]string{"command": "new_tab", "url": "https://cdn.invalid/lib.js"}},
		{"browser_action", map[string]string{"command": "verify_path_template_xss", "url": "https://cdn.invalid/app/"}},
		{"http_request", map[string]string{"url": "cdn.invalid"}},
		{"http_request", map[string]string{"url": "http://cdn.invalid:80/"}},
		{"discover_client_routes", map[string]string{"url": "https://sso.invalid:8443/login"}},
	} {
		reason, blocked := runGate(with, c.tool, c.args)
		if !blocked || !strings.Contains(reason, "outside the authorized scope") {
			t.Errorf("%s %v: blocked=%v reason=%q", c.tool, c.args, blocked, reason)
		}
	}
	for _, u := range []string{"https://cdn.invalid/landing", "http://cdn.invalid/", "https://sso.invalid:8443/cb"} {
		if err := with.checkHTTPHop("GET", u, false); err == nil {
			t.Errorf("a redirect hop of http_request to %s was followed", u)
		}
		if err := with.gateRawRequest(httpclient.RawRequest{URL: u}); err == nil {
			t.Errorf("a verify/probe request to %s was sent", u)
		}
	}

	// The shell and Python.
	for _, c := range []struct {
		tool string
		args map[string]string
	}{
		{"terminal_execute", shellArgs("curl -s https://cdn.invalid/lib.js")},
		{"terminal_execute", shellArgs("nmap -sV -p 443 cdn.invalid")},
		{"terminal_execute", shellArgs("curl -s https://lab.invalid/ && curl -s https://sso.invalid:8443/")},
		{"python_action", map[string]string{"code": "import requests\nrequests.get('https://cdn.invalid/lib.js')"}},
		{"batch_exec", map[string]string{"commands": `["curl -s https://cdn.invalid/a.js"]`}},
	} {
		reason, blocked := runGate(with, c.tool, c.args)
		if c.tool == "batch_exec" {
			continue // judged per sub-command when it runs; see below
		}
		if !blocked || !strings.HasPrefix(reason, shellGateBlockPrefix) || !strings.Contains(reason, "outside the authorized scope") {
			t.Errorf("%s %v: blocked=%v reason=%q", c.tool, c.args, blocked, reason)
		}
	}
	if reason, blocked := runGate(with, "terminal_execute", shellArgs("curl -s https://lab.invalid/")); blocked {
		t.Fatalf("the target itself was refused through the shell: %s", reason)
	}

	// Not one of those calls was audited as a page dependency, and not one
	// reached the list.
	if recs := pageDependencyRecords(sink); len(recs) != 0 {
		t.Fatalf("a tool call was audited as a page dependency: %+v", recs)
	}
}

// A typed capability aimed at a listed host is refused by the capability gate.
func TestPageHostIsRefusedAsTheTargetOfATypedCapability(t *testing.T) {
	sink := &enforce.MemorySink{}
	eng := authzEngagement(t, "eng-cap", "lab.invalid")
	eng.PageHosts = []string{"cdn.invalid"}
	ex := &capExec{}
	_, reg := enforcedAgent(t, []string{"B"}, "active", false, &enforce.Enforcement{ScanID: "scan-cap", Engagement: eng, Audit: sink}, ex)

	res := callTool(t, reg, "net_port_scan", map[string]string{"host": "cdn.invalid"})
	if res.Success || status(res) != "refused" || !strings.Contains(res.Error, "outside the authorized scope of engagement eng-cap") {
		t.Fatalf("port scan of a page-dependency host: success=%v status=%q err=%q", res.Success, status(res), res.Error)
	}
	if len(ex.calls) != 0 {
		t.Fatalf("the executor ran for a page-dependency host: %v", ex.calls)
	}
	res = callTool(t, reg, "net_port_scan", map[string]string{"host": "lab.invalid"})
	if status(res) == "refused" || len(ex.calls) != 1 {
		t.Fatalf("port scan of the target: status=%q calls=%d err=%q", status(res), len(ex.calls), res.Error)
	}
	recs := sink.Records()
	if len(recs) != 2 || recs[0].Status != "refused" || recs[0].Target != "cdn.invalid" || recs[0].Executed ||
		recs[0].Mode == enforce.PageDependencyMode || !recs[1].Executed {
		t.Fatalf("audit trail: %+v", recs)
	}
}

// Exclusions and the operator's own machine win over the list, and the list
// needs the engagement a target needs.
func TestPageHostListNeverOutranksExclusionsOwnMachineOrTheEngagement(t *testing.T) {
	// An engagement that excludes a host and lists it anyway (the launch refuses
	// such a list; this one is built by hand).
	sink := &enforce.MemorySink{}
	eng := authzEngagement(t, "eng-ex", "lab.invalid")
	eng.Scope.Exclude = []string{"cdn.invalid", "tracker"}
	eng.PageHosts = []string{"cdn.invalid", "tracker.invalid", "fonts.invalid", "localhost", "localhost:9137"}
	a := shellGateAgent(t, "active", &enforce.Enforcement{ScanID: "scan-ex", Engagement: eng, Audit: sink})

	for _, d := range []string{"cdn.invalid:443", "tracker.invalid:443", "localhost:443", "localhost:80", "localhost:9137", "127.0.0.1:9137", "127.0.0.1:443"} {
		if err := a.checkBrowserDestination(d); err == nil {
			t.Errorf("%s was allowed", d)
		}
	}
	if err := a.checkBrowserDestination("fonts.invalid:443"); err != nil {
		t.Fatalf("the listed host that nothing excludes: %v", err)
	}
	var reasons []string
	for _, r := range requestRecords(sink) {
		if r.Action == "refuse" {
			reasons = append(reasons, r.Target+" => "+r.Reason)
		}
	}
	joined := strings.Join(reasons, "\n")
	for _, want := range []string{
		"cdn.invalid:443 => target cdn.invalid:443 is outside the authorized scope of engagement eng-ex: target cdn.invalid is excluded from the engagement scope (cdn.invalid)",
		"tracker.invalid is excluded from the engagement scope (tracker)",
		"localhost:9137 => target localhost:9137 is the operator's own machine or the dashboard's listener",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("the audit trail does not say %q:\n%s", want, joined)
		}
	}
	if recs := pageDependencyRecords(sink); len(recs) != 1 || recs[0].Target != "fonts.invalid:443" {
		t.Fatalf("page-dependency records: %+v", recs)
	}

	// No engagement, a draft, no authorization: a list on its own allows nothing.
	bare := shellGateAgent(t, "active", &enforce.Enforcement{Audit: &enforce.MemorySink{}})
	if err := bare.checkBrowserDestination("cdn.invalid:443"); err == nil {
		t.Fatal("a browser with no engagement reached a host")
	}
	draft := authzEngagement(t, "eng-draft", "lab.invalid")
	draft.PageHosts = []string{"cdn.invalid"}
	draft.Status = engagement.StatusDraft
	if err := shellGateAgent(t, "active", &enforce.Enforcement{Engagement: draft, Audit: &enforce.MemorySink{}}).checkBrowserDestination("cdn.invalid:443"); err == nil {
		t.Fatal("a draft engagement's page host was allowed")
	}
	unauth := authzEngagement(t, "eng-unauth", "lab.invalid")
	unauth.PageHosts = []string{"cdn.invalid"}
	unauth.Authorization = nil
	if err := shellGateAgent(t, "active", &enforce.Enforcement{Engagement: unauth, Audit: &enforce.MemorySink{}}).checkBrowserDestination("cdn.invalid:443"); err == nil {
		t.Fatal("an unauthorized engagement's page host was allowed")
	}
	noScope := authzEngagement(t, "eng-noscope", "lab.invalid")
	noScope.PageHosts = []string{"cdn.invalid"}
	noScope.Scope = engagement.Scope{}
	if err := shellGateAgent(t, "active", &enforce.Enforcement{Engagement: noScope, Audit: &enforce.MemorySink{}}).checkBrowserDestination("cdn.invalid:443"); err == nil {
		t.Fatal("page hosts stood in for a scope")
	}
}

// The self-hosted opt-in that lets a scan target an application on the scanner's
// own machine (XALGORIX_ALLOW_LOCAL_TARGETS) does not make that machine a page
// dependency: the local application is reached as the target it is, and the same
// machine listed as a page-dependency host is refused on every port.
func TestPageHostIsNeverTheScannersOwnMachineEvenWhereLocalTargetsAreAllowed(t *testing.T) {
	sink := &enforce.MemorySink{}
	eng := authzEngagement(t, "eng-self", "localhost:3000")
	eng.PageHosts = []string{"localhost", "localhost:8080", "localhost:9137", "fonts.invalid"}
	a := shellGateAgent(t, "active", &enforce.Enforcement{ScanID: "scan-self", Engagement: eng, Audit: sink})
	a.localGuard = scopeguard.Config{BindAddr: "127.0.0.1", Port: 9137, AllowLocalTargets: true}

	if err := a.checkBrowserDestination("localhost:3000"); err != nil {
		t.Fatalf("the local target of an installation that allows local targets: %v", err)
	}
	for _, d := range []string{"localhost:80", "localhost:443", "localhost:8080", "localhost:9137"} {
		if err := a.checkBrowserDestination(d); err == nil {
			t.Errorf("%s is the scanner's own machine and was allowed as a page dependency", d)
		}
	}
	if err := a.checkBrowserDestination("fonts.invalid:443"); err != nil {
		t.Fatalf("a listed host elsewhere: %v", err)
	}

	var reasons []string
	for _, r := range requestRecords(sink) {
		if r.Action == "refuse" {
			reasons = append(reasons, r.Target+" => "+r.Reason)
		}
	}
	joined := strings.Join(reasons, "\n")
	for _, want := range []string{
		"localhost:80 => target localhost:80 is the operator's own machine. Engagement eng-self lists localhost as a page-dependency host, but a page dependency is never the scanner's own machine",
		"localhost:8080 => target localhost:8080 is the operator's own machine. Engagement eng-self lists localhost:8080 as a page-dependency host",
		"localhost:9137 => target localhost:9137 is the operator's own machine or the dashboard's listener",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("the audit trail does not say %q:\n%s", want, joined)
		}
	}
	if recs := pageDependencyRecords(sink); len(recs) != 1 || recs[0].Target != "fonts.invalid:443" {
		t.Fatalf("page-dependency records: %+v", recs)
	}
}

// A delegated agent and the verifier get the same two halves.
func TestPageHostsAreInheritedByDelegatedAgentsAndTheVerifier(t *testing.T) {
	parent, sink := pageHostAgent(t, "eng-kid", "cdn.invalid")
	child := newBatchExecAgent(t, false)
	child.targets = nil
	parent.inheritShellGate(child)

	if err := child.checkBrowserDestination("cdn.invalid:443"); err != nil {
		t.Fatalf("the child's browser was refused a page dependency: %v", err)
	}
	if err := child.checkBrowserDestination("elsewhere.invalid:443"); err == nil {
		t.Fatal("the child's browser is not held to the scope")
	}
	reason, blocked := runGate(child, "http_request", map[string]string{"url": "https://cdn.invalid/lib.js"})
	if !blocked || !strings.Contains(reason, "outside the authorized scope of engagement eng-kid") {
		t.Fatalf("the child's http_request to a page-dependency host: blocked=%v reason=%q", blocked, reason)
	}
	recs := requestRecords(sink)
	if len(recs) != 3 || recs[0].Mode != enforce.PageDependencyMode || recs[0].Action != "allow" ||
		recs[0].ContextID != child.scanCtx.ID || recs[1].Action != "refuse" || recs[2].Action != "refuse" {
		t.Fatalf("child audit trail: %+v", recs)
	}

	// The verifier's re-test tools.
	vreg := tools.NewRegistry()
	var mu sync.Mutex
	ran := 0
	for _, name := range []string{"http_request", "browser_action"} {
		vreg.Register(&tools.Tool{Name: name, Execute: func(map[string]string) (tools.Result, error) {
			mu.Lock()
			defer mu.Unlock()
			ran++
			return tools.Result{Output: "re-test output"}, nil
		}})
	}
	deadline := time.Now().Add(30 * time.Second)
	for _, c := range []struct {
		tool string
		args map[string]string
	}{
		{"http_request", map[string]string{"url": "https://cdn.invalid/lib.js"}},
		{"browser_action", map[string]string{"command": "goto", "url": "https://cdn.invalid/"}},
	} {
		res := parent.execVerifierToolGuarded(vreg, c.tool, c.args, deadline)
		if res.Error == "" || !strings.Contains(res.Error, "REQUEST GATE") || res.Output != "" {
			t.Fatalf("verifier %s to a page-dependency host: %+v", c.tool, res)
		}
	}
	if ran != 0 {
		t.Fatalf("a verifier tool ran against a page-dependency host %d time(s)", ran)
	}
}

// A page can take the browser to a listed host by itself. A browser tool that
// acts on the open page is then refused: no tool works on such a host's pages.
func TestBrowserToolsDoNotActOnAPageThatIsNotATargets(t *testing.T) {
	acting := []struct {
		tool string
		args map[string]string
	}{
		{"browser_action", map[string]string{"command": "click", "selector": "#login"}},
		{"browser_action", map[string]string{"command": "type", "selector": "#user", "text": "x"}},
		{"browser_action", map[string]string{"command": "fill_form", "fields": `{"#user":"x"}`}},
		{"browser_action", map[string]string{"fields": `{"#user":"x"}`}}, // no command: a fill_form
		{"browser_action", map[string]string{"command": "submit"}},
		{"browser_action", map[string]string{"command": "execute_js", "code": "document.cookie"}},
		{"browser_action", map[string]string{"code": "document.cookie"}}, // no command: an execute_js
		{"browser_action", map[string]string{"command": "get_html"}},
		{"browser_action", map[string]string{"command": "snapshot"}},
		{"browser_action", map[string]string{"command": "screenshot"}},
		{"browser_action", map[string]string{"command": "get_cookies"}},
		{"browser_action", map[string]string{"command": "set_cookie", "name": "a", "value": "b"}},
		{"browser_action", map[string]string{"command": "save_session", "name": "s"}},
		{"browser_action", map[string]string{"command": "load_session", "name": "s"}},
		{"browser_action", map[string]string{"command": "extract_links"}},
		{"browser_action", map[string]string{"command": "discover_client_routes"}},
		{"browser_action", map[string]string{"command": "get_url"}},
		{"browser_action", map[string]string{"command": "iframe", "selector": "iframe"}},
		{"browser_action", map[string]string{"command": "scroll"}},
		{"browser_action", map[string]string{"command": "wait"}},
		{"browser_action", map[string]string{"command": "select", "selector": "#s", "text": "x"}},
		{"browser_action", map[string]string{"command": "a_command_added_later"}},
		{"page_agent", map[string]string{"command": "discover_menus"}},
		{"page_agent", map[string]string{"command": "interact", "id": "@xpa1", "action": "click"}},
	}
	// What moves away from the open page, or opens one, stays available.
	leaving := []struct {
		tool string
		args map[string]string
	}{
		{"browser_action", map[string]string{"command": "goto", "url": "https://lab.invalid/app"}},
		{"browser_action", map[string]string{"url": "https://lab.invalid/app"}},
		{"browser_action", map[string]string{"command": "launch", "url": "https://lab.invalid/"}},
		{"browser_action", map[string]string{"command": "new_tab", "url": "https://lab.invalid/"}},
		{"browser_action", map[string]string{"command": "goto", "url": "about:blank"}},
		{"browser_action", map[string]string{"command": "switch_tab", "tab_id": "tab_0"}},
		{"browser_action", map[string]string{"command": "main_frame"}},
		{"browser_action", map[string]string{"command": "close"}},
		{"browser_action", map[string]string{"command": "list_sessions"}},
		{"browser_action", map[string]string{"command": "verify_xss", "url": "https://lab.invalid/?q=x", "nonce": "n1"}},
		{"discover_client_routes", map[string]string{"url": "https://lab.invalid/"}},
		{"http_request", map[string]string{"url": "https://lab.invalid/api"}},
	}

	t.Run("the open page is on a page-dependency host", func(t *testing.T) {
		a, sink := pageHostAgent(t, "eng-doc", "sso.invalid")
		openPage(t, true, "https://sso.invalid/login?client=shop")
		for _, c := range acting {
			reason, blocked := runGate(a, c.tool, c.args)
			if !blocked || !strings.HasPrefix(reason, requestGateBlockPrefix) {
				t.Errorf("%s %v acted on a page-dependency host's page: blocked=%v reason=%q", c.tool, c.args, blocked, reason)
				continue
			}
			for _, want := range []string{
				c.tool + " is refused: the page it works on, https://sso.invalid/login?client=shop, is not a page of a target",
				"no tool works on such a host's pages",
				"Open a target page first (browser_action goto with a target URL), then repeat the call",
			} {
				if !strings.Contains(reason, want) {
					t.Errorf("%s %v: the refusal does not say %q: %q", c.tool, c.args, want, reason)
				}
			}
		}
		recs := requestRecords(sink)
		if len(recs) != len(acting) {
			t.Fatalf("refusal records = %d, want %d", len(recs), len(acting))
		}
		for i, r := range recs {
			if r.Action != "refuse" || r.Executed || r.Tool != acting[i].tool || r.Target != "https://sso.invalid/login?client=shop" ||
				r.Capability != enforce.RequestBrowserID || r.EngagementID != "eng-doc" || !strings.Contains(r.Reason, "is not a page of a target") {
				t.Fatalf("refusal record %d: %+v", i, r)
			}
		}
		for _, c := range leaving {
			if reason, blocked := runGate(a, c.tool, c.args); blocked && !heldForApproval(reason) {
				t.Errorf("%s %v moves away from the page and was blocked: %s", c.tool, c.args, reason)
			}
		}
		// Going there, or anywhere else outside the targets, by address stays refused.
		for _, u := range []string{"https://sso.invalid/login", "https://elsewhere.invalid/"} {
			if _, blocked := runGate(a, "browser_action", map[string]string{"command": "goto", "url": u}); !blocked {
				t.Errorf("goto %s was allowed", u)
			}
		}
	})

	t.Run("any address of the open page that is not a target's refuses", func(t *testing.T) {
		a, _ := pageHostAgent(t, "eng-doc2", "sso.invalid")
		for _, urls := range [][]string{
			{"https://lab.invalid/app", "https://sso.invalid/cb"}, // the tab and its history disagree
			{"https://sso.invalid/cb", "https://lab.invalid/app"},
			{"https://elsewhere.invalid/"},        // not even a listed host
			{"http://lab.invalid.evil.invalid/"},  // a lookalike of the target
			{"https://lab.invalid@sso.invalid/x"}, // userinfo that reads as the target
			{"HTTPS://SSO.invalid/"},
		} {
			openPage(t, true, urls...)
			if _, blocked := runGate(a, "browser_action", map[string]string{"command": "get_html"}); !blocked {
				t.Errorf("get_html ran with %v open", urls)
			}
		}
	})

	t.Run("the address of the open page cannot be read", func(t *testing.T) {
		a, sink := pageHostAgent(t, "eng-doc3", "sso.invalid")
		openPage(t, true)
		reason, blocked := runGate(a, "browser_action", map[string]string{"command": "click", "selector": "a"})
		if !blocked || !strings.Contains(reason, "the address of the page it works on could not be read") ||
			!strings.Contains(reason, "only works on a page that is known to be a target's") {
			t.Fatalf("blocked=%v reason=%q", blocked, reason)
		}
		if recs := requestRecords(sink); len(recs) != 1 || recs[0].Action != "refuse" || recs[0].Target != "" {
			t.Fatalf("audit trail: %+v", recs)
		}
	})

	t.Run("a target's page, a blank page and no page are acted on as before", func(t *testing.T) {
		a, sink := pageHostAgent(t, "eng-doc4", "sso.invalid")
		for _, urls := range [][]string{
			{"https://lab.invalid/app"},
			{"https://lab.invalid/app", "http://lab.invalid:8080/next"},
			{"https://www.lab.invalid/"}, // the scope's own "www." rule
			{"about:blank"},
			{"data:text/html,<p>x</p>"},
			{"chrome-error://chromewebdata/"},
			{"about:blank", "https://lab.invalid/"},
		} {
			openPage(t, true, urls...)
			for _, c := range acting {
				if reason, blocked := runGate(a, c.tool, c.args); blocked && !heldForApproval(reason) {
					t.Errorf("%v open, %s %v: %s", urls, c.tool, c.args, reason)
				}
			}
		}
		openPage(t, false) // no browser page at all
		for _, c := range acting {
			if reason, blocked := runGate(a, c.tool, c.args); blocked && !heldForApproval(reason) {
				t.Errorf("no page open, %s %v: %s", c.tool, c.args, reason)
			}
		}
		for _, r := range requestRecords(sink) {
			if r.Action == "refuse" {
				t.Fatalf("audit trail holds a refusal: %+v", r)
			}
		}
	})

	t.Run("an engagement without page-dependency hosts is not asked and not changed", func(t *testing.T) {
		a, _ := pageHostAgent(t, "eng-plain")
		asked := openPage(t, true, "https://sso.invalid/login") // could not happen: the egress refuses it
		for _, c := range append(acting, leaving...) {
			if reason, blocked := runGate(a, c.tool, c.args); blocked && !heldForApproval(reason) {
				t.Errorf("%s %v: %s", c.tool, c.args, reason)
			}
		}
		if *asked != 0 {
			t.Fatalf("the browser was asked for its open page %d time(s) for an engagement without page hosts", *asked)
		}
		// No engagement at all: the usual refusal, and the browser is not asked.
		bare := shellGateAgent(t, "active", &enforce.Enforcement{Audit: &enforce.MemorySink{}})
		reason, blocked := runGate(bare, "browser_action", map[string]string{"command": "get_html"})
		if !blocked || !strings.Contains(reason, "no authorized engagement") || *asked != 0 {
			t.Fatalf("no engagement: blocked=%v reason=%q asked=%d", blocked, reason, *asked)
		}
	})

	t.Run("commands that open a URL or leave the page do not ask for the open page", func(t *testing.T) {
		a, _ := pageHostAgent(t, "eng-doc5", "sso.invalid")
		asked := openPage(t, true, "https://sso.invalid/login")
		for _, c := range leaving {
			runGate(a, c.tool, c.args)
		}
		if *asked != 0 {
			t.Fatalf("asked %d time(s)", *asked)
		}
	})
}

// The document guard is asked by a tool that opens a URL and then works on the
// page it finds (discover_client_routes), and by the engine's credential login.
func TestDocumentGuardHoldsToolsThatOpenAPageAndThenWorkOnIt(t *testing.T) {
	a, sink := pageHostAgent(t, "eng-guard", "sso.invalid")

	for _, u := range []string{"https://lab.invalid/", "https://lab.invalid/app/route/", "http://www.lab.invalid/", "about:blank", "data:text/html,x", "chrome-error://chromewebdata/"} {
		if err := a.checkToolDocument("discover_client_routes", u); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	if recs := requestRecords(sink); len(recs) != 0 {
		t.Fatalf("an accepted page is not audited again: %+v", recs)
	}

	refused := map[string]string{
		"https://sso.invalid/login":        "the page it works on, https://sso.invalid/login, is not a page of a target",
		"https://sso.invalid/app/x/":       "is not a page of a target",
		"https://elsewhere.invalid/":       "is not a page of a target",
		"http://127.0.0.1:9137/":           "is not a page of a target",
		"https://lab.invalid@sso.invalid/": "is not a page of a target",
		"":                                 "the address of the page it works on could not be read",
	}
	for u, want := range refused {
		for _, tool := range []string{"discover_client_routes", "credential_login"} {
			err := a.checkToolDocument(tool, u)
			if err == nil || !strings.Contains(err.Error(), want) || !strings.HasPrefix(err.Error(), tool+" is refused: ") {
				t.Errorf("%s on %q: %v", tool, u, err)
			}
			if err != nil && strings.Contains(err.Error(), "browser_action goto") {
				t.Errorf("%s on %q: the hint for a model's tool call is in a tool's own error: %v", tool, u, err)
			}
		}
	}
	recs := requestRecords(sink)
	if len(recs) != 2*len(refused) {
		t.Fatalf("refusal records = %d, want %d", len(recs), 2*len(refused))
	}
	for _, r := range recs {
		if r.Action != "refuse" || r.Executed || r.Capability != enforce.RequestBrowserID || r.EngagementID != "eng-guard" ||
			(r.Tool != "discover_client_routes" && r.Tool != "credential_login") {
			t.Fatalf("refusal record: %+v", r)
		}
	}

	// It applies to an engagement that lists page-dependency hosts and to a scan
	// the request gate is on for; otherwise it says nothing.
	plain, plainSink := pageHostAgent(t, "eng-guard-plain")
	if err := plain.checkToolDocument("discover_client_routes", "https://sso.invalid/login"); err != nil {
		t.Fatalf("an engagement without page hosts: %v", err)
	}
	passive, _ := pageHostAgent(t, "eng-guard-passive", "sso.invalid")
	passive.SetActivityPolicy("passive", "passive", nil)
	if err := passive.checkToolDocument("discover_client_routes", "https://sso.invalid/login"); err != nil {
		t.Fatalf("a passive scan (the passive floor refuses its browser everything, in its own words): %v", err)
	}
	if recs := requestRecords(plainSink); len(recs) != 0 {
		t.Fatalf("audit trail of the engagement without page hosts: %+v", recs)
	}

	// The agent installs it where its browser tools and its credential login
	// find it.
	real := requestGateRealAgent(t, "active", a.enforcement, a.localGuard)
	if real.registry.DocumentGuard() == nil || real.registry.DestinationGuard() == nil {
		t.Fatal("the agent's registry has no document guard")
	}
	if err := real.registry.DocumentGuard()("discover_client_routes", "https://sso.invalid/login"); err == nil {
		t.Fatal("the registry's document guard is not the agent's")
	}
}

// The passive floor comes first. While a scan is passive, or its reconnaissance
// is passive-only, its browser connects to nothing: a page-dependency host is
// refused at the egress like a target, nothing is recorded as allowed, and a
// browser tool is refused in the floor's words, not in this feature's.
func TestPageHostStaysRefusedUnderThePassiveFloor(t *testing.T) {
	click := map[string]string{"command": "click", "selector": "#login"}
	floors := []struct {
		name   string
		floor  func(*Agent)
		egress string // what the browser is told
		lead   string // how a refusal under this floor starts
		lifts  bool
	}{
		{"a passive scan", func(a *Agent) { a.SetActivityPolicy("passive", "passive", nil) },
			"the scan is passive-only, so its browser connects to nothing", "passive-only scan: ", false},
		{"passive-only reconnaissance", func(a *Agent) { a.SetActivityPolicy("passive", "active", []string{"lab.invalid"}) },
			"the scan's reconnaissance is passive-only, so its browser connects to nothing", enforce.PassiveReconLead, true},
	}
	for i, f := range floors {
		t.Run(f.name, func(t *testing.T) {
			id := fmt.Sprintf("eng-floor-%d", i)
			a, sink := pageHostAgent(t, id, "cdn.invalid", "sso.invalid:8443")
			f.floor(a)
			if !a.requestGateOn() || !a.shellGatePassiveNow() {
				t.Fatalf("the scan is not under the passive floor: gate on=%v passive=%v", a.requestGateOn(), a.shellGatePassiveNow())
			}

			for _, dest := range []string{"cdn.invalid:443", "cdn.invalid:80", "sso.invalid:8443", "lab.invalid:443"} {
				for n := 0; n < 3; n++ {
					err := a.checkBrowserDestination(dest)
					if err == nil || !strings.Contains(err.Error(), f.egress) {
						t.Fatalf("%s under the floor: %v", dest, err)
					}
				}
			}
			if deps := pageDependencyRecords(sink); len(deps) != 0 {
				t.Fatalf("a connection was recorded as an allowed page dependency under the floor: %+v", deps)
			}
			recs := requestRecords(sink)
			if len(recs) != 4 {
				t.Fatalf("one refusal per destination: %d records %+v", len(recs), recs)
			}
			for _, r := range recs {
				if r.Action != "refuse" || r.Executed || r.Tool != "browser" || !strings.HasPrefix(r.Reason, f.lead) {
					t.Fatalf("record under the floor: %+v", r)
				}
			}

			// A browser tool is refused by the floor whatever page is open, and
			// the refusal does not call a target's page something else.
			for _, page := range []string{"https://lab.invalid/app", "https://cdn.invalid/lib.html"} {
				openPage(t, true, page)
				reason, blocked := runGate(a, "browser_action", click)
				if !blocked || !strings.HasPrefix(reason, requestGateBlockPrefix+f.lead) {
					t.Fatalf("a click with %s open: blocked=%v reason=%q", page, blocked, reason)
				}
				if strings.Contains(reason, "is not a page of a target") || strings.Contains(reason, "Open a target page first") {
					t.Fatalf("the floor's refusal is worded as a page-dependency refusal: %q", reason)
				}
			}
			// The document guard adds nothing: there is no page to work on.
			for _, u := range []string{"https://lab.invalid/login", "https://cdn.invalid/", ""} {
				if err := a.checkToolDocument("credential_login", u); err != nil {
					t.Fatalf("the document guard under the floor, %q: %v", u, err)
				}
			}
			// A delegated agent is under the same floor with the same list.
			if !f.lifts {
				child := newBatchExecAgent(t, false)
				child.targets = nil
				a.inheritShellGate(child)
				if err := child.checkBrowserDestination("cdn.invalid:443"); err == nil || !strings.Contains(err.Error(), f.egress) {
					t.Fatalf("a delegated agent's browser under the floor: %v", err)
				}
				return
			}

			// The reconnaissance step ends: the list counts again, and so do
			// this feature's own refusals.
			a.finishPassiveReconGuard()
			if a.shellGatePassiveNow() {
				t.Fatal("the passive reconnaissance step did not end")
			}
			if err := a.checkBrowserDestination("cdn.invalid:443"); err != nil {
				t.Fatalf("a page-dependency host after the floor lifted: %v", err)
			}
			if err := a.checkBrowserDestination("elsewhere.invalid:443"); err == nil {
				t.Fatal("the browser is not held to the scope after the floor lifted")
			}
			if deps := pageDependencyRecords(sink); len(deps) != 1 || deps[0].Target != "cdn.invalid:443" || deps[0].Action != "allow" {
				t.Fatalf("page-dependency records after the floor lifted: %+v", deps)
			}
			openPage(t, true, "https://cdn.invalid/lib.html")
			if reason, blocked := runGate(a, "browser_action", click); !blocked || !strings.Contains(reason, "is not a page of a target") {
				t.Fatalf("a click on a page-dependency host's page after the floor lifted: blocked=%v reason=%q", blocked, reason)
			}
			if err := a.checkToolDocument("credential_login", "https://cdn.invalid/"); err == nil {
				t.Fatal("the document guard says nothing after the floor lifted")
			}
		})
	}
}

// The approval hold and the page-dependency hosts, together. A script the scan
// runs in a target's page is held for an operator with or without the list. With
// it, the request the operator answers says what an approval would also let the
// script do: send requests to the listed hosts, which no tool may be aimed at.
func TestApprovalForABrowserScriptNamesThePageHostsItCanReach(t *testing.T) {
	script := map[string]string{"command": "execute_js", "code": "document.title"}
	why := func(a *Agent) string {
		t.Helper()
		calls := a.classifyCall("browser_action", script)
		if len(calls) != 1 {
			t.Fatalf("a browser script reads as %d calls, want 1", len(calls))
		}
		if calls[0].Class <= effect.ReadOnly {
			t.Fatalf("a browser script is classed %v: it must be held", calls[0].Class)
		}
		return calls[0].Why
	}

	without, _ := pageHostAgent(t, "ph-script-none")
	plain := why(without)
	if strings.Contains(plain, "page-dependency") {
		t.Fatalf("an engagement that lists no page hosts mentions them: %q", plain)
	}

	with, _ := pageHostAgent(t, "ph-script-two", "cdn.pagehosts.test", "login.pagehosts.test:8443")
	got := why(with)
	if !strings.HasPrefix(got, plain) {
		t.Fatalf("the reason a script is held changed with the list:\n%q\n%q", plain, got)
	}
	for _, want := range []string{"cdn.pagehosts.test", "login.pagehosts.test:8443", "not targets", "can send requests to them"} {
		if !strings.Contains(got, want) {
			t.Errorf("the approval request for a browser script does not say %q: %q", want, got)
		}
	}

	// A long list is named in part and counted, never dropped.
	var many []string
	for i := 0; i < 8; i++ {
		many = append(many, fmt.Sprintf("h%d.pagehosts.test", i))
	}
	long, _ := pageHostAgent(t, "ph-script-many", many...)
	if got := why(long); !strings.Contains(got, "h4.pagehosts.test and 3 more") || strings.Contains(got, "h5.pagehosts.test") {
		t.Errorf("eight listed hosts: %q", got)
	}

	// A page load carries no text of the call into the page, so it carries no
	// note: it reaches what the page reaches.
	for _, c := range with.classifyCall("browser_action", map[string]string{"command": "goto", "url": "http://lab.invalid/"}) {
		if strings.Contains(c.Why, "page-dependency") {
			t.Errorf("a page load carries the note: %q", c.Why)
		}
	}
}

// An approval is given for a group of commands, not for one call, and every
// group of the two browser tools holds a command through which text of the
// call runs as script in the page: select beside click, the page agent's
// commands that build their script from the call, verify_xss with a value of
// the call's own. So whichever command asks first, the approval request names
// the listed hosts and says how the approval lets the scan reach them.
func TestEveryBrowserApprovalNamesThePageHostsItsScriptsCanReach(t *testing.T) {
	type call struct {
		tool string
		args map[string]string
		says string // how this approval lets a script run
	}
	browser := func(says, command string, more ...string) call {
		args := map[string]string{"command": command}
		for i := 0; i+1 < len(more); i += 2 {
			args[more[i]] = more[i+1]
		}
		return call{"browser_action", args, says}
	}
	agentCall := func(command string, more ...string) call {
		c := browser(pageAgentScriptReach, command, more...)
		c.tool = "page_agent"
		return c
	}
	calls := []call{
		browser(pageHostScriptReach, "execute_js", "code", "document.title"),
		browser(pageHostScriptReach, "goto", "url", "data:text/html,<p>lab</p>"),
		// One approval covers all five; select is the one that runs call text.
		browser(pageHostSelectReach, "select", "selector", "#size", "text", "L"),
		browser(pageHostSelectReach, "click", "selector", "#go"),
		browser(pageHostSelectReach, "type", "selector", "#q", "text", "apple"),
		browser(pageHostSelectReach, "submit", "selector", "form"),
		browser(pageHostSelectReach, "fill_form", "fields", `{"q":"apple"}`),
		browser(pageHostProbeReach, "verify_xss", "url", "http://lab.invalid/?q=x", "nonce", "XV-1"),
		browser(pageHostProbeReach, "verify_path_template_xss", "url", "http://lab.invalid/"),
		browser(pageHostUnknownReach, "a_command_added_later"),
		// One approval covers every command of the page agent.
		agentCall("interact", "id", "1", "action", "click"),
		agentCall("hover_probe", "id", "1"),
		agentCall("wait_element", "selector", "#go"),
		agentCall("get_element_state", "id", "1"),
		agentCall("discover_menus"),
		agentCall("discover_ui"),
		agentCall("get_menu_tree"),
	}
	held := func(a *Agent, c call) enforce.HeldCall {
		t.Helper()
		got := a.classifyCall(c.tool, c.args)
		if len(got) != 1 {
			t.Fatalf("%s %s reads as %d calls, want 1", c.tool, c.args["command"], len(got))
		}
		if got[0].Class <= effect.ReadOnly {
			t.Fatalf("%s %s is classed %v: it must be held", c.tool, c.args["command"], got[0].Class)
		}
		return got[0]
	}

	without, _ := pageHostAgent(t, "ph-reach-none")
	with, _ := pageHostAgent(t, "ph-reach-two", "cdn.pagehosts.test", "login.pagehosts.test:8443")
	for _, c := range calls {
		name := c.tool + " " + c.args["command"]
		plain, noted := held(without, c), held(with, c)
		if strings.Contains(plain.Why, "page-dependency") {
			t.Errorf("%s: an engagement that lists no page hosts mentions them: %q", name, plain.Why)
		}
		// The list changes what the operator is told, never what is held or
		// what the approval covers.
		if noted.Class != plain.Class || noted.Reach() != plain.Reach() || !strings.HasPrefix(noted.Why, plain.Why) {
			t.Errorf("%s: the list changed the hold itself:\n%+v\n%+v", name, plain, noted)
		}
		for _, want := range []string{"cdn.pagehosts.test", "login.pagehosts.test:8443", "not targets", "can send requests to them as well", c.says} {
			if !strings.Contains(noted.Why, want) {
				t.Errorf("%s: the approval request does not say %q: %q", name, want, noted.Why)
			}
		}
	}

	// Calls of one group ask for one approval, so the note has to be on the
	// request whichever of them comes first.
	if a, b := held(with, calls[2]), held(with, calls[3]); a.Reach() != b.Reach() {
		t.Errorf("select and click are no longer one approval (%q, %q): the note for click may be dropped, not before", a.Reach(), b.Reach())
	}
	if a, b := held(with, calls[10]), held(with, calls[14]); a.Reach() != b.Reach() {
		t.Errorf("the page agent's commands are no longer one approval (%q, %q)", a.Reach(), b.Reach())
	}
}
