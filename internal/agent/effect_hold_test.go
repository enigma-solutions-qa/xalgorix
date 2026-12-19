package agent

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/approval"
	"github.com/xalgord/xalgorix/v4/internal/capability"
	"github.com/xalgord/xalgorix/v4/internal/enforce"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
	"github.com/xalgord/xalgorix/v4/internal/specialist"
	"github.com/xalgord/xalgorix/v4/internal/tools/httpclient"
)

// Helpers for the effect hold (effect_hold.go). Nothing in these tests reaches a
// real host: destinations are ".invalid" names that are only judged, or servers
// on loopback ports provisioned for one test.

// holdQueue is an operator approval queue of its own, in the test's directory.
func holdQueue(t *testing.T) *approval.Queue {
	t.Helper()
	q, err := approval.Open(filepath.Join(t.TempDir(), "approvals.json"), 0)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// operatorDecides answers every pending approval request the way an operator
// would in the dashboard, and returns the ids it decided.
func operatorDecides(t *testing.T, q *approval.Queue, approve bool) []string {
	t.Helper()
	if q == nil {
		return nil
	}
	var ids []string
	for _, p := range q.Pending("") {
		if err := q.Decide(p.ID, approve, "test-operator", ""); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, p.ID)
	}
	return ids
}

// runGateApproved is runGate for a call the effect hold keeps: the operator
// approves what it is waiting for and the model repeats the call. A call that is
// not held, or that is refused for good, is returned as runGate returned it.
func runGateApproved(t *testing.T, a *Agent, q *approval.Queue, tool string, args map[string]string) (string, bool) {
	t.Helper()
	reason, blocked := runGate(a, tool, args)
	if !blocked || !strings.HasPrefix(reason, effectHoldBlockPrefix) {
		return reason, blocked
	}
	if len(operatorDecides(t, q, true)) == 0 {
		return reason, blocked
	}
	return runGate(a, tool, args)
}

// recordsWithAction keeps the audit records with one of the given actions.
func recordsWithAction(recs []enforce.Record, actions ...string) []enforce.Record {
	var out []enforce.Record
	for _, r := range recs {
		for _, a := range actions {
			if r.Action == a {
				out = append(out, r)
				break
			}
		}
	}
	return out
}

// hitLog is what a loopback test server received, by method and path. It is the
// ground truth of these tests: a held request must not be in it.
type hitLog struct {
	mu   sync.Mutex
	seen []string
}

func (h *hitLog) serve(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	h.seen = append(h.seen, r.Method+" "+r.URL.Path)
	h.mu.Unlock()
	_, _ = io.WriteString(w, "SERVED "+r.Method+" "+r.URL.Path)
}

func (h *hitLog) count(prefix string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, s := range h.seen {
		if strings.HasPrefix(s, prefix) {
			n++
		}
	}
	return n
}

// runRealTool is what the dispatch loop does with a call, through the agent's
// real registry: the guard chain, the release at the point of execution, the
// tool itself, and the holds raised while it ran.
func runRealTool(t *testing.T, a *Agent, tool string, args map[string]string) (string, bool) {
	t.Helper()
	reason, blocked := a.guardToolCall(tool, args)
	if blocked {
		return reason, true
	}
	a.releaseShellCall(tool, args)
	res, err := a.registry.Execute(tool, args)
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	return res.Output + res.Error + a.takeHoldNotes(), false
}

func loopbackAgent(t *testing.T, mode string, enf *enforce.Enforcement, ports ...int) *Agent {
	t.Helper()
	return requestGateRealAgent(t, mode, enf, scopeguard.Config{BindAddr: "127.0.0.1", Port: 9137, AllowLoopbackPorts: ports})
}

// The acceptance tests of the hold, end to end through the real request tools
// against a server on a loopback port provisioned for the test: a GET is sent
// and not held; a POST is held and NOT sent; the approved one is sent when the
// model repeats it; a denied one stays refused; the audit trail says each.
func TestEffectHoldEndToEndThroughTheRealTools(t *testing.T) {
	var log hitLog
	srv := httptest.NewServer(http.HandlerFunc(log.serve))
	defer srv.Close()
	port := portOf(t, srv.URL)
	dest := "127.0.0.1:" + strconv.Itoa(port)

	q := holdQueue(t)
	sink := &enforce.MemorySink{}
	eng := authzEngagement(t, "eng-hold", dest)
	a := loopbackAgent(t, "active", &enforce.Enforcement{ScanID: "scan-hold", Engagement: eng, Approvals: q, Audit: sink}, port)

	// Read-only requests keep running without a hold.
	for _, tool := range []string{"http_request", "send_request"} {
		out, blocked := runRealTool(t, a, tool, map[string]string{"method": "GET", "url": srv.URL + "/read?q=1"})
		if blocked || !strings.Contains(out, "SERVED GET /read") {
			t.Fatalf("%s GET: blocked=%v out=%q", tool, blocked, out)
		}
	}
	if n := len(q.Pending("")); n != 0 {
		t.Fatalf("a GET asked for an approval: %d pending", n)
	}

	// A POST is held: refused with the reason and the approval id, and not sent.
	post := map[string]string{"method": "POST", "url": srv.URL + "/api/items", "body": "a=1"}
	out, blocked := runRealTool(t, a, "http_request", post)
	if !blocked || !strings.HasPrefix(out, effectHoldBlockPrefix) ||
		!strings.Contains(out, "http_request POST "+dest+" is mutating (POST changes state on the target)") ||
		!strings.Contains(out, "held for an operator's approval and was not run") {
		t.Fatalf("held POST: blocked=%v out=%q", blocked, out)
	}
	pending := q.Pending("eng-hold")
	if len(pending) != 1 {
		t.Fatalf("pending = %+v", pending)
	}
	p := pending[0]
	if !strings.Contains(out, "Approval request "+p.ID+" is waiting for an operator") {
		t.Fatalf("the refusal does not carry the approval id %s: %q", p.ID, out)
	}
	if p.Kind != enforce.HoldRequest || p.ToolName != "http_request" || p.Method != "POST" || p.Destination != dest ||
		p.Effect != "mutating" || p.CapabilityID != enforce.RequestHTTPID || p.Detail != "POST "+srv.URL+"/api/items" {
		t.Fatalf("the approval request does not describe the call: %+v", p)
	}
	// Repeating it before anyone answered changes nothing and asks nobody twice.
	if out, blocked := runRealTool(t, a, "http_request", post); !blocked || !strings.Contains(out, p.ID) || len(q.Pending("")) != 1 {
		t.Fatalf("repeat before the decision: blocked=%v pending=%d out=%q", blocked, len(q.Pending("")), out)
	}
	if n := log.count("POST"); n != 0 {
		t.Fatalf("a held POST reached the server %d time(s): %v", n, log.seen)
	}

	// The operator approves; the model repeats the call; now it is sent.
	if err := q.Decide(p.ID, true, "ops", "lab copy"); err != nil {
		t.Fatal(err)
	}
	if out, blocked := runRealTool(t, a, "http_request", post); blocked || !strings.Contains(out, "SERVED POST /api/items") {
		t.Fatalf("approved POST on the repeat call: blocked=%v out=%q", blocked, out)
	}
	// One approval covers the tool, the method and the destination for the scan.
	if out, blocked := runRealTool(t, a, "http_request", map[string]string{"method": "POST", "url": srv.URL + "/api/other", "body": "b=2"}); blocked ||
		!strings.Contains(out, "SERVED POST /api/other") {
		t.Fatalf("a second POST to the approved destination: blocked=%v out=%q", blocked, out)
	}
	if n := log.count("POST"); n != 2 || len(q.Pending("")) != 0 {
		t.Fatalf("POSTs received = %d (want 2), pending = %d", n, len(q.Pending("")))
	}

	// Another method, and the same method through the other tool, are not covered.
	if out, blocked := runRealTool(t, a, "http_request", map[string]string{"method": "PUT", "url": srv.URL + "/api/items/1", "body": "a=2"}); !blocked ||
		!strings.Contains(out, "http_request PUT "+dest) {
		t.Fatalf("PUT after a POST approval: blocked=%v out=%q", blocked, out)
	}
	deniedCall := map[string]string{"method": "POST", "url": srv.URL + "/api/denied", "body": "a=1"}
	out, blocked = runRealTool(t, a, "send_request", deniedCall)
	if !blocked || !strings.Contains(out, "send_request POST "+dest) {
		t.Fatalf("send_request POST after an http_request approval: blocked=%v out=%q", blocked, out)
	}
	var deniedID string
	for _, r := range q.Pending("") {
		if r.ToolName == "send_request" {
			deniedID = r.ID
		}
	}
	if deniedID == "" {
		t.Fatalf("no approval request for send_request: %+v", q.Pending(""))
	}
	// A denial stands: the call stays refused and is not asked for again.
	if err := q.Decide(deniedID, false, "ops", "not that endpoint"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		out, blocked = runRealTool(t, a, "send_request", deniedCall)
		if !blocked || !strings.HasPrefix(out, effectHoldBlockPrefix) || !strings.Contains(out, "An operator denied it (approval request "+deniedID) ||
			!strings.Contains(out, "not that endpoint") {
			t.Fatalf("denied POST, repeat %d: blocked=%v out=%q", i+1, blocked, out)
		}
	}
	if left := q.Pending(""); len(left) != 1 || left[0].Method != "PUT" {
		t.Fatalf("a denied call was asked for again: %+v", left)
	}

	// Intrusive calls need an operator present. This scan has none (it is not
	// attended), so a DELETE is not assessable, and nobody is asked.
	out, blocked = runRealTool(t, a, "http_request", map[string]string{"method": "DELETE", "url": srv.URL + "/api/items/1"})
	if !blocked || !strings.Contains(out, "is intrusive (DELETE removes data on the target)") || !strings.Contains(out, "No operator is present") {
		t.Fatalf("DELETE in an unattended scan: blocked=%v out=%q", blocked, out)
	}
	// A GET whose URL names a destructive action is held like a write.
	out, blocked = runRealTool(t, a, "http_request", map[string]string{"url": srv.URL + "/admin/users/7/delete"})
	if !blocked || !strings.Contains(out, `its URL names a destructive action ("delete")`) {
		t.Fatalf("GET to a destructive URL: blocked=%v out=%q", blocked, out)
	}
	if n := log.count("PUT") + log.count("DELETE") + log.count("POST /api/denied") + log.count("GET /admin"); n != 0 {
		t.Fatalf("held or refused requests reached the server: %v", log.seen)
	}
	if n := len(q.Pending("")); n != 2 { // the PUT and the destructive GET
		t.Fatalf("pending = %d, want 2: %+v", n, q.Pending(""))
	}

	// The audit trail, one file with the typed gate's: every hold, every
	// refusal and every release, each with what decided it.
	var held, denied, unattended, readAllowed, writeAllowed int
	for _, r := range sink.Records() {
		if r.EngagementID != "eng-hold" || r.ScanID != "scan-hold" || r.Capability != enforce.RequestHTTPID {
			t.Errorf("audit record: %+v", r)
		}
		switch {
		case r.Action == "require_approval":
			held++
			if r.Executed || r.Status != "refused" || r.ApprovalID == "" || r.Effect != "mutating" || r.Mode != "approval" || r.Target != dest {
				t.Errorf("hold record: %+v", r)
			}
		case r.Action == "refuse" && r.ApprovalID == deniedID:
			denied++
			if r.Executed || r.Effect != "mutating" {
				t.Errorf("denial record: %+v", r)
			}
		case r.Action == "not_assessable":
			unattended++
			if r.Executed || r.Status != "not_assessable" || r.Effect != "intrusive" || r.Mode != "attended" || r.ApprovalID != "" {
				t.Errorf("not-assessable record: %+v", r)
			}
		case r.Action == "allow" && r.Effect == "read-only":
			readAllowed++
			if !r.Executed || r.Mode != "active" || r.ApprovalID != "" {
				t.Errorf("release record of a GET: %+v", r)
			}
		case r.Action == "allow" && r.Effect == "mutating":
			writeAllowed++
			if !r.Executed || r.Mode != "approval" || r.ApprovalID != p.ID {
				t.Errorf("release record of the approved POST: %+v", r)
			}
		default:
			t.Errorf("unexpected audit record: %+v", r)
		}
	}
	// Held: the POST twice, the PUT, the send_request POST, the destructive GET.
	if held != 5 || denied != 2 || unattended != 1 || readAllowed != 2 || writeAllowed != 2 {
		t.Fatalf("audit trail: %d held, %d denied, %d not assessable, %d reads and %d writes released\n%+v",
			held, denied, unattended, readAllowed, writeAllowed, sink.Records())
	}
}

// Attendance: an intrusive call needs an operator present, and a scan started by
// a machine API token never has one, whatever mode it asked for and whatever is
// on file in the approval queue. A mutating call of such a scan can still be
// approved by an operator in the dashboard.
func TestEffectHoldAMachineTokenScanNeverSatisfiesAttendance(t *testing.T) {
	del := map[string]string{"method": "DELETE", "url": "https://lab.invalid/api/users/1"}
	post := map[string]string{"method": "POST", "url": "https://lab.invalid/api/users", "body": "a=1"}
	const tool = "hydra lab.invalid ssh" // an exploitation tool by name; nothing here runs it

	q := holdQueue(t)
	sink := &enforce.MemorySink{}
	eng := authzEngagement(t, "eng-machine", "lab.invalid")
	machine := shellGateAgent(t, "attended", &enforce.Enforcement{ScanID: "scan-m", Engagement: eng, Approvals: q, Audit: sink})
	machine.machineOrigin = true

	for _, c := range []struct {
		tool string
		args map[string]string
		want string
	}{
		{"http_request", del, "http_request DELETE lab.invalid:443 is intrusive"},
		{"send_request", del, "send_request DELETE lab.invalid:443 is intrusive"},
		{"terminal_execute", shellArgs(tool), "terminal_execute hydra lab.invalid is intrusive"},
	} {
		reason, blocked := runGate(machine, c.tool, c.args)
		if !blocked || !strings.HasPrefix(reason, effectHoldBlockPrefix) || !strings.Contains(reason, c.want) ||
			!strings.Contains(reason, "No operator is present") || !strings.Contains(reason, "never one a machine API token started") {
			t.Errorf("machine-token scan, %s: blocked=%v reason=%q", c.tool, blocked, reason)
		}
	}
	if n := len(q.Pending("")); n != 0 {
		t.Fatalf("an approval was asked for a call no machine-token scan can run: %+v", q.Pending(""))
	}
	recs := sink.Records()
	if len(recs) != 3 {
		t.Fatalf("audit records = %d: %+v", len(recs), recs)
	}
	for _, r := range recs {
		if r.Action != "not_assessable" || r.Status != "not_assessable" || r.Executed || r.Effect != "intrusive" || r.Mode != "attended" {
			t.Errorf("machine-token record: %+v", r)
		}
	}
	// An approval on file for exactly that call does not stand in for the operator.
	reach := "http_request DELETE lab.invalid:443 [intrusive]"
	if _, err := q.Enqueue(approval.Request{ID: "appr-on-file", EngagementID: "eng-machine", CapabilityID: enforce.RequestHTTPID, Target: reach}); err != nil {
		t.Fatal(err)
	}
	if err := q.Decide("appr-on-file", true, "ops", ""); err != nil {
		t.Fatal(err)
	}
	if reason, blocked := runGate(machine, "http_request", del); !blocked || !strings.Contains(reason, "No operator is present") {
		t.Fatalf("an approval released an intrusive call of a machine-token scan: blocked=%v reason=%q", blocked, reason)
	}
	// The same scan started from the dashboard, attended: that approval counts.
	attended := shellGateAgent(t, "attended", &enforce.Enforcement{ScanID: "scan-a", Engagement: eng, Approvals: q, Audit: &enforce.MemorySink{}})
	if reason, blocked := runGate(attended, "http_request", del); blocked {
		t.Fatalf("attended and approved: %s", reason)
	}
	// Attended but not yet approved: held for the operator who attends.
	reason, blocked := runGate(attended, "terminal_execute", shellArgs(tool))
	if !blocked || !strings.Contains(reason, "held for the approval of the operator attending this scan") || len(q.Pending("")) != 1 {
		t.Fatalf("attended, not approved: blocked=%v pending=%d reason=%q", blocked, len(q.Pending("")), reason)
	}
	if _, blocked := runGateApproved(t, attended, q, "terminal_execute", shellArgs(tool)); blocked {
		t.Fatal("attended and approved shell tool was refused")
	}
	// A dashboard scan that is not attended has nobody present either.
	unattended := shellGateAgent(t, "active", &enforce.Enforcement{Engagement: eng, Approvals: q})
	if reason, blocked := runGate(unattended, "send_request", del); !blocked || !strings.Contains(reason, "No operator is present") {
		t.Fatalf("unattended scan: blocked=%v reason=%q", blocked, reason)
	}

	// A mutating call of the machine-token scan is held like any other and runs
	// once an operator approved it.
	reason, blocked = runGate(machine, "http_request", post)
	if !blocked || !strings.Contains(reason, "is waiting for an operator") {
		t.Fatalf("machine-token scan, POST: blocked=%v reason=%q", blocked, reason)
	}
	if _, blocked := runGateApproved(t, machine, q, "http_request", post); blocked {
		t.Fatal("an approved POST of a machine-token scan was refused")
	}
}

// The browser is held by its commands: reading and opening pages run, input a
// user would give a page, a script and the injection check wait for an operator.
func TestEffectHoldCoversTheBrowserAndThePageAgent(t *testing.T) {
	q := holdQueue(t)
	sink := &enforce.MemorySink{}
	eng := authzEngagement(t, "eng-br", "lab.invalid")
	a := shellGateAgent(t, "active", &enforce.Enforcement{ScanID: "scan-br", Engagement: eng, Approvals: q, Audit: sink})
	u := "https://lab.invalid/app"

	for _, args := range []map[string]string{
		{"command": "launch", "url": u}, {"command": "goto", "url": u}, {"url": u}, {"command": "new_tab", "url": u},
		{"command": "snapshot"}, {"command": "get_html"}, {"command": "screenshot"}, {"command": "extract_links"},
		{"command": "get_cookies"}, {"command": "scroll"}, {"command": "wait"}, {"command": "goto", "url": "about:blank"},
	} {
		if reason, blocked := runGate(a, "browser_action", args); blocked {
			t.Errorf("read-only browser command %v was held: %s", args, reason)
		}
	}
	if reason, blocked := runGate(a, "discover_client_routes", map[string]string{"url": u}); blocked {
		t.Errorf("discover_client_routes was held: %s", reason)
	}
	if n := len(q.Pending("")); n != 0 {
		t.Fatalf("a read-only browser command asked for an approval: %+v", q.Pending(""))
	}

	click := map[string]string{"command": "click", "selector": "#buy"}
	reason, blocked := runGate(a, "browser_action", click)
	if !blocked || !strings.HasPrefix(reason, effectHoldBlockPrefix) || !strings.Contains(reason, "browser_action interact is mutating") {
		t.Fatalf("click: blocked=%v reason=%q", blocked, reason)
	}
	p := q.Pending("")
	if len(p) != 1 || p[0].Kind != enforce.HoldBrowser || p[0].Method != "interact" || p[0].Destination != "" ||
		p[0].CapabilityID != enforce.RequestBrowserID || p[0].Detail != "browser_action click selector=#buy" {
		t.Fatalf("approval request of a click: %+v", p)
	}
	operatorDecides(t, q, true)
	// One approval covers the group: what a user does to a page.
	for _, args := range []map[string]string{
		click, {"command": "type", "selector": "#q", "text": "apple"}, {"command": "submit", "selector": "form"},
		{"command": "select", "selector": "#size", "value": "L"}, {"fields": `{"#email":"a@b.c"}`},
	} {
		if reason, blocked := runGate(a, "browser_action", args); blocked {
			t.Errorf("after the interact approval, %v: %s", args, reason)
		}
	}
	// A script, the injection check, the page agent and a document written in
	// the call are other groups, each with its own approval.
	others := []struct {
		tool string
		args map[string]string
		want string
	}{
		{"browser_action", map[string]string{"command": "execute_js", "code": "fetch('/api/x', {method: 'POST'})"}, "browser_action script is mutating"},
		{"browser_action", map[string]string{"command": "verify_xss", "url": u + "?q=x", "nonce": "n1"}, "browser_action injection-check lab.invalid:443 is mutating"},
		{"page_agent", map[string]string{"command": "open the cart and check out"}, "page_agent interact is mutating"},
		{"browser_action", map[string]string{"command": "drag", "selector": "#a"}, "browser_action drag is mutating"},
	}
	for _, c := range others {
		reason, blocked := runGate(a, c.tool, c.args)
		if !blocked || !strings.HasPrefix(reason, effectHoldBlockPrefix) || !strings.Contains(reason, c.want) {
			t.Errorf("%s %v: blocked=%v reason=%q, want %q", c.tool, c.args, blocked, reason, c.want)
		}
	}
	if reason, blocked := runGate(a, "browser_action", map[string]string{"command": "goto", "url": "data:text/html,<form></form>"}); !blocked ||
		!strings.Contains(reason, "browser_action script is mutating") {
		t.Errorf("a document written in the call: blocked=%v reason=%q", blocked, reason)
	}
	// A page load is a GET of its URL: the browser is no way around what a
	// request tool's GET is held for.
	for _, c := range []struct {
		tool string
		args map[string]string
		want string
	}{
		{"browser_action", map[string]string{"command": "goto", "url": "https://lab.invalid/admin/users/7/delete"}, "browser_action open lab.invalid:443 is mutating"},
		{"discover_client_routes", map[string]string{"url": "https://lab.invalid/account/remove"}, "discover_client_routes open lab.invalid:443 is mutating"},
		{"browser_action", map[string]string{"command": "new_tab", "url": "https://lab.invalid/users/1?_method=DELETE"}, "browser_action open lab.invalid:443 is intrusive"},
	} {
		reason, blocked := runGate(a, c.tool, c.args)
		if !blocked || !strings.HasPrefix(reason, effectHoldBlockPrefix) || !strings.Contains(reason, c.want) {
			t.Errorf("%s %v: blocked=%v reason=%q, want %q", c.tool, c.args, blocked, reason, c.want)
		}
	}
	held := recordsWithAction(sink.Records(), "require_approval")
	for _, r := range held {
		if r.Capability != enforce.RequestBrowserID || r.Executed || r.ApprovalID == "" {
			t.Errorf("browser hold record: %+v", r)
		}
	}
	// The click, the four other groups, the data: document (the script group
	// again, same pending request) and the two destructive page loads.
	if len(held) != 8 {
		t.Fatalf("browser hold records = %d, want 8: %+v", len(held), held)
	}
}

// The shell: observation and local work run without a hold, a state-changing
// run waits for an approval, and each program run of a line is held on its own.
func TestEffectHoldOnTheShell(t *testing.T) {
	q := holdQueue(t)
	sink := &enforce.MemorySink{}
	eng := authzEngagement(t, "eng-sh-hold", "lab.invalid")
	a := shellGateAgent(t, "active", &enforce.Enforcement{ScanID: "scan-sh", Engagement: eng, Approvals: q, Audit: sink})

	for _, c := range []string{
		"ls -la && cat notes.txt | sort | uniq -c",
		"jq '.items[]' out.json > items.txt",
		"nmap -sT -Pn -p 80,443 lab.invalid",
		"curl -s -o /dev/null -w '%{http_code}' http://lab.invalid/api/items",
		"ffuf -u http://lab.invalid/FUZZ -w words.txt",
		"curl -s 'https://crt.sh/?q=lab.invalid&output=json'",
	} {
		if reason, blocked := runGate(a, "terminal_execute", shellArgs(c)); blocked {
			t.Errorf("%q was held: %s", c, reason)
		}
		// As the dispatch loop judges it: after the scan's own rewrites (the scan
		// header, the request-rate flags) the run is still the read it was.
		normalized, _ := a.normalizeTerminalCommand(c)
		if reason, blocked := runGate(a, "terminal_execute", shellArgs(normalized)); blocked {
			t.Errorf("%q, normalized to %q, was held: %s", c, normalized, reason)
		}
	}
	if reason, blocked := runGate(a, "python_action", map[string]string{"code": "import json\nprint(json.dumps({'a': 1}))"}); blocked {
		t.Errorf("local Python was held: %s", reason)
	}
	if n := len(q.Pending("")); n != 0 {
		t.Fatalf("observation or local work asked for an approval: %+v", q.Pending(""))
	}

	held := []struct{ tool, text, want string }{
		{"terminal_execute", "curl -s -X POST -d 'a=1' http://lab.invalid/api/items", "terminal_execute curl POST lab.invalid:80 is mutating"},
		{"terminal_execute", "wget --post-data 'a=1' http://lab.invalid/api/items", "terminal_execute wget POST lab.invalid:80 is mutating"},
		{"terminal_execute", "nc lab.invalid 80", "terminal_execute nc lab.invalid is mutating"},
		{"terminal_execute", "./probe.sh http://lab.invalid/", "terminal_execute probe.sh lab.invalid:80 is mutating"},
		{"python_action", "import requests\nrequests.get('http://lab.invalid/x')", "python_action python lab.invalid:80 is mutating"},
	}
	for _, c := range held {
		key := "command"
		if c.tool == "python_action" {
			key = "code"
		}
		args := map[string]string{key: c.text}
		reason, blocked := runGate(a, c.tool, args)
		if !blocked || !strings.HasPrefix(reason, effectHoldBlockPrefix) || !strings.Contains(reason, c.want) ||
			!strings.Contains(reason, "is waiting for an operator") {
			t.Errorf("%s %q: blocked=%v reason=%q, want %q", c.tool, c.text, blocked, reason, c.want)
			continue
		}
		if _, blocked := runGateApproved(t, a, q, c.tool, args); blocked {
			t.Errorf("%s %q stayed refused after the approval", c.tool, c.text)
		}
	}
	// The same write after the scan's rewrites is the same reach: it is covered.
	normalized, _ := a.normalizeTerminalCommand("curl -s -X POST -d 'b=2' http://lab.invalid/api/other")
	if reason, blocked := runGate(a, "terminal_execute", shellArgs(normalized)); blocked {
		t.Errorf("an approved curl POST, normalized to %q, was held again: %s", normalized, reason)
	}

	// A line that runs two programs is held for the one that needs it, and names
	// that one: the read beside it does not hide it and is not what is asked for.
	reason, blocked := runGate(a, "terminal_execute", shellArgs("curl -s http://lab.invalid/ && curl -s -X PUT -d x=1 http://lab.invalid/api/items/1"))
	if !blocked || !strings.Contains(reason, "terminal_execute curl PUT lab.invalid:80 is mutating") || len(q.Pending("")) != 1 {
		t.Fatalf("two programs on one line: blocked=%v pending=%d reason=%q", blocked, len(q.Pending("")), reason)
	}
	operatorDecides(t, q, false)

	// An exploitation tool is intrusive by name; this scan is not attended.
	reason, blocked = runGate(a, "terminal_execute", shellArgs("sqlmap -u 'http://lab.invalid/item?id=1' --batch"))
	if !blocked || !strings.Contains(reason, "terminal_execute sqlmap lab.invalid:80 is intrusive") || !strings.Contains(reason, "No operator is present") {
		t.Fatalf("exploitation tool, unattended: blocked=%v reason=%q", blocked, reason)
	}
	// One that names no destination of its own is held all the same.
	reason, blocked = runGate(a, "terminal_execute", shellArgs("responder -I eth0"))
	if !blocked || !strings.Contains(reason, "terminal_execute responder is intrusive") {
		t.Fatalf("an exploitation tool with no destination: blocked=%v reason=%q", blocked, reason)
	}

	var holds, releases int
	for _, r := range sink.Records() {
		switch r.Action {
		case "require_approval":
			holds++
			if r.Discipline != "shell" || r.Executed || r.ApprovalID == "" || len(r.Argv) != 1 || r.Argv[0] == "" {
				t.Errorf("shell hold record: %+v", r)
			}
		case "allow":
			if r.Effect == "mutating" {
				releases++
				if r.Mode != "approval" || r.ApprovalID == "" || !r.Executed {
					t.Errorf("shell release record: %+v", r)
				}
			}
		}
	}
	// Every sample was asked twice before the operator answered (here, and by
	// the approve-and-repeat helper) and released once; the PUT line was held
	// once; the normalized curl POST was released under the first approval.
	if holds != 2*len(held)+1 || releases != len(held)+1 {
		t.Fatalf("shell audit trail: %d holds (want %d), %d approved releases (want %d)\n%+v", holds, 2*len(held)+1, releases, len(held)+1, sink.Records())
	}
}

// batch_exec judges every sub-command as terminal_execute: a held one is not run
// (no marker file), the others in the batch still are.
func TestEffectHoldBatchExecHoldsPerSubCommand(t *testing.T) {
	q := holdQueue(t)
	eng := authzEngagement(t, "eng-batch", "lab.invalid")
	a := shellGateAgent(t, "active", &enforce.Enforcement{Engagement: eng, Approvals: q, Audit: &enforce.MemorySink{}})
	marker := filepath.Join(t.TempDir(), "ran")

	cmds, err := json.Marshal([]string{
		"echo ran-first",
		"touch " + marker + "; curl -s -X POST -d a=1 http://lab.invalid/api/items",
		"echo ran-last",
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := a.batchExecTool(map[string]string{"commands": string(cmds)})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Output, "ran-first") || !strings.Contains(res.Output, "ran-last") {
		t.Fatalf("the local sub-commands did not run:\n%s", res.Output)
	}
	pending := q.Pending("")
	if len(pending) != 1 || !strings.Contains(res.Output, "APPROVAL HOLD") || !strings.Contains(res.Output, pending[0].ID) {
		t.Fatalf("the hold is not in the output (pending %+v):\n%s", pending, res.Output)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a held sub-command ran: the marker file exists")
	}
	if n, _ := res.Metadata["blocked"].(int); n != 1 {
		t.Errorf("blocked = %v, want 1", res.Metadata["blocked"])
	}
}

// A verify or probe tool resolves its own requests, so each one is held where it
// is sent, with the method the tool chose: a write is not sent until the operator
// approved it, a read of the same tool is.
func TestEffectHoldHoldsAVerifyToolsWritesWhereTheyAreSent(t *testing.T) {
	var log hitLog
	srv := httptest.NewServer(http.HandlerFunc(log.serve))
	defer srv.Close()
	port := portOf(t, srv.URL)
	dest := "127.0.0.1:" + strconv.Itoa(port)

	q := holdQueue(t)
	sink := &enforce.MemorySink{}
	eng := authzEngagement(t, "eng-verify", dest)
	a := loopbackAgent(t, "active", &enforce.Enforcement{ScanID: "scan-v", Engagement: eng, Approvals: q, Audit: sink}, port)
	a.noteRequestTool("probe_body_contract")

	read := httpclient.RawRequest{Method: "GET", URL: srv.URL + "/api/items?q=1", TimeoutSec: 10}
	if resp, err := a.sendRaw(read); err != nil || !strings.Contains(string(resp.Body), "SERVED GET /api/items") {
		t.Fatalf("a GET of a verify tool: %v", err)
	}
	write := httpclient.RawRequest{Method: "POST", URL: srv.URL + "/api/items", Body: `{"name":"x"}`,
		Headers: map[string]string{"Content-Type": "application/json"}, TimeoutSec: 10}
	_, err := a.sendRaw(write)
	if err == nil || !strings.HasPrefix(err.Error(), effectHoldBlockPrefix) || !strings.Contains(err.Error(), "probe_body_contract POST "+dest+" is mutating") {
		t.Fatalf("a POST of a verify tool: %v", err)
	}
	pending := q.Pending("")
	if len(pending) != 1 || pending[0].ToolName != "probe_body_contract" || pending[0].Method != "POST" || pending[0].Destination != dest {
		t.Fatalf("pending = %+v", pending)
	}
	// The tool may swallow the error of one request among many, so the hold is
	// also kept for the tool's result, once.
	note := a.takeHoldNotes()
	if !strings.HasPrefix(note, effectHoldBlockPrefix) || !strings.Contains(note, pending[0].ID) {
		t.Fatalf("hold note for the tool's result: %q", note)
	}
	if again := a.takeHoldNotes(); again != "" {
		t.Fatalf("the hold note was returned twice: %q", again)
	}
	if n := log.count("POST"); n != 0 {
		t.Fatalf("a held POST reached the server: %v", log.seen)
	}

	operatorDecides(t, q, true)
	if resp, err := a.sendRaw(write); err != nil || !strings.Contains(string(resp.Body), "SERVED POST /api/items") {
		t.Fatalf("the approved POST: %v", err)
	}
	if n := log.count("POST"); n != 1 {
		t.Fatalf("POSTs received = %d, want 1: %v", n, log.seen)
	}
	// The approval is the tool's: another verify tool asks for its own.
	a.noteRequestTool("verify_csrf")
	if _, err := a.sendRaw(write); err == nil || !strings.Contains(err.Error(), "verify_csrf POST "+dest) {
		t.Fatalf("another verify tool after the approval: %v", err)
	}

	var holds, reads, writes int
	for _, r := range sink.Records() {
		switch {
		case r.Action == "require_approval":
			holds++
			if r.Executed || r.ApprovalID == "" {
				t.Errorf("hold record: %+v", r)
			}
		case r.Action == "allow" && r.Effect == "read-only":
			reads++
		case r.Action == "allow" && r.Effect == "mutating" && r.ApprovalID == pending[0].ID && r.Tool == "probe_body_contract":
			writes++
		default:
			t.Errorf("unexpected record: %+v", r)
		}
	}
	if holds != 2 || reads != 1 || writes != 1 {
		t.Fatalf("audit trail: %d holds, %d reads, %d approved writes\n%+v", holds, reads, writes, sink.Records())
	}
}

// A redirect that would send a state-changing request again (a 307 or 308 keeps
// the method and the body) is followed only to a destination an approval already
// covers. A redirect a client follows with a GET is a read and is followed.
func TestEffectHoldDoesNotFollowARedirectThatResendsAWrite(t *testing.T) {
	var second hitLog
	b := httptest.NewServer(http.HandlerFunc(second.serve))
	defer b.Close()
	var first hitLog
	a1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/keep":
			first.mu.Lock()
			first.seen = append(first.seen, r.Method+" "+r.URL.Path)
			first.mu.Unlock()
			http.Redirect(w, r, b.URL+"/landed", http.StatusTemporaryRedirect)
		case "/see-other":
			http.Redirect(w, r, b.URL+"/landed", http.StatusSeeOther)
		default:
			first.serve(w, r)
		}
	}))
	defer a1.Close()
	portA, portB := portOf(t, a1.URL), portOf(t, b.URL)
	destB := "127.0.0.1:" + strconv.Itoa(portB)

	q := holdQueue(t)
	sink := &enforce.MemorySink{}
	eng := authzEngagement(t, "eng-hop", "127.0.0.1:"+strconv.Itoa(portA), destB)
	a := loopbackAgent(t, "active", &enforce.Enforcement{ScanID: "scan-hop", Engagement: eng, Approvals: q, Audit: sink}, portA, portB)

	for _, tool := range []string{"http_request", "send_request"} {
		keep := map[string]string{"method": "POST", "url": a1.URL + "/keep", "body": "a=1"}
		postsBefore := second.count("POST")
		// The first hop is the call itself: held, approved, repeated.
		if _, blocked := runRealTool(t, a, tool, keep); !blocked {
			t.Fatalf("%s: the POST was not held", tool)
		}
		operatorDecides(t, q, true)
		out, blocked := runRealTool(t, a, tool, keep)
		if blocked || !strings.Contains(out, "REDIRECT NOT FOLLOWED") || !strings.Contains(out, "the approval hold refuses it") ||
			!strings.Contains(out, "would send POST to "+destB+" again") {
			t.Fatalf("%s: a 307 to a destination no approval covers: blocked=%v out=%q", tool, blocked, out)
		}
		if n := second.count("POST"); n != postsBefore {
			t.Fatalf("%s: the redirect carried a POST to the second server: %v", tool, second.seen)
		}
		// Nothing is asked for on a hop: the model is told to send it directly.
		if n := len(q.Pending("")); n != 0 {
			t.Fatalf("%s: a redirect hop queued an approval: %+v", tool, q.Pending(""))
		}
		// A 303 is followed with a GET, which is a read.
		before := second.count("GET /landed")
		out, blocked = runRealTool(t, a, tool, map[string]string{"method": "POST", "url": a1.URL + "/see-other", "body": "a=1"})
		if blocked || !strings.Contains(out, "SERVED GET /landed") || second.count("GET /landed") != before+1 {
			t.Fatalf("%s: a 303 was not followed as a GET: blocked=%v out=%q", tool, blocked, out)
		}
		// The direct call asks; once it is approved the redirect is followed.
		direct := map[string]string{"method": "POST", "url": b.URL + "/direct", "body": "a=1"}
		if _, blocked := runRealTool(t, a, tool, direct); !blocked {
			t.Fatalf("%s: the direct POST to the second server was not held", tool)
		}
		operatorDecides(t, q, true)
		beforePost := second.count("POST /landed")
		out, blocked = runRealTool(t, a, tool, keep)
		if blocked || !strings.Contains(out, "SERVED POST /landed") || second.count("POST /landed") != beforePost+1 {
			t.Fatalf("%s: a 307 to an approved destination: blocked=%v out=%q", tool, blocked, out)
		}
	}
	hops := 0
	for _, r := range sink.Records() {
		if r.Tool == "http_redirect" {
			hops++
			if r.Action != "refuse" || r.Executed || r.Effect != "mutating" || r.Target != destB {
				t.Errorf("refused hop record: %+v", r)
			}
		}
	}
	if hops != 2 {
		t.Fatalf("refused hop records = %d, want one per tool\n%+v", hops, sink.Records())
	}
}

// The live-versus-lab rule of the typed gate applies at these doors too: a
// target the engagement policy marks read-only-only takes no state-changing call
// at all, and no approval is even asked for.
func TestEffectHoldRefusesStateChangingCallsOnALiveTarget(t *testing.T) {
	q := holdQueue(t)
	sink := &enforce.MemorySink{}
	eng := authzEngagement(t, "eng-live", "live.invalid", "lab.invalid")
	a := shellGateAgent(t, "attended", &enforce.Enforcement{ScanID: "scan-live", Engagement: eng, Approvals: q, Audit: sink})
	pol := capability.NewEngagementPolicy([]string{"live.invalid"}, map[string]string{"live.invalid": "lab.invalid"})
	a.effectPolicy = &pol

	if reason, blocked := runGate(a, "http_request", map[string]string{"url": "https://live.invalid/api/items"}); blocked {
		t.Fatalf("reading the live target: %s", reason)
	}
	for _, c := range []struct {
		tool string
		args map[string]string
	}{
		{"http_request", map[string]string{"method": "POST", "url": "https://live.invalid/api/items", "body": "a=1"}},
		{"send_request", map[string]string{"method": "DELETE", "url": "https://live.invalid/api/items/1"}},
		{"terminal_execute", shellArgs("curl -s -X POST -d a=1 https://live.invalid/api/items")},
		{"python_action", map[string]string{"code": "import requests\nrequests.get('https://live.invalid/x')"}},
		{"browser_action", map[string]string{"command": "verify_xss", "url": "https://live.invalid/?q=x", "nonce": "n"}},
		// A click names no destination, and this engagement covers a live target.
		{"browser_action", map[string]string{"command": "click", "selector": "#buy"}},
	} {
		reason, blocked := runGate(a, c.tool, c.args)
		if !blocked || !strings.HasPrefix(reason, effectHoldBlockPrefix) || !strings.Contains(reason, "is a live target that only takes read-only requests") ||
			!strings.Contains(reason, "no approval can release it") {
			t.Errorf("%s %v: blocked=%v reason=%q", c.tool, c.args, blocked, reason)
		}
	}
	if n := len(q.Pending("")); n != 0 {
		t.Fatalf("an approval was asked for a call that can never run: %+v", q.Pending(""))
	}
	for _, r := range sink.Records() {
		if r.Action == "allow" && r.Effect != "read-only" {
			t.Errorf("a state-changing call on a live target was released: %+v", r)
		}
	}
	// The lab copy takes the same call, with an approval.
	if reason, blocked := runGate(a, "http_request", map[string]string{"method": "POST", "url": "https://lab.invalid/api/items", "body": "a=1"}); !blocked ||
		!strings.Contains(reason, "is waiting for an operator") {
		t.Fatalf("POST to the lab copy: blocked=%v reason=%q", blocked, reason)
	}

	// The catalog's own policy is what a scan applies: every target it marks
	// read-only-only refuses a write, with nothing asked of an operator.
	cat, err := specialist.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if len(cat.EngagementPolicy.ReadOnlyHosts) == 0 {
		t.Fatal("the builtin catalog marks no live target: this test no longer checks the live-versus-lab rule")
	}
	for _, live := range cat.EngagementPolicy.ReadOnlyHosts {
		bq := holdQueue(t)
		b := shellGateAgent(t, "attended", &enforce.Enforcement{Engagement: authzEngagement(t, "eng-builtin", live), Approvals: bq})
		reason, blocked := runGate(b, "http_request", map[string]string{"method": "POST", "url": "http://" + live + "/api/items", "body": "a=1"})
		if !blocked || len(bq.Pending("")) != 0 {
			t.Errorf("a POST to the live target %s: blocked=%v pending=%d reason=%q", live, blocked, len(bq.Pending("")), reason)
		}
		if strings.HasPrefix(reason, effectHoldBlockPrefix) && !strings.Contains(reason, "live target") {
			t.Errorf("a POST to the live target %s was held instead of refused: %q", live, reason)
		}
	}
}

// The hold is the last guard: a call another rule refuses is refused by that
// rule, and nobody is asked to approve it. Under the passive floor nothing is
// held for approval at all.
func TestEffectHoldComesAfterEveryOtherRefusal(t *testing.T) {
	guards := (&Agent{}).toolBlockGuards()
	if last := guards[len(guards)-1]; last.prefix != effectHoldBlockPrefix {
		t.Fatalf("the effect hold must be the last guard of the chain, the last one is %q", last.prefix)
	}

	q := holdQueue(t)
	eng := authzEngagement(t, "eng-order", "lab.invalid")
	post := func(host string) map[string]string {
		return map[string]string{"method": "POST", "url": "https://" + host + "/api/items", "body": "a=1"}
	}

	// Out of scope: the request gate's refusal, not a hold.
	active := shellGateAgent(t, "active", &enforce.Enforcement{Engagement: eng, Approvals: q})
	if reason, blocked := runGate(active, "http_request", post("elsewhere.invalid")); !blocked || !strings.HasPrefix(reason, requestGateBlockPrefix) {
		t.Fatalf("out of scope: blocked=%v reason=%q", blocked, reason)
	}
	if reason, blocked := runGate(active, "terminal_execute", shellArgs("curl -X POST -d a=1 http://elsewhere.invalid/")); !blocked ||
		!strings.HasPrefix(reason, shellGateBlockPrefix) {
		t.Fatalf("out of scope, shell: blocked=%v reason=%q", blocked, reason)
	}
	// No authorization: the gates refuse, and the hold would refuse too.
	bare := shellGateAgent(t, "active", &enforce.Enforcement{Approvals: q})
	if reason, blocked := runGate(bare, "http_request", post("lab.invalid")); !blocked || !strings.HasPrefix(reason, requestGateBlockPrefix) {
		t.Fatalf("no engagement: blocked=%v reason=%q", blocked, reason)
	}
	if reason, blocked := runGate(bare, "terminal_execute", shellArgs("responder -I eth0")); !blocked || !strings.HasPrefix(reason, shellGateBlockPrefix) {
		t.Fatalf("no engagement, a tool that names no destination: blocked=%v reason=%q", blocked, reason)
	}
	// Asked on its own, the hold gives the same answer: nothing that changes
	// state runs without an engagement, and nobody is asked to approve it.
	if blocked, reason := bare.shouldBlockForEffectHold("http_request", post("lab.invalid")); !blocked ||
		!strings.Contains(reason, "no authorized, active engagement covers this scan") {
		t.Fatalf("no engagement, the hold alone: blocked=%v reason=%q", blocked, reason)
	}

	// The passive floor: refused, never held, with an authorization or without.
	for _, enf := range []*enforce.Enforcement{{Engagement: eng, Approvals: q}, {Approvals: q}} {
		passive := shellGateAgent(t, "passive", enf)
		if reason, blocked := runGate(passive, "http_request", post("lab.invalid")); !blocked || strings.HasPrefix(reason, effectHoldBlockPrefix) ||
			!strings.Contains(reason, "passive-only scan") {
			t.Fatalf("passive scan, POST: blocked=%v reason=%q", blocked, reason)
		}
		if reason, blocked := runGate(passive, "browser_action", map[string]string{"command": "click", "selector": "#buy"}); !blocked ||
			strings.HasPrefix(reason, effectHoldBlockPrefix) {
			t.Fatalf("passive scan, click: blocked=%v reason=%q", blocked, reason)
		}
		reason, blocked := runGate(passive, "terminal_execute", shellArgs("responder -I eth0"))
		if !blocked || !strings.Contains(reason, "passive-only scan") || strings.Contains(reason, "is waiting for an operator") {
			t.Fatalf("passive scan, an exploitation tool with no destination: blocked=%v reason=%q", blocked, reason)
		}
		// Asked on its own, the hold refuses with the floor's words and never
		// with a wait: nothing is held for approval under the floor.
		blocked, reason = passive.shouldBlockForEffectHold("http_request", post("lab.invalid"))
		if !blocked || !strings.Contains(reason, "passive-only scan") || !strings.Contains(reason, "is not held for approval") {
			t.Fatalf("passive scan, the hold alone: blocked=%v reason=%q", blocked, reason)
		}
		if got := passive.applyHolds("http_request", post("lab.invalid")); strings.Contains(got, "is waiting for an operator") {
			t.Fatalf("passive scan: the hold asked for an approval: %q", got)
		}
	}
	if n := len(q.Pending("")); n != 0 {
		t.Fatalf("a refused call asked for an approval: %+v", q.Pending(""))
	}

	// A scan no gate judges (no discipline, not passive) is not held either:
	// the hold is on exactly where the gates are.
	ungated := newBatchExecAgent(t, false)
	ungated.targets = nil
	if blocked, why := ungated.shouldBlockForEffectHold("http_request", post("lab.invalid")); blocked {
		t.Fatalf("a scan outside the gates was held: %s", why)
	}
}

// An agent a specialist scan delegates to is held like its parent, shares its
// approvals and inherits its attendance; the verifier's re-tests are held too.
func TestEffectHoldCoversDelegatedAgentsAndTheVerifier(t *testing.T) {
	q := holdQueue(t)
	eng := authzEngagement(t, "eng-del", "lab.invalid")
	post := map[string]string{"method": "POST", "url": "https://lab.invalid/api/items", "body": "a=1"}
	del := map[string]string{"method": "DELETE", "url": "https://lab.invalid/api/items/1"}

	parent := shellGateAgent(t, "attended", &enforce.Enforcement{Engagement: eng, Approvals: q, Audit: &enforce.MemorySink{}})
	child := newBatchExecAgent(t, false)
	child.targets = nil
	parent.inheritShellGate(child)

	reason, blocked := runGate(child, "http_request", post)
	if !blocked || !strings.HasPrefix(reason, effectHoldBlockPrefix) || len(q.Pending("eng-del")) != 1 {
		t.Fatalf("delegated agent, POST: blocked=%v pending=%d reason=%q", blocked, len(q.Pending("")), reason)
	}
	operatorDecides(t, q, true)
	for name, ag := range map[string]*Agent{"child": child, "parent": parent} {
		if reason, blocked := runGate(ag, "http_request", post); blocked {
			t.Errorf("%s after the approval: %s", name, reason)
		}
	}
	// The parent is attended, so the child's intrusive call is held, not unassessable.
	if reason, blocked := runGate(child, "http_request", del); !blocked || !strings.Contains(reason, "operator attending this scan") {
		t.Fatalf("delegated agent of an attended scan, DELETE: blocked=%v reason=%q", blocked, reason)
	}
	// A machine-token parent lends no attendance.
	machine := shellGateAgent(t, "attended", &enforce.Enforcement{Engagement: eng, Approvals: holdQueue(t)})
	machine.machineOrigin = true
	orphan := newBatchExecAgent(t, false)
	orphan.targets = nil
	machine.inheritShellGate(orphan)
	if reason, blocked := runGate(orphan, "http_request", del); !blocked || !strings.Contains(reason, "No operator is present") {
		t.Fatalf("delegated agent of a machine-token scan, DELETE: blocked=%v reason=%q", blocked, reason)
	}

	// The verifier path: the hold alone, queued and audited where it is applied.
	vq := holdQueue(t)
	vsink := &enforce.MemorySink{}
	v := shellGateAgent(t, "active", &enforce.Enforcement{Engagement: eng, Approvals: vq, Audit: vsink})
	reason, blocked = v.guardEffectOnly("http_request", post)
	if !blocked || !strings.HasPrefix(reason, effectHoldBlockPrefix) || len(vq.Pending("")) != 1 || !strings.Contains(reason, vq.Pending("")[0].ID) {
		t.Fatalf("verifier re-test, POST: blocked=%v reason=%q", blocked, reason)
	}
	if recs := recordsWithAction(vsink.Records(), "require_approval"); len(recs) != 1 {
		t.Fatalf("verifier hold records: %+v", vsink.Records())
	}
	if reason, blocked := v.guardEffectOnly("http_request", map[string]string{"url": "https://lab.invalid/"}); blocked {
		t.Fatalf("verifier re-test, GET: %s", reason)
	}
	operatorDecides(t, vq, true)
	if reason, blocked := v.guardEffectOnly("http_request", post); blocked {
		t.Fatalf("verifier re-test after the approval: %s", reason)
	}
}

// A hold that waits for an operator is not a dead end, and the dispatch loop's
// nudge must not call it one.
func TestEffectHoldPendingNudgeDoesNotSayNever(t *testing.T) {
	q := holdQueue(t)
	eng := authzEngagement(t, "eng-nudge", "lab.invalid")
	a := shellGateAgent(t, "active", &enforce.Enforcement{Engagement: eng, Approvals: q})
	post := map[string]string{"method": "POST", "url": "https://lab.invalid/api/items", "body": "a=1"}

	var note string
	for i := 0; i < BlockedCallSoftNudge; i++ {
		reason, blocked := a.guardToolCall("http_request", post)
		if !blocked || !isPendingHold(reason) {
			t.Fatalf("call %d: blocked=%v reason=%q", i+1, blocked, reason)
		}
		note = a.blockedCallNote(reason, "http_request", post)
	}
	if !strings.Contains(note, "waiting for an operator's approval") || strings.Contains(note, "never be permitted") {
		t.Fatalf("nudge for a pending hold: %q", note)
	}
	if a.state.ConsecutiveBlockedCalls != BlockedCallSoftNudge {
		t.Fatalf("a pending hold did not count as a blocked call: %d", a.state.ConsecutiveBlockedCalls)
	}
	// A denial is final, and is nudged like any other refusal.
	operatorDecides(t, q, false)
	reason, _ := a.guardToolCall("http_request", post)
	if isPendingHold(reason) {
		t.Fatalf("a denied call still reads as pending: %q", reason)
	}
	if note := a.blockedCallNote(reason, "http_request", post); !strings.Contains(note, "never be permitted") {
		t.Fatalf("nudge for a denied call: %q", note)
	}
}

// A lookup in one of the fixed passive-recon sources is a read of a public
// dataset: the words in its URL say what is looked up (often the target's own
// URL), not what is done, so it is not held or refused for them. These lookups
// are what a passive scan runs on; the floor must not lose them to the hold.
// Everything else about the request is still read, and a request to the target
// with the same words is held.
func TestEffectHoldDoesNotHoldAPassiveLookupForTheWordsItLooksUp(t *testing.T) {
	q := holdQueue(t)
	eng := authzEngagement(t, "eng-lookup", "lab.invalid")
	lookups := []map[string]string{
		{"url": "https://web.archive.org/web/2020/https://lab.invalid/account/delete"},
		{"url": "https://web.archive.org/cdx/search/cdx?url=lab.invalid/admin/reset*&output=json"},
		{"method": "HEAD", "url": "https://crt.sh/?q=delete.lab.invalid"},
	}
	const curlLookup = "curl -s https://web.archive.org/web/2020/https://lab.invalid/account/delete"

	passive := shellGateAgent(t, "passive", &enforce.Enforcement{Approvals: q})
	for _, args := range lookups {
		if reason, blocked := runGate(passive, "http_request", args); blocked {
			t.Errorf("passive scan, http_request %v: %s", args, reason)
		}
	}
	if reason, blocked := runGate(passive, "terminal_execute", shellArgs(curlLookup)); blocked {
		t.Errorf("passive scan, the same lookup with curl: %s", reason)
	}
	// A method override is read from the request itself, wherever it goes.
	reason, blocked := runGate(passive, "http_request", map[string]string{
		"url": "https://crt.sh/?q=lab.invalid", "headers": `{"X-HTTP-Method-Override": "DELETE"}`,
	})
	if !blocked || !strings.Contains(reason, "passive-only scan") || !strings.Contains(reason, "method-override header") {
		t.Errorf("a passive lookup with a method-override header: blocked=%v reason=%q", blocked, reason)
	}

	a := shellGateAgent(t, "active", &enforce.Enforcement{Engagement: eng, Approvals: q})
	if reason, blocked := runGate(a, "terminal_execute", shellArgs(curlLookup)); blocked {
		t.Errorf("authorized scan, a passive lookup with curl: %s", reason)
	}
	if n := len(q.Pending("")); n != 0 {
		t.Fatalf("a passive lookup asked for an approval: %+v", q.Pending(""))
	}
	// The same words in a request to the target are an action on the target.
	reason, blocked = runGate(a, "http_request", map[string]string{"url": "https://lab.invalid/account/delete"})
	if !blocked || !strings.HasPrefix(reason, effectHoldBlockPrefix) {
		t.Fatalf("a GET of a destructive URL on the target: blocked=%v reason=%q", blocked, reason)
	}
}
