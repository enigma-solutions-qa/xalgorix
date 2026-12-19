package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/enforce"
	"github.com/xalgord/xalgorix/v4/internal/engagement"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// These tests hold the free-form shell of a specialist scan that is not passive
// to the same authorization a typed capability gets, and the shell of every
// passive scan to the passive floor. Every target is a non-resolvable ".invalid"
// name or a documentation address, with DNS stubbed, and what is judged is never
// executed: the guard chain is called directly, and where a command does run
// (batch_exec, the agent loop) it is local file processing or a refused command
// that leaves a marker only if it ran.

func shellArgs(cmd string) map[string]string { return map[string]string{"command": cmd} }

// shellGateAgent is a specialist scan's agent wired as the web layer wires it
// (selection + enforcement), on top of the batch_exec test agent so the REAL
// legacy guards run too: a command must pass the gate and every legacy guard.
func shellGateAgent(t *testing.T, mode string, enf *enforce.Enforcement) *Agent {
	t.Helper()
	noDNS(t)
	a := newBatchExecAgent(t, false)
	a.targets = nil // keep the legacy target-boundary guard out of these tests
	WithSpecialists([]string{"B"}, mode)(a)
	a.enforcement = enf
	return a
}

func shellRecords(sink *enforce.MemorySink) []enforce.Record { return sink.Records() }

// runGate is what the dispatch loop does with a call: the guard chain, and, when
// it lets the call through, the gate's release recorded at the point of execution.
func runGate(a *Agent, tool string, args map[string]string) (string, bool) {
	reason, blocked := a.guardToolCall(tool, args)
	if !blocked {
		a.releaseShellCall(tool, args)
	}
	return reason, blocked
}

// Without an authorization a command that reaches a target is refused, with a
// reason and an audit entry, whichever way it is written.
func TestShellGateRefusesTargetsWithoutAnEngagementAndAuditsEachRefusal(t *testing.T) {
	sink := &enforce.MemorySink{}
	a := shellGateAgent(t, "active", &enforce.Enforcement{ScanID: "scan-1", Audit: sink})

	cases := []struct{ cmd, want, target string }{
		{"nmap -sT -Pn victim.invalid", "no authorized engagement covers this scan", "victim.invalid"},
		{"curl -s http://victim.invalid/", "no authorized engagement covers this scan", "http://victim.invalid/"},
		{"ssh root@victim.invalid", "no authorized engagement covers this scan", "victim.invalid"},
		{"bash -c 'nmap victim.invalid'", "no authorized engagement covers this scan", "victim.invalid"},
		{"echo x | nc victim.invalid 80", "no authorized engagement covers this scan", "victim.invalid"},
		{"for i in 1 2; do nmap victim.invalid; done", "no authorized engagement covers this scan", "victim.invalid"},
		{"sudo -n timeout 5 nmap victim.invalid", "no authorized engagement covers this scan", "victim.invalid"},
		{"ls; nmap victim.invalid", "no authorized engagement covers this scan", "victim.invalid"},
		{"./scan.sh", "no authorized engagement covers this scan", ""},
		{"$(echo nmap) victim.invalid", "is refused", ""},
		{`eval "$CMD"`, "is refused", ""},
	}
	for _, c := range cases {
		reason, blocked := a.guardToolCall("terminal_execute", shellArgs(c.cmd))
		if !blocked || !strings.HasPrefix(reason, shellGateBlockPrefix) || !strings.Contains(reason, c.want) {
			t.Errorf("%q: blocked=%v reason=%q, want a shell-gate refusal containing %q", c.cmd, blocked, reason, c.want)
		}
	}
	// python_action and the raw-text form of the call are the same door.
	for _, args := range []map[string]string{
		{"code": "import requests\nrequests.get('http://victim.invalid/')"},
		{"_raw": "import socket\ns = socket.create_connection(('victim.invalid', 22))"},
		{"script": "import urllib.request\nurllib.request.urlopen('http://victim.invalid/')"},
	} {
		reason, blocked := a.guardToolCall("python_action", args)
		if !blocked || !strings.HasPrefix(reason, shellGateBlockPrefix) {
			t.Errorf("python_action %v: blocked=%v reason=%q", args, blocked, reason)
		}
	}
	if _, blocked := a.guardToolCall("terminal_execute", map[string]string{"_raw": "nmap victim.invalid"}); !blocked {
		t.Error("the raw-text form of terminal_execute was not refused")
	}

	recs := shellRecords(sink)
	if want := len(cases) + 4; len(recs) != want {
		t.Fatalf("audit records = %d, want %d: %+v", len(recs), want, recs)
	}
	for i, r := range recs {
		wantID := enforce.ShellExecID
		if i >= len(cases) && i < len(cases)+3 {
			wantID = enforce.ShellPythonID
		}
		if r.Capability != wantID || r.Action != "refuse" || r.Status != "refused" || r.Executed ||
			r.ScanID != "scan-1" || r.ContextID != a.scanCtx.ID || len(r.Argv) != 1 || strings.TrimSpace(r.Reason) == "" {
			t.Errorf("record %d: %+v", i, r)
		}
	}
	for i, c := range cases {
		if recs[i].Target != c.target {
			t.Errorf("record %d (%q): target = %q, want %q", i, c.cmd, recs[i].Target, c.target)
		}
	}
}

// What stays on the machine, and the fixed passive lookups, keep working with no
// engagement at all.
func TestShellGateKeepsLocalAndPassiveReconWorkingWithoutAnEngagement(t *testing.T) {
	sink := &enforce.MemorySink{}
	a := shellGateAgent(t, "active", &enforce.Enforcement{ScanID: "scan-2", Audit: sink})

	local := []string{
		"ls -la",
		"cat nmap.xml | sort -u > hosts.txt",
		"grep -R 'password' . | head -20",
		"jq '.[] | .name' out.json",
		"echo 'a b c' | tr ' ' '\\n' | wc -l",
		"for f in *.txt; do wc -l \"$f\"; done",
		"python_free=1; echo $python_free",
	}
	for _, c := range local {
		if reason, blocked := a.guardToolCall("terminal_execute", shellArgs(c)); blocked {
			t.Errorf("local command %q was blocked: %s", c, reason)
		}
	}
	if recs := shellRecords(sink); len(recs) != 0 {
		t.Fatalf("local commands must not be audited: %+v", recs)
	}

	passive := []string{
		"curl -s 'https://crt.sh/?q=%25.victim.invalid&output=json'",
		"subfinder -d victim.invalid -silent",
		"whois victim.invalid",
	}
	for _, c := range passive {
		if reason, blocked := a.guardToolCall("terminal_execute", shellArgs(c)); blocked {
			t.Errorf("passive lookup %q was blocked: %s", c, reason)
		}
	}
	// The guard alone records nothing for a call it lets through: a hook can still
	// skip the call, and the audit says "executed". The release is recorded where
	// the command is actually run.
	if recs := shellRecords(sink); len(recs) != 0 {
		t.Fatalf("a call that was only guarded was recorded as run: %+v", recs)
	}
	for _, c := range passive {
		a.releaseShellCall("terminal_execute", shellArgs(c))
	}
	for _, c := range local {
		a.releaseShellCall("terminal_execute", shellArgs(c))
	}
	recs := shellRecords(sink)
	if len(recs) != len(passive) {
		t.Fatalf("each passive lookup is one audit record: got %d: %+v", len(recs), recs)
	}
	for i, r := range recs {
		if r.Capability != enforce.ShellExecID || r.Action != "allow" || r.Status != "allowed" || !r.Executed ||
			r.Mode != "passive" || r.ContextID != a.scanCtx.ID || !strings.Contains(r.Reason, "no engagement is needed") {
			t.Errorf("passive record %d: %+v", i, r)
		}
	}

	// A passive lookup must not carry a target through: the same tool aimed at
	// the target itself is a network command.
	if _, blocked := a.guardToolCall("terminal_execute", shellArgs("curl -s https://crt.sh/?q=x http://victim.invalid/")); !blocked {
		t.Error("a passive lookup followed by a target URL was allowed")
	}
}

// With an authorized, active engagement the shell reaches exactly what a typed
// capability would: every destination in scope, none excluded, never the
// operator's own machine.
func TestShellGateEngagementScopeIsEnforcedOnTheShell(t *testing.T) {
	sink := &enforce.MemorySink{}
	eng := &engagement.Engagement{
		ID: "eng-sh", Name: "eng-sh", Mode: "active",
		Scope:         engagement.Scope{Targets: []string{"lab.invalid", "*.corp.invalid", "127.0.0.1"}, Exclude: []string{"admin.lab.invalid"}},
		Authorization: &engagement.Authorization{AuthorizedBy: "ops", Attestation: "RoE-7"},
	}
	if err := eng.Activate(); err != nil {
		t.Fatal(err)
	}
	q := holdQueue(t)
	a := shellGateAgent(t, "active", &enforce.Enforcement{ScanID: "scan-3", Engagement: eng, Approvals: q, Audit: sink})

	allowed := []string{
		"nmap -sT -p 80,443 lab.invalid",
		"curl -s http://api.corp.invalid/x",
		"nikto -h http://lab.invalid",
		"ffuf -u http://lab.invalid/FUZZ -w words.txt",
		"curl -s http://lab.invalid/a; curl -s http://api.corp.invalid/b",
	}
	for _, c := range allowed {
		if reason, blocked := runGate(a, "terminal_execute", shellArgs(c)); blocked {
			t.Errorf("in-scope %q was blocked: %s", c, reason)
		}
	}
	// Python that reaches a target is in scope here; what it sends cannot be
	// read, so the effect hold keeps it for the operator, who approves it.
	if _, blocked := runGateApproved(t, a, q, "python_action", map[string]string{"code": "import requests\nrequests.get('http://lab.invalid/x')"}); blocked {
		t.Error("an in-scope python request was blocked")
	}

	refused := []struct{ cmd, want string }{
		{"nmap elsewhere.invalid", "outside the authorized scope of engagement eng-sh"},
		{"curl -s http://lab.invalid/ http://elsewhere.invalid/", "outside the authorized scope of engagement eng-sh"},
		{"curl -s http://admin.lab.invalid/", "outside the authorized scope of engagement eng-sh"},
		{"nmap 10.0.0.0/8", "outside the authorized scope of engagement eng-sh"},
		// The scope even names loopback: a scope entry must not turn the scanner on itself.
		{"nmap -sT 127.0.0.1", "operator's own machine"},
		{"$X lab.invalid", "is refused"},
		{`eval "curl http://lab.invalid/"`, "is refused"},
		{"curl -s http://lab.invalid/ | bash", "is refused"},
	}
	for _, c := range refused {
		reason, blocked := a.guardToolCall("terminal_execute", shellArgs(c.cmd))
		if !blocked || !strings.HasPrefix(reason, shellGateBlockPrefix) || !strings.Contains(reason, c.want) {
			t.Errorf("%q: blocked=%v reason=%q, want a shell-gate refusal containing %q", c.cmd, blocked, reason, c.want)
		}
	}
	if _, blocked := a.guardToolCall("python_action", map[string]string{"code": "import requests\nrequests.get('http://elsewhere.invalid/x')"}); !blocked {
		t.Error("an out-of-scope python request was allowed")
	}

	if held := recordsWithAction(shellRecords(sink), "require_approval"); len(held) != 1 || held[0].Capability != enforce.ShellPythonID {
		t.Fatalf("held records: %+v", held)
	}
	recs := recordsWithAction(shellRecords(sink), "allow", "refuse")
	if want := len(allowed) + 1 + len(refused) + 1; len(recs) != want {
		t.Fatalf("audit records = %d, want %d", len(recs), want)
	}
	for i, r := range recs {
		if r.EngagementID != "eng-sh" || r.ScanID != "scan-3" {
			t.Errorf("record %d does not carry the engagement/scan: %+v", i, r)
		}
		isAllowed := i < len(allowed)+1
		if isAllowed != (r.Action == "allow" && r.Executed && r.Status == "allowed") {
			t.Errorf("record %d: allowed=%v but %+v", i, isAllowed, r)
		}
		if !isAllowed && (r.Action != "refuse" || r.Executed) {
			t.Errorf("record %d should be a refusal: %+v", i, r)
		}
	}
	if recs[0].Target != "lab.invalid" || !strings.Contains(recs[0].Reason, "engagement eng-sh") {
		t.Errorf("first allowed record: %+v", recs[0])
	}
}

// An engagement that does not authorize (a draft, or a passive-only one) is no
// authorization.
func TestShellGateEngagementThatDoesNotAuthorizeRefuses(t *testing.T) {
	draft := &engagement.Engagement{ID: "eng-draft", Name: "d", Mode: "active", Scope: engagement.Scope{Targets: []string{"lab.invalid"}}}
	a := shellGateAgent(t, "active", &enforce.Enforcement{Engagement: draft})
	if reason, blocked := a.guardToolCall("terminal_execute", shellArgs("nmap lab.invalid")); !blocked || !strings.HasPrefix(reason, shellGateBlockPrefix) {
		t.Fatalf("draft engagement: blocked=%v reason=%q", blocked, reason)
	}

	passiveEng := authzEngagement(t, "eng-pass", "lab.invalid")
	passiveEng.Mode = "passive"
	a = shellGateAgent(t, "active", &enforce.Enforcement{Engagement: passiveEng})
	reason, blocked := a.guardToolCall("terminal_execute", shellArgs("nmap lab.invalid"))
	if !blocked || !strings.Contains(reason, "passive-only") {
		t.Fatalf("passive engagement: blocked=%v reason=%q", blocked, reason)
	}
	if _, blocked := a.guardToolCall("terminal_execute", shellArgs("curl -s https://crt.sh/?q=lab.invalid")); blocked {
		t.Error("a passive lookup was blocked under a passive engagement")
	}
}

// A passive scan is held to the passive floor by the gate itself, with or
// without an engagement. A command that would send traffic is refused however it
// names the target, and so is all Python; local file processing and the fixed
// passive lookups run; every refusal and every lookup is one audit record.
//
// The gate used to step aside here and leave the scan to the older activity
// policy, which matches tool names and the target's host name in the call's
// text. A command with neither went through. The second and third cases below
// are of that kind.
func TestShellGateHoldsAPassiveScanToThePassiveFloor(t *testing.T) {
	for name, eng := range map[string]*engagement.Engagement{
		"no engagement":            nil,
		"an authorized engagement": authzEngagement(t, "eng-p", "lab.invalid"),
	} {
		sink := &enforce.MemorySink{}
		a := shellGateAgent(t, "passive", &enforce.Enforcement{ScanID: "scan-p", Engagement: eng, Audit: sink})
		a.SetActivityPolicy("passive", "passive", []string{"lab.invalid"})

		refused := []struct {
			tool string
			args map[string]string
			want string
		}{
			{"terminal_execute", shellArgs("nmap -sT lab.invalid"), "would send traffic"},
			{"terminal_execute", shellArgs("curl -s http://203.0.113.9:3000/rest/products"), "would send traffic"},
			{"terminal_execute", shellArgs("./probe.sh"), "would send traffic"},
			{"python_action", map[string]string{"code": "import json\nprint(len(json.load(open('crt.json'))))"}, "cannot be shown to stay off the network"},
			{"python_action", map[string]string{"code": "import urllib.request\nurllib.request.urlopen('http://203.0.113.9:3000/')"}, "would send traffic"},
		}
		for _, c := range refused {
			reason, blocked := runGate(a, c.tool, c.args)
			if !blocked || !strings.HasPrefix(reason, shellGateBlockPrefix) || !strings.Contains(reason, "passive-only scan") ||
				!strings.Contains(reason, c.want) || !strings.Contains(reason, "fixed policy") {
				t.Errorf("%s, %s %v: blocked=%v reason=%q", name, c.tool, c.args, blocked, reason)
			}
		}

		local := []string{
			"sort -u subs.txt | wc -l",
			"jq -r '.[].name_value' crt.json | sort -u > names.txt",
			"grep -c lab.invalid subs.txt",
		}
		lookups := []string{
			"curl -s 'https://crt.sh/?q=%25.lab.invalid&output=json'",
			"subfinder -d lab.invalid -silent",
		}
		for _, c := range append(append([]string{}, local...), lookups...) {
			if reason, blocked := runGate(a, "terminal_execute", shellArgs(c)); blocked {
				t.Errorf("%s: %q must still run in a passive scan: %s", name, c, reason)
			}
		}

		recs := shellRecords(sink)
		if want := len(refused) + len(lookups); len(recs) != want {
			t.Fatalf("%s: audit records = %d, want %d (one per refusal and per lookup, none for local work): %+v", name, len(recs), want, recs)
		}
		for i, r := range recs[:len(refused)] {
			if r.Action != "refuse" || r.Status != "refused" || r.Executed || r.ScanID != "scan-p" || r.ContextID != a.scanCtx.ID ||
				!strings.Contains(r.Reason, "passive-only scan") {
				t.Errorf("%s: refusal record %d: %+v", name, i, r)
			}
		}
		if recs[1].Target != "http://203.0.113.9:3000/rest/products" || len(recs[1].Argv) != 1 ||
			recs[1].Argv[0] != "curl -s http://203.0.113.9:3000/rest/products" {
			t.Errorf("%s: the refusal does not record what was asked and where it was aimed: %+v", name, recs[1])
		}
		for i, r := range recs[len(refused):] {
			if r.Action != "allow" || !r.Executed || r.Mode != "passive" || !strings.Contains(r.Reason, "no engagement is needed") {
				t.Errorf("%s: lookup record %d: %+v", name, i, r)
			}
		}
	}
}

// The older activity policy still runs after the gate, so a passive scan must
// pass both. whois of the target is a passive lookup to the gate; the older
// policy refuses it because the command names the target, as it did before.
func TestShellGateLeavesTheOlderPassivePolicyInPlace(t *testing.T) {
	a := shellGateAgent(t, "passive", &enforce.Enforcement{Audit: &enforce.MemorySink{}})
	a.SetActivityPolicy("passive", "passive", []string{"lab.invalid"})

	if blocked, why := a.shouldBlockForShellReach("terminal_execute", shellArgs("whois lab.invalid")); blocked {
		t.Fatalf("the gate reads whois as a passive lookup: %s", why)
	}
	reason, blocked := a.guardToolCall("terminal_execute", shellArgs("whois lab.invalid"))
	if !blocked || !strings.HasPrefix(reason, "⛔ ACTIVITY POLICY BLOCKED TOOL — ") {
		t.Fatalf("the older passive policy no longer has its say: blocked=%v reason=%q", blocked, reason)
	}
}

// The activity policy is applied after construction: a scan that turns passive
// later is held to the passive floor from then on, and one that stops being
// passive is held to its authorization again.
func TestShellGateFollowsTheLiveActivityPolicy(t *testing.T) {
	a := shellGateAgent(t, "active", &enforce.Enforcement{Engagement: authzEngagement(t, "eng-live", "lab.invalid")})
	if blocked, why := a.shouldBlockForShellReach("terminal_execute", shellArgs("nmap lab.invalid")); blocked {
		t.Fatalf("an authorized active scan reaches its target: %s", why)
	}
	a.SetActivityPolicy("passive", "passive", nil)
	if blocked, why := a.shouldBlockForShellReach("terminal_execute", shellArgs("nmap lab.invalid")); !blocked || !strings.Contains(why, "passive-only scan") {
		t.Fatalf("a scan floored to passive after construction must be held to the passive floor: blocked=%v why=%q", blocked, why)
	}
	a.SetActivityPolicy("active", "active", nil)
	if blocked, why := a.shouldBlockForShellReach("terminal_execute", shellArgs("nmap lab.invalid")); blocked {
		t.Fatalf("back in an active mode the engagement decides again: %s", why)
	}
	if blocked, why := a.shouldBlockForShellReach("terminal_execute", shellArgs("nmap elsewhere.invalid")); !blocked || !strings.Contains(why, "outside the authorized scope") {
		t.Fatalf("back in an active mode the scope is enforced: blocked=%v why=%q", blocked, why)
	}
}

// Only a specialist scan (or an agent one delegated to) carries the
// authorization context the gate judges against; a scan with no specialist that
// is not passive is not under it. A passive scan needs no such context: it is
// held to the passive floor with or without a specialist.
func TestShellGateIsArmedOnlyForSpecialistScans(t *testing.T) {
	plain := newBatchExecAgent(t, false)
	if blocked, _ := plain.shouldBlockForShellReach("terminal_execute", shellArgs("nmap victim.invalid")); blocked {
		t.Fatal("a scan with no specialist selection has no authorization context and is not covered")
	}
	if plain.shellGateArmed() {
		t.Fatal("not armed")
	}
	armed := shellGateAgent(t, "active", nil)
	if !armed.shellGateArmed() {
		t.Fatal("a specialist scan is armed")
	}
	// Armed with no enforcement attached is fail-closed, not open.
	if blocked, _ := armed.shouldBlockForShellReach("terminal_execute", shellArgs("nmap victim.invalid")); !blocked {
		t.Fatal("a specialist scan with no enforcement attached must refuse a target")
	}
	// Tools that are not a shell are not this gate's business.
	for _, tool := range []string{"http_request", "add_note", "batch_exec", "read_notes"} {
		if blocked, _ := armed.shouldBlockForShellReach(tool, map[string]string{"command": "nmap victim.invalid", "url": "http://victim.invalid/"}); blocked {
			t.Errorf("%s was judged by the shell gate", tool)
		}
	}
}

// A passive scan with no specialist selected is under the passive floor all the
// same. It is not armed (nothing is authorized or scope-checked), and the audit
// context the web layer attaches to every scan records what the floor refuses.
func TestShellGatePassiveFloorCoversAScanWithNoSpecialist(t *testing.T) {
	noDNS(t)
	sink := &enforce.MemorySink{}
	a := newBatchExecAgent(t, false)
	a.targets = nil
	WithEnforcement(&enforce.Enforcement{ScanID: "scan-ns", Audit: sink})(a)
	if a.shellGateArmed() {
		t.Fatal("an audit context alone must not arm a scan with no specialist")
	}
	if blocked, _ := a.shouldBlockForShellReach("terminal_execute", shellArgs("curl -s http://203.0.113.9:3000/")); blocked {
		t.Fatal("a scan with no specialist that is not passive is not under the gate")
	}

	a.SetActivityPolicy("passive", "passive", []string{"lab.invalid"})
	for _, c := range []struct {
		tool string
		args map[string]string
	}{
		{"terminal_execute", shellArgs("curl -s http://203.0.113.9:3000/")},
		{"terminal_execute", shellArgs("./probe.sh")},
		{"python_action", map[string]string{"code": "import urllib.request\nurllib.request.urlopen('http://203.0.113.9:3000/')"}},
	} {
		reason, blocked := runGate(a, c.tool, c.args)
		if !blocked || !strings.HasPrefix(reason, shellGateBlockPrefix) || !strings.Contains(reason, "passive-only scan") {
			t.Errorf("%s %v: blocked=%v reason=%q", c.tool, c.args, blocked, reason)
		}
	}
	for _, c := range []string{"sort -u subs.txt | wc -l", "curl -s 'https://crt.sh/?q=%25.lab.invalid&output=json'"} {
		if reason, blocked := runGate(a, "terminal_execute", shellArgs(c)); blocked {
			t.Errorf("%q must still run: %s", c, reason)
		}
	}
	recs := shellRecords(sink)
	if len(recs) != 4 {
		t.Fatalf("audit records = %d, want 3 refusals and 1 lookup: %+v", len(recs), recs)
	}
	for i, r := range recs {
		wantRefusal := i < 3
		if (r.Action == "refuse") != wantRefusal || r.Executed == wantRefusal || r.ScanID != "scan-ns" || r.EngagementID != "" {
			t.Errorf("record %d: %+v", i, r)
		}
	}

	// With no audit context at all (a scan not launched through the web layer)
	// the floor still refuses; there is only nowhere to record it.
	bare := newBatchExecAgent(t, false)
	bare.targets = nil
	bare.SetActivityPolicy("passive", "passive", nil)
	if reason, blocked := runGate(bare, "terminal_execute", shellArgs("curl -s http://203.0.113.9:3000/")); !blocked || !strings.HasPrefix(reason, shellGateBlockPrefix) {
		t.Fatalf("no audit context: blocked=%v reason=%q", blocked, reason)
	}
}

// A delegated agent has no specialist selection of its own; it must carry the
// parent's gate, its engagement and its live passive floor.
func TestShellGateIsInheritedByDelegatedAgents(t *testing.T) {
	sink := &enforce.MemorySink{}
	eng := authzEngagement(t, "eng-child", "lab.invalid")
	shared := &enforce.Enforcement{ScanID: "scan-4", Engagement: eng, Audit: sink}
	parent := shellGateAgent(t, "active", shared)

	child := newBatchExecAgent(t, false)
	child.targets = nil
	if child.shellGateArmed() {
		t.Fatal("a fresh agent must not be armed")
	}
	parent.inheritShellGate(child)
	if !child.shellGateArmed() {
		t.Fatal("the delegated agent did not inherit the gate")
	}

	if reason, blocked := child.guardToolCall("terminal_execute", shellArgs("nmap elsewhere.invalid")); !blocked ||
		!strings.Contains(reason, "outside the authorized scope of engagement eng-child") {
		t.Fatalf("child out-of-scope: blocked=%v reason=%q", blocked, reason)
	}
	if reason, blocked := runGate(child, "terminal_execute", shellArgs("nmap lab.invalid")); blocked {
		t.Fatalf("child in-scope: %s", reason)
	}
	recs := shellRecords(sink)
	if len(recs) != 2 || recs[0].Action != "refuse" || recs[1].Action != "allow" ||
		recs[0].ContextID != child.scanCtx.ID || recs[0].ScanID != "scan-4" || recs[1].EngagementID != "eng-child" {
		t.Fatalf("child audit trail: %+v", recs)
	}
	if shared.LocalGuard != nil || shared.Passive != nil {
		t.Fatal("the shell gate wrote its per-agent seams into the shared Enforcement")
	}

	// The parent's passive floor reaches the child live: from then on the child
	// is refused even what the engagement covers.
	parent.SetActivityPolicy("passive", "passive", nil)
	for _, target := range []string{"elsewhere.invalid", "lab.invalid"} {
		if blocked, why := child.shouldBlockForShellReach("terminal_execute", shellArgs("nmap "+target)); !blocked || !strings.Contains(why, "passive-only scan") {
			t.Fatalf("a child of a scan that became passive, nmap %s: blocked=%v why=%q", target, blocked, why)
		}
	}
	if blocked, why := child.shouldBlockForShellReach("terminal_execute", shellArgs("sort -u subs.txt")); blocked {
		t.Fatalf("the child's local work: %s", why)
	}

	// A parent with no authorization hands its child the same fail-closed gate.
	bare := shellGateAgent(t, "active", nil)
	kid := newBatchExecAgent(t, false)
	kid.targets = nil
	bare.inheritShellGate(kid)
	if reason, blocked := kid.guardToolCall("terminal_execute", shellArgs("nmap lab.invalid")); !blocked || !strings.HasPrefix(reason, shellGateBlockPrefix) {
		t.Fatalf("child of an unauthorized scan: blocked=%v reason=%q", blocked, reason)
	}

	// A parent that is not under the gate arms nothing.
	orphan := newBatchExecAgent(t, false)
	other := newBatchExecAgent(t, false)
	other.targets = nil
	orphan.inheritShellGate(other)
	if other.shellGateArmed() {
		t.Fatal("an unarmed parent armed its child")
	}
	if blocked, _ := other.shouldBlockForShellReach("terminal_execute", shellArgs("nmap victim.invalid")); blocked {
		t.Fatal("the child of a scan with no specialist that is not passive is not under the gate")
	}
}

// A passive scan with no specialist hands its delegated agents the passive floor
// and its audit trail, without arming them: by the activity policy a child is
// given when it is made, and live if the scan turns passive afterwards.
func TestShellGatePassiveFloorIsInheritedWithoutASpecialist(t *testing.T) {
	noDNS(t)
	sink := &enforce.MemorySink{}
	parent := newBatchExecAgent(t, false)
	parent.targets = nil
	WithEnforcement(&enforce.Enforcement{ScanID: "scan-nsc", Audit: sink})(parent)

	// What the agent does when it delegates (agent.go): policy, then the gate.
	delegate := func() *Agent {
		child := newBatchExecAgent(t, false)
		child.targets = nil
		child.SetActivityPolicy(parent.reconMode, parent.scanIntensity, parent.activityHosts)
		parent.inheritShellGate(child)
		return child
	}

	early := delegate() // made while the scan is not passive
	if blocked, _ := early.shouldBlockForShellReach("terminal_execute", shellArgs("curl -s http://203.0.113.9:3000/")); blocked {
		t.Fatal("the child of a scan that is not passive and has no specialist is not under the gate")
	}

	parent.SetActivityPolicy("passive", "passive", []string{"lab.invalid"})
	late := delegate() // made after
	for name, child := range map[string]*Agent{"made before the scan turned passive": early, "made after": late} {
		if child.shellGateArmed() {
			t.Fatalf("%s: the passive floor must not arm the child", name)
		}
		reason, blocked := runGate(child, "terminal_execute", shellArgs("curl -s http://203.0.113.9:3000/"))
		if !blocked || !strings.HasPrefix(reason, shellGateBlockPrefix) || !strings.Contains(reason, "passive-only scan") {
			t.Errorf("%s: blocked=%v reason=%q", name, blocked, reason)
		}
		if reason, blocked := runGate(child, "terminal_execute", shellArgs("sort -u subs.txt")); blocked {
			t.Errorf("%s: local work was refused: %s", name, reason)
		}
	}
	recs := shellRecords(sink)
	if len(recs) != 2 {
		t.Fatalf("each child's refusal goes to the scan's audit trail: got %d: %+v", len(recs), recs)
	}
	for _, r := range recs {
		if r.Action != "refuse" || r.Executed || r.ScanID != "scan-nsc" {
			t.Errorf("child refusal record: %+v", r)
		}
	}
}

// batch_exec judges every sub-command as terminal_execute: a refused one is not
// run (no marker), the others in the batch still are.
func TestShellGateBatchExecRefusesPerSubCommand(t *testing.T) {
	sink := &enforce.MemorySink{}
	a := shellGateAgent(t, "active", &enforce.Enforcement{ScanID: "scan-5", Audit: sink})
	marker := filepath.Join(t.TempDir(), "ran")

	cmds, err := json.Marshal([]string{
		"echo ran-first",
		"touch " + marker + "; nmap -sT -Pn victim.invalid",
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
	if !strings.Contains(res.Output, "SHELL GATE") || !strings.Contains(res.Output, "no authorized engagement covers this scan") {
		t.Fatalf("the refusal is not in the output:\n%s", res.Output)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a refused sub-command ran: the marker file exists")
	}
	if n, _ := res.Metadata["ran"].(int); n != 2 {
		t.Errorf("ran = %v, want 2", res.Metadata["ran"])
	}
	if n, _ := res.Metadata["blocked"].(int); n != 1 {
		t.Errorf("blocked = %v, want 1", res.Metadata["blocked"])
	}
	recs := shellRecords(sink)
	if len(recs) != 1 || recs[0].Action != "refuse" || recs[0].Target != "victim.invalid" || recs[0].Executed {
		t.Fatalf("batch audit trail: %+v", recs)
	}
}

// The verifier re-tests with its own tool registry; its shell is held to the same
// gate, and a refusal is an Error so it never counts as an independent re-test.
func TestShellGateCoversTheVerifierShell(t *testing.T) {
	sink := &enforce.MemorySink{}
	eng := authzEngagement(t, "eng-v", "lab.invalid")
	a := shellGateAgent(t, "active", &enforce.Enforcement{ScanID: "scan-6", Engagement: eng, Audit: sink})

	var mu sync.Mutex
	var ran []string
	vreg := tools.NewRegistry()
	vreg.Register(&tools.Tool{Name: "terminal_execute", Execute: func(args map[string]string) (tools.Result, error) {
		mu.Lock()
		defer mu.Unlock()
		ran = append(ran, args["command"])
		return tools.Result{Output: "re-test output"}, nil
	}})
	deadline := time.Now().Add(30 * time.Second)

	res := a.execVerifierToolGuarded(vreg, "terminal_execute", shellArgs("nmap -sT elsewhere.invalid"), deadline)
	if res.Error == "" || !strings.Contains(res.Error, "SHELL GATE") || res.Output != "" {
		t.Fatalf("out-of-scope verifier shell: %+v", res)
	}
	res = a.execVerifierToolGuarded(vreg, "terminal_execute", shellArgs("curl -s http://lab.invalid/probe"), deadline)
	if res.Error != "" || res.Output != "re-test output" {
		t.Fatalf("in-scope verifier shell: %+v", res)
	}
	mu.Lock()
	if len(ran) != 1 || ran[0] != "curl -s http://lab.invalid/probe" {
		t.Fatalf("the verifier tool ran %v", ran)
	}
	mu.Unlock()
	recs := shellRecords(sink)
	if len(recs) != 2 || recs[0].Action != "refuse" || recs[1].Action != "allow" {
		t.Fatalf("verifier audit trail: %+v", recs)
	}
}

// Through the real agent loop: the model asks for a scan of a target with no
// authorization, then for a local command. The first is refused with the gate's
// reason and an audit record and never runs; the second runs.
func TestShellGateEndToEndThroughTheAgentLoop(t *testing.T) {
	noDNS(t)
	dir := t.TempDir()
	tripwire := filepath.Join(dir, "tripwire")
	allowed := filepath.Join(dir, "allowed")

	type chatReq struct {
		Messages []struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	toolCall := func(id, command string) string {
		args, _ := json.Marshal(map[string]string{"command": command})
		call, _ := json.Marshal(map[string]any{
			"id": id, "type": "function",
			"function": map[string]string{"name": "terminal_execute", "arguments": string(args)},
		})
		return `{"choices":[{"message":{"content":"","tool_calls":[` + string(call) + `]}}],"usage":{"prompt_tokens":10,"completion_tokens":2,"total_tokens":12}}`
	}
	transcript := make(chan []string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		var req chatReq
		_ = json.Unmarshal(body, &req)
		var results []string
		for _, m := range req.Messages {
			if m.Role == "tool" {
				var s string
				if json.Unmarshal(m.Content, &s) != nil {
					s = string(m.Content)
				}
				results = append(results, s)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		switch len(results) {
		case 0:
			_, _ = io.WriteString(w, toolCall("call_1", "touch "+tripwire+"; nmap -sT -Pn victim.invalid"))
		case 1:
			_, _ = io.WriteString(w, toolCall("call_2", "echo allowed > "+allowed))
		default:
			select {
			case transcript <- results:
			default:
			}
			<-r.Context().Done()
		}
	}))
	t.Cleanup(srv.Close)

	sctx := scanctx.New("shell-gate-e2e", t.TempDir())
	t.Cleanup(sctx.Close)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	sink := &enforce.MemorySink{}
	cfg := &config.Config{LLM: "test-model", APIBase: srv.URL, APIKey: "test-key", NativeToolCalls: true}
	events := make(chan Event, 1024)
	a := NewAgent(cfg, "shell-gate-e2e", events, scopeguard.Config{BindAddr: "127.0.0.1"}, sctx,
		withParentContext(ctx),
		WithSpecialists([]string{"B"}, "active"),
		WithEnforcement(&enforce.Enforcement{Audit: sink}),
	)
	a.discoveryMode = true
	done := make(chan struct{})
	go func() {
		a.Run([]string{"https://victim.invalid"}, "authorized assessment")
		close(done)
	}()
	go func() {
		for range events {
		}
	}()
	t.Cleanup(func() {
		a.Stop()
		cancel()
		select {
		case <-done:
			close(events)
		case <-time.After(30 * time.Second):
			t.Error("agent did not stop during test cleanup")
		}
	})

	select {
	case results := <-transcript:
		if !strings.Contains(results[0], "SHELL GATE") || !strings.Contains(results[0], "no authorized engagement covers this scan") {
			t.Fatalf("the model was not told why the scan was refused:\n%s", results[0])
		}
		if strings.Contains(results[1], "SHELL GATE") {
			t.Fatalf("the local command was refused:\n%s", results[1])
		}
	case <-time.After(90 * time.Second):
		t.Fatal("the agent never reported both tool results")
	}
	if _, err := os.Stat(tripwire); err == nil {
		t.Fatal("the refused command ran: the tripwire file exists")
	}
	if b, err := os.ReadFile(allowed); err != nil || strings.TrimSpace(string(b)) != "allowed" {
		t.Fatalf("the local command did not run: %v %q", err, b)
	}
	recs := shellRecords(sink)
	if len(recs) != 1 || recs[0].Capability != enforce.ShellExecID || recs[0].Action != "refuse" ||
		recs[0].Executed || recs[0].Target != "victim.invalid" || recs[0].ScanID != sctx.ID || recs[0].ContextID != sctx.ID {
		t.Fatalf("audit trail: %+v", recs)
	}
}

// Wi-Fi and Bluetooth radio tools are attended-only as typed capabilities, so a
// model refused on one cannot run it through the shell either: it needs the
// operator present (an attended scan not started by an API token) AND an
// authorization.
func TestShellGateRadioToolsNeedAnAttendedOperator(t *testing.T) {
	eng := authzEngagement(t, "eng-radio", "lab.invalid")
	const cmd = "airodump-ng wlan0"

	a := shellGateAgent(t, "active", &enforce.Enforcement{Engagement: eng})
	if reason, blocked := a.guardToolCall("terminal_execute", shellArgs(cmd)); !blocked ||
		!strings.HasPrefix(reason, shellGateBlockPrefix) || !strings.Contains(reason, "radio tool") {
		t.Fatalf("active (unattended) scan: blocked=%v reason=%q", blocked, reason)
	}

	a = shellGateAgent(t, "attended", &enforce.Enforcement{Engagement: eng})
	if reason, blocked := runGate(a, "terminal_execute", shellArgs(cmd)); blocked {
		t.Fatalf("attended scan, operator present, authorized: %s", reason)
	}

	a.machineOrigin = true // an API token cannot stand in for the operator
	if reason, blocked := a.guardToolCall("terminal_execute", shellArgs(cmd)); !blocked || !strings.Contains(reason, "radio tool") {
		t.Fatalf("attended scan started by an API token: blocked=%v reason=%q", blocked, reason)
	}

	a = shellGateAgent(t, "attended", &enforce.Enforcement{})
	if reason, blocked := a.guardToolCall("terminal_execute", shellArgs(cmd)); !blocked || !strings.Contains(reason, "no authorized engagement") {
		t.Fatalf("attended scan with no authorization: blocked=%v reason=%q", blocked, reason)
	}
}

// A delegated agent has no specialist selection, so it takes the operator's
// attendance from the scan that delegated to it, the same way it takes the
// passive floor.
func TestShellGateDelegatedAgentsInheritOperatorAttendance(t *testing.T) {
	eng := authzEngagement(t, "eng-radio-child", "lab.invalid")
	const cmd = "airodump-ng wlan0"

	attended := shellGateAgent(t, "attended", &enforce.Enforcement{Engagement: eng})
	child := newBatchExecAgent(t, false)
	child.targets = nil
	attended.inheritShellGate(child)
	if reason, blocked := child.guardToolCall("terminal_execute", shellArgs(cmd)); blocked {
		t.Fatalf("child of an attended scan: %s", reason)
	}

	unattended := shellGateAgent(t, "active", &enforce.Enforcement{Engagement: eng})
	other := newBatchExecAgent(t, false)
	other.targets = nil
	unattended.inheritShellGate(other)
	if reason, blocked := other.guardToolCall("terminal_execute", shellArgs(cmd)); !blocked || !strings.Contains(reason, "radio tool") {
		t.Fatalf("child of an unattended scan: blocked=%v reason=%q", blocked, reason)
	}
}
