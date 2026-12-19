package agent

import (
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/enforce"
)

// "Recon phase: Passive only" with testing left active. The shell and request
// gates hold a scan to the passive floor for as long as the activity policy
// treats it as passive: the whole run of a discovery-only or recon-and-report
// scan, and the passive reconnaissance a full scan does first.
//
// Every destination is a documentation address or a ".invalid" name, DNS is
// stubbed and nothing here sends a packet: the gates decide from the text of a
// call.

// reconPassiveAgent is a scan with no specialist whose reconnaissance is
// passive-only and whose testing is active. shape, if any, is applied before the
// activity policy, the order the server uses for the phase selection.
func reconPassiveAgent(t *testing.T, sink *enforce.MemorySink, shape func(*Agent)) *Agent {
	t.Helper()
	noDNS(t)
	a := newBatchExecAgent(t, false)
	a.targets = nil // keep the legacy target-boundary guard out of these tests
	WithEnforcement(&enforce.Enforcement{ScanID: "scan-recon", Audit: sink})(a)
	if shape != nil {
		shape(a)
	}
	a.SetActivityPolicy("passive", "active", []string{"lab.invalid"})
	return a
}

const reconDirect = "curl -s http://203.0.113.9:3000/"

func countActions(recs []enforce.Record) (refused, allowed int) {
	for _, r := range recs {
		switch {
		case r.Action == "refuse" && !r.Executed:
			refused++
		case r.Action == "allow":
			allowed++
		}
	}
	return refused, allowed
}

// A scan that is reconnaissance only, with that reconnaissance passive-only, is
// passive for its whole run. With no specialist nothing but the passive floor
// holds it, so the gates have to: a call that does not name the target is
// refused like one that does, and the refusal is recorded.
func TestPassiveReconWholeRunIsHeldToThePassiveFloor(t *testing.T) {
	shapes := map[string]func(*Agent){
		"a discovery-only scan":   func(a *Agent) { a.SetDiscoveryMode(true) },
		"a recon-and-report scan": func(a *Agent) { a.SetPhaseRestrictions([]int{1, 22}) },
	}
	for name, shape := range shapes {
		sink := &enforce.MemorySink{}
		a := reconPassiveAgent(t, sink, shape)
		if a.shellGateArmed() {
			t.Fatalf("%s: the passive floor must not arm a scan with no specialist", name)
		}
		if !a.shellGateOn() || !a.passiveFloorIsRecon() {
			t.Fatalf("%s: gates on=%v, floor is the reconnaissance's=%v", name, a.shellGateOn(), a.passiveFloorIsRecon())
		}

		refused := []struct {
			tool   string
			args   map[string]string
			prefix string
		}{
			{"terminal_execute", shellArgs(reconDirect), shellGateBlockPrefix},
			{"python_action", map[string]string{"code": "import json\nprint(len(json.load(open('crt.json'))))"}, shellGateBlockPrefix},
			{"http_request", map[string]string{"url": "http://203.0.113.9:3000/app"}, requestGateBlockPrefix},
			{"send_request", map[string]string{"method": "POST", "url": "https://lab.invalid/app", "body": "a=1"}, requestGateBlockPrefix},
			{"browser_action", map[string]string{"command": "goto", "url": "https://lab.invalid/app"}, requestGateBlockPrefix},
		}
		for _, c := range refused {
			reason, blocked := runGate(a, c.tool, c.args)
			if !blocked || !strings.HasPrefix(reason, c.prefix) || !strings.Contains(reason, enforce.PassiveReconLead) {
				t.Errorf("%s, %s %v: blocked=%v reason=%q", name, c.tool, c.args, blocked, reason)
			}
			// The scan's testing is active: it is not a passive-only scan, and
			// relaunching it in another mode is not what lifts this.
			if strings.Contains(reason, "passive-only scan") || strings.Contains(reason, "launch the scan") {
				t.Errorf("%s, %s: the refusal calls the scan passive-only: %q", name, c.tool, reason)
			}
			// Nor does this floor lift: the whole run is reconnaissance.
			if strings.Contains(reason, "this floor lifts") {
				t.Errorf("%s, %s: the refusal promises the floor will lift: %q", name, c.tool, reason)
			}
		}
		if err := a.checkBrowserDestination("203.0.113.9:3000"); err == nil || !strings.Contains(err.Error(), "reconnaissance is passive-only") {
			t.Errorf("%s: browser destination: %v", name, err)
		}
		if err := a.gateRedirectHop("GET", "http://203.0.113.9:3000/", false); err == nil {
			t.Errorf("%s: a redirect hop to a host that is not a passive source was followed", name)
		}

		// What passive reconnaissance is made of still runs.
		for _, c := range []struct {
			tool string
			args map[string]string
		}{
			{"terminal_execute", shellArgs("sort -u subs.txt | wc -l")},
			{"terminal_execute", shellArgs("curl -s 'https://crt.sh/?q=%25.lab.invalid&output=json'")},
			{"http_request", map[string]string{"url": "https://crt.sh/?q=%25.lab.invalid&output=json"}},
		} {
			if reason, blocked := runGate(a, c.tool, c.args); blocked {
				t.Errorf("%s: %s %v must still run: %s", name, c.tool, c.args, reason)
			}
		}

		recs := sink.Records()
		refusals, lookups := countActions(recs)
		if refusals != len(refused)+2 || lookups != 2 {
			t.Fatalf("%s: audit has %d refusals and %d released lookups, want %d and 2: %+v", name, refusals, lookups, len(refused)+2, recs)
		}
		for i, r := range recs {
			if r.ScanID != "scan-recon" || r.EngagementID != "" {
				t.Errorf("%s: record %d: %+v", name, i, r)
			}
		}
	}
}

// A full scan with "Recon phase: Passive only" does passive reconnaissance
// first. Until that step is complete the gates hold the agent to the passive
// floor; the lookups they release are the ones the activity policy counts, so
// the step can complete; and then the floor is gone.
func TestPassiveReconFirstStepIsHeldUntilItCompletes(t *testing.T) {
	sink := &enforce.MemorySink{}
	a := reconPassiveAgent(t, sink, nil)
	if !a.passiveReconGuardNow() || !a.shellGateOn() || !a.passiveFloorIsRecon() {
		t.Fatalf("first step: in the step=%v gates on=%v floor is the reconnaissance's=%v", a.passiveReconGuardNow(), a.shellGateOn(), a.passiveFloorIsRecon())
	}

	for _, c := range []struct {
		tool   string
		args   map[string]string
		prefix string
	}{
		{"terminal_execute", shellArgs(reconDirect), shellGateBlockPrefix},
		{"http_request", map[string]string{"url": "http://203.0.113.9:3000/app"}, requestGateBlockPrefix},
	} {
		reason, blocked := runGate(a, c.tool, c.args)
		if !blocked || !strings.HasPrefix(reason, c.prefix) || !strings.Contains(reason, enforce.PassiveReconLead) {
			t.Fatalf("%s during the first step: blocked=%v reason=%q", c.tool, blocked, reason)
		}
		// Unlike a passive scan this one moves on, and the refusal says what moves it.
		if !strings.Contains(reason, "this floor lifts once this agent has collected passive evidence") || strings.Contains(reason, "launch the scan") {
			t.Errorf("%s: the refusal does not say how the step ends: %q", c.tool, reason)
		}
	}

	// Passive evidence. Both calls pass the gates and reach the activity policy,
	// which counts them.
	if reason, blocked := runGate(a, "http_request", map[string]string{"url": "https://crt.sh/?q=%25.lab.invalid&output=json"}); blocked {
		t.Fatalf("a passive lookup was refused: %s", reason)
	}
	if reason, blocked := runGate(a, "web_search", map[string]string{"query": "lab.invalid subdomains public search results"}); blocked {
		t.Fatalf("web_search was refused: %s", reason)
	}
	if a.passiveReconPassiveLookups != 2 {
		t.Fatalf("lookups counted = %d, want 2", a.passiveReconPassiveLookups)
	}
	if msg := a.maybeCompletePassiveReconGuardAtIterationStart(1); msg == "" {
		t.Fatal("two passive lookups from two kinds of source complete the step")
	}

	// The step is over. A scan with no specialist whose testing is active is
	// outside the gates again, as before.
	if a.shellGateOn() || a.activityIsPassive() {
		t.Fatalf("after the step: gates on=%v passive=%v", a.shellGateOn(), a.activityIsPassive())
	}
	if blocked, reason := a.shouldBlockForShellReach("terminal_execute", shellArgs(reconDirect)); blocked {
		t.Fatalf("after the step the shell gate still refuses: %s", reason)
	}
	if blocked, reason := a.shouldBlockForRequestReach("http_request", map[string]string{"url": "http://203.0.113.9:3000/app"}); blocked {
		t.Fatalf("after the step the request gate still refuses: %s", reason)
	}

	refusals, lookups := countActions(sink.Records())
	if refusals != 2 || lookups != 1 {
		t.Fatalf("audit has %d refusals and %d released lookups, want 2 and 1: %+v", refusals, lookups, sink.Records())
	}
}

// An authorized specialist scan is no exception: while its reconnaissance is
// passive-only, its authorization does not open the target. Typed capability,
// shell and request are refused by the floor, and run once the step is over.
func TestPassiveReconFloorHoldsAnAuthorizedSpecialistScan(t *testing.T) {
	ex := &capExec{}
	sink := &enforce.MemorySink{}
	eng := authzEngagement(t, "eng-recon", "lab.invalid", "second.invalid")
	a, reg := enforcedAgent(t, []string{"B"}, "active", false, &enforce.Enforcement{ScanID: "scan-auth", Engagement: eng, Audit: sink}, ex)
	a.SetActivityPolicy("passive", "active", []string{"lab.invalid"})

	res := callTool(t, reg, "net_port_scan", map[string]string{"host": "lab.invalid"})
	if res.Success || status(res) != "refused" || !strings.Contains(res.Error, enforce.PassiveReconLead) || len(ex.calls) != 0 {
		t.Fatalf("typed capability during passive reconnaissance: success=%v status=%q err=%q calls=%d", res.Success, status(res), res.Error, len(ex.calls))
	}
	if strings.Contains(res.Error, "launch the scan") {
		t.Errorf("the refusal tells an active scan to relaunch: %q", res.Error)
	}
	if blocked, reason := a.shouldBlockForShellReach("terminal_execute", shellArgs("curl -s http://lab.invalid/")); !blocked || !strings.Contains(reason, enforce.PassiveReconLead) {
		t.Fatalf("in-scope shell command during passive reconnaissance: blocked=%v reason=%q", blocked, reason)
	}
	if blocked, reason := a.shouldBlockForRequestReach("http_request", map[string]string{"url": "http://lab.invalid/"}); !blocked || !strings.Contains(reason, enforce.PassiveReconLead) {
		t.Fatalf("in-scope request during passive reconnaissance: blocked=%v reason=%q", blocked, reason)
	}

	// What this closes: a host the engagement covers that is not the scan's own
	// target. The activity policy knows a call by the scan's target in its text,
	// so it never recognised one aimed at such a host, and the gates released
	// it as in scope. The whole guard chain is asked here, not one gate.
	if reason, blocked := a.firstToolBlockReason("http_request", map[string]string{"url": "http://second.invalid/"}); !blocked || !strings.Contains(reason, enforce.PassiveReconLead) {
		t.Fatalf("request to another in-scope host during passive reconnaissance: blocked=%v reason=%q", blocked, reason)
	}
	res = callTool(t, reg, "net_port_scan", map[string]string{"host": "second.invalid"})
	if res.Success || !strings.Contains(res.Error, enforce.PassiveReconLead) || len(ex.calls) != 0 {
		t.Fatalf("typed capability on another in-scope host during passive reconnaissance: success=%v err=%q calls=%d", res.Success, res.Error, len(ex.calls))
	}

	a.finishPassiveReconGuard() // the passive step is over

	if res := callTool(t, reg, "net_port_scan", map[string]string{"host": "lab.invalid"}); !res.Success || len(ex.calls) != 1 {
		t.Fatalf("typed capability after passive reconnaissance: success=%v err=%q calls=%d", res.Success, res.Error, len(ex.calls))
	}
	if blocked, reason := a.shouldBlockForShellReach("terminal_execute", shellArgs("curl -s http://lab.invalid/")); blocked {
		t.Fatalf("in-scope shell command after passive reconnaissance: %s", reason)
	}
	// The authorization is what holds the scan from here on.
	if blocked, reason := a.shouldBlockForShellReach("terminal_execute", shellArgs("curl -s http://elsewhere.invalid/")); !blocked || !strings.Contains(reason, "outside the authorized scope") {
		t.Fatalf("out-of-scope shell command after passive reconnaissance: blocked=%v reason=%q", blocked, reason)
	}
}

// What a delegated agent inherits. Reconnaissance that is passive-only for the
// whole run is the scan's, so it is handed down. The passive reconnaissance a
// full scan does first is each agent's own step, as the activity policy has
// always had it: a delegated agent is given the policy and starts in that step
// itself, and finishing its own is what releases it.
func TestPassiveReconFloorAndDelegatedAgents(t *testing.T) {
	sink := &enforce.MemorySink{}

	parent := reconPassiveAgent(t, sink, func(a *Agent) { a.SetDiscoveryMode(true) })
	bare := newBatchExecAgent(t, false) // given no policy of its own
	bare.targets = nil
	parent.inheritShellGate(bare)
	if reason, blocked := runGate(bare, "terminal_execute", shellArgs(reconDirect)); !blocked || !strings.HasPrefix(reason, shellGateBlockPrefix) {
		t.Fatalf("a delegated agent of a scan that is passive reconnaissance throughout: blocked=%v reason=%q", blocked, reason)
	}
	if refusals, _ := countActions(sink.Records()); refusals != 1 {
		t.Fatalf("the delegated agent's refusal goes to the scan's audit trail: %+v", sink.Records())
	}

	parent = reconPassiveAgent(t, sink, nil)
	child := newBatchExecAgent(t, false)
	child.targets = nil
	// What the agent does when it delegates (agent.go): policy, then the gate.
	child.SetActivityPolicy(parent.reconMode, parent.scanIntensity, parent.activityHosts)
	parent.inheritShellGate(child)
	if blocked, reason := child.shouldBlockForShellReach("terminal_execute", shellArgs(reconDirect)); !blocked || !strings.Contains(reason, enforce.PassiveReconLead) {
		t.Fatalf("a delegated agent starts in its own passive reconnaissance: blocked=%v reason=%q", blocked, reason)
	}
	child.finishPassiveReconGuard()
	if !parent.passiveReconGuardNow() {
		t.Fatal("control: the parent is still in its own step")
	}
	if blocked, reason := child.shouldBlockForShellReach("terminal_execute", shellArgs(reconDirect)); blocked {
		t.Fatalf("a delegated agent that finished its own passive reconnaissance is held by the parent's step: %s", reason)
	}

	// A passive scan is handed down whole, as before.
	parent.SetActivityPolicy("passive", "passive", []string{"lab.invalid"})
	if blocked, reason := child.shouldBlockForShellReach("terminal_execute", shellArgs(reconDirect)); !blocked || !strings.Contains(reason, "passive-only scan") {
		t.Fatalf("the child of a scan that turned passive: blocked=%v reason=%q", blocked, reason)
	}
}

// The gates and the activity policy read one definition of "passive now", so a
// scan the policy treats as passive is always one the gates judge.
func TestGatesAndActivityPolicyAgreeOnWhenAScanIsPassive(t *testing.T) {
	cases := []struct {
		name             string
		recon, intensity string
		shape            func(*Agent)
		want             bool
	}{
		{"everything active", "active", "active", nil, false},
		{"testing passive", "active", "passive", nil, true},
		{"recon passive, full scan, first step", "passive", "active", nil, true},
		{"recon passive, full scan, first step done", "passive", "active", func(a *Agent) { a.finishPassiveReconGuard() }, false},
		{"recon passive, discovery-only", "passive", "active", func(a *Agent) { a.SetDiscoveryMode(true) }, true},
		{"recon passive, recon-and-report phases", "passive", "active", func(a *Agent) { a.SetPhaseRestrictions([]int{1, 22}) }, true},
		{"recon passive, a testing phase selected, first step", "passive", "active", func(a *Agent) { a.SetPhaseRestrictions([]int{1, 5, 22}) }, true},
		{"recon active, discovery-only", "active", "active", func(a *Agent) { a.SetDiscoveryMode(true) }, false},
	}
	for _, c := range cases {
		a := &Agent{}
		a.SetActivityPolicy(c.recon, c.intensity, []string{"example.com"})
		if c.shape != nil {
			c.shape(a)
		}
		policy, _ := a.shouldBlockForActivityPolicy("browser_action", map[string]string{"command": "goto", "url": "https://example.com"})
		if policy != c.want || a.activityIsPassive() != c.want || a.shellGateOn() != c.want {
			t.Errorf("%s: activity policy=%v, passive now=%v, gates on=%v, want %v", c.name, policy, a.activityIsPassive(), a.shellGateOn(), c.want)
		}
	}
}
