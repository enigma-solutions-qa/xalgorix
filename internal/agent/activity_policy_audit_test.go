package agent

import (
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/enforce"
)

// policyRefusals returns the audit records whose reason is the activity
// policy's.
func policyRefusals(recs []enforce.Record) []enforce.Record {
	var out []enforce.Record
	for _, r := range recs {
		if r.Action == "refuse" && strings.Contains(r.Reason, "Passive") && !strings.Contains(r.Reason, enforce.PassiveReconLead) && !strings.HasPrefix(r.Reason, "passive-only scan: ") {
			out = append(out, r)
		}
	}
	return out
}

// A call the gates release and the activity policy then stops used to leave no
// audit record. It is recorded now: as a shell command or a request when it is
// one, and as a record of its own kind for any other tool.
func TestActivityPolicyRefusalsAreAudited(t *testing.T) {
	sink := &enforce.MemorySink{}
	a := reconPassiveAgent(t, sink, func(a *Agent) { a.discoveryMode = true })

	// The shell gate reads whois as a passive lookup; the activity policy
	// refuses it because it names the scan's own target.
	reason, blocked := runGate(a, "terminal_execute", shellArgs("whois lab.invalid"))
	if !blocked || !strings.HasPrefix(reason, activityPolicyBlockPrefix) {
		t.Fatalf("whois of the scan's own target: blocked=%v reason=%q (this test needs a call the gates release and the policy stops)", blocked, reason)
	}
	// A tool that is neither a shell nor a request, aimed at the target.
	reason, blocked = runGate(a, "net_port_scan", map[string]string{"host": "lab.invalid", "ports": "80,443"})
	if !blocked || !strings.HasPrefix(reason, activityPolicyBlockPrefix) {
		t.Fatalf("a tool aimed at the scan's own target: blocked=%v reason=%q", blocked, reason)
	}

	recs := policyRefusals(sink.Records())
	if len(recs) != 2 {
		t.Fatalf("policy refusals in the audit log = %d, want 2: %+v", len(recs), sink.Records())
	}
	shell, other := recs[0], recs[1]
	if shell.Tool != "terminal_execute" || shell.Capability != enforce.ShellExecID || shell.Executed || shell.Status != "refused" || len(shell.Argv) != 1 || shell.Argv[0] != "whois lab.invalid" {
		t.Errorf("shell record: %+v", shell)
	}
	if other.Tool != "net_port_scan" || other.Capability != enforce.ActivityPolicyID || other.Discipline != "policy" || other.Executed || other.Status != "refused" || len(other.Argv) != 1 || other.Argv[0] != "host=lab.invalid ports=80,443" {
		t.Errorf("record of the other tool: %+v", other)
	}
	for _, r := range recs {
		if r.ScanID != "scan-recon" || !strings.Contains(r.Reason, "Passive reconnaissance is enabled") {
			t.Errorf("record lacks the scan or the policy's reason: %+v", r)
		}
	}

	// What the policy lets through writes no record of its own.
	before := len(sink.Records())
	if reason, blocked := runGate(a, "add_note", map[string]string{"value": "lab.invalid looks quiet"}); blocked {
		t.Fatalf("a note was refused: %s", reason)
	}
	if len(sink.Records()) != before {
		t.Errorf("a released note wrote an audit record: %+v", sink.Records()[before:])
	}
}

// One lookup is one lookup. batch_exec passes the chain once as a whole and
// then once per sub-command; counting it both times let a single lookup count
// twice toward completing the passive first step.
func TestPassiveFirstStepCountsABatchedLookupOnce(t *testing.T) {
	a := reconPassiveAgent(t, &enforce.MemorySink{}, nil)
	const lookup = `curl -s "https://web.archive.org/cdx/search/cdx?url=lab.invalid/*&output=json&limit=5"`

	if reason, blocked := a.guardToolCall("batch_exec", map[string]string{"commands": `[{"command": ` + "`" + lookup + "`" + `}]`}); blocked {
		t.Fatalf("the batch as a whole was refused: %s", reason)
	}
	if a.passiveReconPassiveLookups != 0 {
		t.Fatalf("the batch as a whole counted %d lookups, want 0: its sub-commands are counted one by one", a.passiveReconPassiveLookups)
	}
	if reason, blocked := runGate(a, "terminal_execute", shellArgs(lookup)); blocked {
		t.Fatalf("the sub-command was refused: %s", reason)
	}
	if a.passiveReconPassiveLookups != 1 {
		t.Fatalf("lookups counted = %d, want 1", a.passiveReconPassiveLookups)
	}
}

// The engine's recon directive asks for a baseline curl, an HTTP probe and a
// wordlist pass. It is not sent while the scan is held to passive work, where
// every one of those is refused.
func TestDeepReconDirectorWaitsWhileTheScanIsHeldToPassiveWork(t *testing.T) {
	outstanding := func() *ScanState {
		s := NewScanState()
		s.Iteration = 6
		s.ReconDone = true
		s.EndpointInventorySaved = true
		s.DiscoveredEndpoints = []string{"/", "/static/js/app.js", "/api/users", "/login", "/search?q=old"}
		return s
	}
	if fireDirectives(t, outstanding(), hookDeepReconDirector).Nudge == "" {
		t.Fatal("setup: the director must speak for a scan that is not passive")
	}

	passive := outstanding()
	passive.PassiveScan = true
	if n := fireDirectives(t, passive, hookDeepReconDirector).Nudge; n != "" {
		t.Errorf("a passive scan was asked for target traffic: %s", n)
	}

	firstStep := outstanding()
	firstStep.PassiveReconGuardActive = true
	if n := fireDirectives(t, firstStep, hookDeepReconDirector).Nudge; n != "" {
		t.Errorf("a scan in its passive first step was asked for target traffic: %s", n)
	}
	firstStep.PassiveReconGuardActive = false
	firstStep.PassiveReconGuardDone = true
	if fireDirectives(t, firstStep, hookDeepReconDirector).Nudge == "" {
		t.Error("once the passive first step is complete the director must speak again")
	}
}

// A run held to passive work has a finish contract it can meet. The standard
// one asks for port scanning, directory brute-forcing and parameter testing,
// which the passive floor refuses, so a passive scan was sent back at every
// finish until the rejection ceiling.
func TestPassiveRunFinishContractAsksForPassiveWork(t *testing.T) {
	state := NewScanState()
	state.PassiveScan = true
	state.Iteration = 1

	blocked := finishGatekeeperChecks(state, 15)
	if !blocked.Block {
		t.Fatal("a passive run that collected nothing may not finish")
	}
	for _, active := range []string{"Run port scanning", "nmap", "ffuf", "curl -sI", "sqlmap"} {
		if strings.Contains(blocked.BlockReason, active) {
			t.Errorf("the passive contract asks for active work (%q): %s", active, blocked.BlockReason)
		}
	}
	if !strings.Contains(blocked.BlockReason, "web_search") || !strings.Contains(blocked.BlockReason, "not assessed") {
		t.Errorf("the rejection does not say what a passive run can do: %s", blocked.BlockReason)
	}

	// What the model is shown ends differently too: a passive run has no next
	// phase of testing to be sent on to.
	if msg := finishRejectionMessage(state, blocked.BlockReason); strings.Contains(msg, "NEXT PHASE of testing") || !strings.HasPrefix(msg, "⚠️ FINISH REJECTED — ") {
		t.Errorf("rejection shown to a passive run: %s", msg)
	}
	if msg := finishRejectionMessage(NewScanState(), "x"); !strings.Contains(msg, "Continue with the NEXT PHASE of testing NOW.") {
		t.Errorf("the standard rejection changed: %s", msg)
	}

	// Passive evidence is counted where calls that passed every guard are
	// recorded. A note and a refused kind of tool do not count.
	for _, tool := range []string{"web_search", "add_note", "http_request", "python_action", "terminal_execute"} {
		hookWorkTracker(state, map[string]string{"tool_name": tool, "command": "sort -u hosts.txt"})
	}
	if state.PassiveEvidenceCalls != passiveFinishMinEvidence {
		t.Fatalf("passive evidence counted = %d, want %d", state.PassiveEvidenceCalls, passiveFinishMinEvidence)
	}
	if res := finishGatekeeperChecks(state, 15); res.Block {
		t.Fatalf("a passive run with its evidence collected was sent back: %s", res.BlockReason)
	}

	// A delegated agent of a passive run needs one step, not a security test.
	child := NewScanState()
	child.PassiveScan, child.DelegatedAgent = true, true
	if res := finishGatekeeperChecks(child, 15); !res.Block || strings.Contains(res.BlockReason, "security test") {
		t.Fatalf("delegated agent with nothing collected: %+v", res)
	}
	hookWorkTracker(child, map[string]string{"tool_name": "web_search"})
	if res := finishGatekeeperChecks(child, 15); res.Block {
		t.Fatalf("delegated agent with one step was sent back: %s", res.BlockReason)
	}

	// A run that is not passive keeps the standard contract, and counts nothing here.
	active := NewScanState()
	active.Iteration = 6
	hookWorkTracker(active, map[string]string{"tool_name": "web_search"})
	if active.PassiveEvidenceCalls != 0 {
		t.Fatalf("a run that is not passive counted passive evidence: %d", active.PassiveEvidenceCalls)
	}
	if res := finishGatekeeperChecks(active, 15); !res.Block || !strings.Contains(res.BlockReason, "commands executed") {
		t.Fatalf("the standard contract changed: %+v", res)
	}
}

// The flag the engine's prompts read follows the scan: a passive scan, and a
// reconnaissance-only run whose reconnaissance is passive-only, are passive
// from start to end; a full scan with passive-only reconnaissance is not.
func TestPassiveRunFlagFollowsTheScan(t *testing.T) {
	recon := reconPassiveAgent(t, &enforce.MemorySink{}, func(a *Agent) { a.discoveryMode = true })
	if !recon.wholeRunPassive() || !recon.state.PassiveScan {
		t.Fatalf("reconnaissance-only run, passive recon: whole run passive=%v state=%v", recon.wholeRunPassive(), recon.state.PassiveScan)
	}
	full := reconPassiveAgent(t, &enforce.MemorySink{}, nil)
	if full.wholeRunPassive() || full.state.PassiveScan {
		t.Fatalf("full scan, passive recon first: whole run passive=%v state=%v", full.wholeRunPassive(), full.state.PassiveScan)
	}
	passive := reconPassiveAgent(t, &enforce.MemorySink{}, nil)
	passive.SetActivityPolicy("active", "passive", []string{"lab.invalid"})
	if !passive.wholeRunPassive() || !passive.state.PassiveScan {
		t.Fatalf("passive scan: whole run passive=%v state=%v", passive.wholeRunPassive(), passive.state.PassiveScan)
	}
}
