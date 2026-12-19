package agent

import (
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/enforce"
	"github.com/xalgord/xalgorix/v4/internal/engagement"
)

// Under the capability cutover (XALGORIX_SPECIALIST_HIDE_SHELL, the setting the
// packaged dashboard image insists on) a shell call is refused by the cutover
// guard before the shell gate judges it. These tests hold that refusal to the
// same audit trail as the gate's own: a refused attempt to reach a target must
// leave a record. Every target is a non-resolvable ".invalid" name and nothing
// is executed: only the guard chain is called.

func cutoverAgent(t *testing.T, mode string, enf *enforce.Enforcement) *Agent {
	t.Helper()
	a := shellGateAgent(t, mode, enf)
	a.shellCutover = true
	return a
}

func TestShellCutoverRefusalIsAudited(t *testing.T) {
	sink := &enforce.MemorySink{}
	a := cutoverAgent(t, "active", &enforce.Enforcement{ScanID: "scan-cut", Audit: sink})

	calls := []struct {
		tool       string
		args       map[string]string
		capability string
		target     string
		argv       string
	}{
		{"terminal_execute", shellArgs("nmap -sT -Pn victim.invalid"), enforce.ShellExecID, "victim.invalid", "nmap -sT -Pn victim.invalid"},
		// The cutover refuses the whole shell, local work included.
		{"terminal_execute", shellArgs("echo hi | tr a-z A-Z"), enforce.ShellExecID, "", "echo hi | tr a-z A-Z"},
		{"terminal_execute", map[string]string{"_raw": "curl -s http://victim.invalid/"}, enforce.ShellExecID, "http://victim.invalid/", "curl -s http://victim.invalid/"},
		{"batch_exec", map[string]string{"commands": `["curl -s http://victim.invalid/"]`}, enforce.ShellExecID, "", "victim.invalid"},
		{"python_action", map[string]string{"code": "import urllib.request\nurllib.request.urlopen('http://victim.invalid/')"}, enforce.ShellPythonID, "", "urllib.request"},
	}
	for _, c := range calls {
		reason, blocked := a.guardToolCall(c.tool, c.args)
		if !blocked || !strings.HasPrefix(reason, shellCutoverBlockPrefix) {
			t.Fatalf("%s %v: blocked=%v reason=%q, want a cutover refusal", c.tool, c.args, blocked, reason)
		}
	}

	recs := shellRecords(sink)
	if len(recs) != len(calls) {
		t.Fatalf("each cutover refusal is one audit record: got %d for %d calls: %+v", len(recs), len(calls), recs)
	}
	for i, c := range calls {
		r := recs[i]
		if r.Capability != c.capability || r.Tool != c.tool || r.Action != "refuse" || r.Status != "refused" || r.Executed ||
			r.Discipline != "shell" || r.ScanID != "scan-cut" || r.ContextID != a.scanCtx.ID {
			t.Errorf("record %d (%s): %+v", i, c.tool, r)
		}
		if !strings.Contains(r.Reason, "capability cutover") || strings.Contains(r.Reason, "⛔") {
			t.Errorf("record %d (%s): reason = %q, want the cutover's reason without the block prefix", i, c.tool, r.Reason)
		}
		if len(r.Argv) != 1 || !strings.Contains(r.Argv[0], c.argv) {
			t.Errorf("record %d (%s): argv = %q, want the text that was refused (containing %q)", i, c.tool, r.Argv, c.argv)
		}
		if c.target != "" && r.Target != c.target {
			t.Errorf("record %d (%s): target = %q, want %q", i, c.tool, r.Target, c.target)
		}
	}
}

// An authorization does not lift the cutover: the shell stays refused for an
// in-scope target, and the record names the engagement the scan ran under.
func TestShellCutoverRefusalIsAuditedUnderAnAuthorizedEngagement(t *testing.T) {
	sink := &enforce.MemorySink{}
	eng := &engagement.Engagement{
		ID: "eng-cut", Name: "lab", Mode: "active",
		Scope:         engagement.Scope{Targets: []string{"lab.invalid"}},
		Authorization: &engagement.Authorization{AuthorizedBy: "lab operator", Attestation: "lab target"},
	}
	if err := eng.Activate(); err != nil {
		t.Fatal(err)
	}
	a := cutoverAgent(t, "active", &enforce.Enforcement{ScanID: "scan-cut2", Engagement: eng, Audit: sink})

	reason, blocked := a.guardToolCall("terminal_execute", shellArgs("nmap -sT -Pn lab.invalid"))
	if !blocked || !strings.HasPrefix(reason, shellCutoverBlockPrefix) {
		t.Fatalf("blocked=%v reason=%q, want a cutover refusal even with the target in scope", blocked, reason)
	}
	recs := shellRecords(sink)
	if len(recs) != 1 || recs[0].Action != "refuse" || recs[0].Executed || recs[0].Target != "lab.invalid" ||
		recs[0].EngagementID != "eng-cut" || !strings.Contains(recs[0].Reason, "capability cutover") {
		t.Fatalf("records: %+v", recs)
	}
}

// A passive scan's cutover refusals are recorded like any other. The gate judges
// passive scans now, so an attempt to reach a target that the cutover refuses
// leaves a record there too, and Python that the cutover lets through (it
// carries none of its markers) is refused by the gate's passive floor.
func TestShellCutoverRefusalIsAuditedInAPassiveScan(t *testing.T) {
	sink := &enforce.MemorySink{}
	passive := cutoverAgent(t, "passive", &enforce.Enforcement{ScanID: "scan-cut3", Audit: sink})
	if reason, blocked := passive.guardToolCall("terminal_execute", shellArgs("nmap victim.invalid")); !blocked ||
		!strings.HasPrefix(reason, shellCutoverBlockPrefix) {
		t.Fatalf("passive scan: blocked=%v reason=%q, want the cutover refusal", blocked, reason)
	}
	recs := shellRecords(sink)
	if len(recs) != 1 || recs[0].Action != "refuse" || recs[0].Executed || recs[0].Target != "victim.invalid" ||
		recs[0].ScanID != "scan-cut3" || !strings.Contains(recs[0].Reason, "capability cutover") {
		t.Fatalf("a passive scan's cutover refusal must be audited: %+v", recs)
	}

	reason, blocked := passive.guardToolCall("python_action", map[string]string{"code": "import json\nprint(len(json.load(open('crt.json'))))"})
	if !blocked || !strings.HasPrefix(reason, shellGateBlockPrefix) || !strings.Contains(reason, "passive-only scan") {
		t.Fatalf("python the cutover lets through, in a passive scan: blocked=%v reason=%q", blocked, reason)
	}
	recs = shellRecords(sink)
	if len(recs) != 2 || recs[1].Capability != enforce.ShellPythonID || recs[1].Action != "refuse" || recs[1].Executed {
		t.Fatalf("the gate's refusal under the cutover must be audited: %+v", recs)
	}
}

// A call the cutover lets through is not recorded as a cutover refusal.
func TestShellCutoverAuditStaysOutOfAllowedCalls(t *testing.T) {
	sink := &enforce.MemorySink{}
	active := cutoverAgent(t, "active", &enforce.Enforcement{ScanID: "scan-cut4", Audit: sink})
	// add_note is not a shell: the cutover does not refuse it and nothing is written.
	if reason, blocked := active.guardToolCall("add_note", map[string]string{"value": "a note"}); blocked {
		t.Fatalf("add_note was blocked: %s", reason)
	}
	if recs := shellRecords(sink); len(recs) != 0 {
		t.Fatalf("an allowed call left an audit record: %+v", recs)
	}
}
