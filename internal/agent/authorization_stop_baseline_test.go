package agent

import (
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/enforce"
)

// What must NOT change when a scan with no authorization is ended early (see
// authorization_stop.go): an authorized scan, a passive scan and a scan with no
// specialist go through the finish gate, the gates and the cutover breaker
// exactly as before.
//
// These tests use nothing that change introduced, on purpose: the same file
// passes on the commit before it, which is what shows the behaviour they pin is
// the old behaviour and not a new one that happens to look right.

const finishRejectedPrefix = "⚠️ FINISH REJECTED — "

func baselineAuthorized(t *testing.T, sink *enforce.MemorySink) *enforce.Enforcement {
	t.Helper()
	return &enforce.Enforcement{
		ScanID:     "scan-baseline",
		Engagement: authzEngagement(t, "eng-baseline", "victim.invalid"),
		Audit:      sink,
	}
}

// An authorized scan that finishes before it has tested anything is sent back
// by the finish gate, every time, and keeps running.
func TestAuthorizationStopBaselineAuthorizedScanFinishGateRejectsAnEarlyFinish(t *testing.T) {
	run := runScriptedScan(t, scriptedSpec{
		specialists: []string{"B"}, mode: "active",
		enforcement: baselineAuthorized(t, &enforce.MemorySink{}),
		script: []scriptedCall{
			scriptFinish("done 1"), scriptFinish("done 2"), scriptFinish("done 3"), scriptFinish("done 4"),
		},
	})
	if run.ended != nil {
		t.Fatalf("the authorized scan ended on an early finish: %+v", *run.ended)
	}
	if run.asked != 4 {
		t.Fatalf("model turns = %d, want all 4 of the script", run.asked)
	}
	if got := run.resultsContaining(finishRejectedPrefix); got != 4 {
		t.Fatalf("finish rejections = %d, want 4:\n%s", got, strings.Join(run.results(), "\n---\n"))
	}
	if got := run.resultsContaining(finishRejectedPrefix + "Only 1 iterations completed. Run at least basic recon before finishing."); got != 1 {
		t.Fatalf("the first rejection is not the finish gate's iteration floor:\n%s", strings.Join(run.results(), "\n---\n"))
	}
	if got := run.agent.state.FinishAttempts; got != 4 {
		t.Fatalf("finish attempts seen by the finish gate = %d, want 4", got)
	}
}

// The same under the shell cutover, where the finish gate asks for typed
// capability actions.
func TestAuthorizationStopBaselineAuthorizedCutoverScanFinishGateAsksForCapabilityActions(t *testing.T) {
	run := runScriptedScan(t, scriptedSpec{
		specialists: []string{"B"}, mode: "active", cutover: true,
		enforcement: baselineAuthorized(t, &enforce.MemorySink{}),
		script:      []scriptedCall{scriptFinish("done 1"), scriptFinish("done 2"), scriptFinish("done 3")},
	})
	if run.ended != nil {
		t.Fatalf("the authorized scan ended on an early finish: %+v", *run.ended)
	}
	if !run.agent.state.ShellDisabled {
		t.Fatal("the cutover is not on for this scan, so the test does not cover it")
	}
	want := finishRejectedPrefix + "Only 0 capability action(s) executed. Run the discipline's typed capabilities"
	if got := run.resultsContaining(want); got != 3 {
		t.Fatalf("capability finish-gate rejections = %d, want 3:\n%s", got, strings.Join(run.results(), "\n---\n"))
	}
}

// An authorized scan whose calls keep leaving its scope is refused by the gates
// each time. That never ends the scan.
func TestAuthorizationStopBaselineAuthorizedScanIsNotEndedByGateRefusals(t *testing.T) {
	sink := &enforce.MemorySink{}
	run := runScriptedScan(t, scriptedSpec{
		specialists: []string{"B"}, mode: "active",
		enforcement: baselineAuthorized(t, sink),
		script: []scriptedCall{
			scriptShell("nmap -sT -Pn elsewhere-1.invalid"),
			scriptRequest("https://elsewhere-2.invalid/"),
			scriptShell("curl -s http://elsewhere-3.invalid/"),
			scriptRequest("https://elsewhere-4.invalid/login"),
			scriptShell("nc -vz elsewhere-5.invalid 22"),
			scriptRequest("https://elsewhere-6.invalid/api"),
		},
	})
	if run.ended != nil {
		t.Fatalf("gate refusals ended an authorized scan: %+v", *run.ended)
	}
	if run.asked != 6 {
		t.Fatalf("model turns = %d, want all 6 of the script", run.asked)
	}
	if got := run.resultsContaining("outside the authorized scope of engagement eng-baseline"); got != 6 {
		t.Fatalf("out-of-scope refusals = %d, want 6:\n%s", got, strings.Join(run.results(), "\n---\n"))
	}
	if shell, request := run.resultsContaining(shellGateBlockPrefix), run.resultsContaining(requestGateBlockPrefix); shell != 3 || request != 3 {
		t.Fatalf("refusals by gate: shell=%d request=%d, want 3 and 3", shell, request)
	}
	for _, r := range sink.Records() {
		if r.Executed || r.Action != "refuse" {
			t.Fatalf("an out-of-scope call was not refused: %+v", r)
		}
	}
}

// The cutover's persistent-block breaker still ends an authorized scan at its
// fifth refused shell call, for the cutover's own reason.
func TestAuthorizationStopBaselineAuthorizedCutoverScanEndsOnTheCutoverBreaker(t *testing.T) {
	run := runScriptedScan(t, scriptedSpec{
		specialists: []string{"B"}, mode: "active", cutover: true,
		enforcement: baselineAuthorized(t, &enforce.MemorySink{}),
		script: []scriptedCall{
			scriptShell("hydra -l admin -P words.txt ssh://victim.invalid"),
			scriptShell("medusa -h victim.invalid -u admin -P words.txt -M ssh"),
			scriptShell("ncrack -p 22 victim.invalid"),
			scriptShell("patator ssh_login host=victim.invalid user=admin password=FILE0 0=words.txt"),
			scriptShell("crackmapexec ssh victim.invalid -u admin -p words.txt"),
			scriptShell("hydra -l root -P words.txt ssh://victim.invalid"),
		},
	})
	if run.ended == nil {
		t.Fatal("the cutover breaker did not end the scan")
	}
	if !run.ended.Aborted || run.ended.AbortReason != "capability_action_unavailable" {
		t.Fatalf("terminal event: aborted=%v reason=%q", run.ended.Aborted, run.ended.AbortReason)
	}
	if run.asked != CutoverShellRefusalKillThreshold {
		t.Fatalf("model turns = %d, want the breaker's threshold %d", run.asked, CutoverShellRefusalKillThreshold)
	}
	if got := run.resultsContaining(shellCutoverBlockPrefix); got != CutoverShellRefusalKillThreshold {
		t.Fatalf("cutover refusals = %d, want %d", got, CutoverShellRefusalKillThreshold)
	}
}

// A passive scan needs no authorization. Its calls that would touch the target
// are refused by the passive floor, its early finishes by the finish gate, and
// it keeps running.
func TestAuthorizationStopBaselinePassiveScanWithoutAuthorizationKeepsRunning(t *testing.T) {
	sink := &enforce.MemorySink{}
	run := runScriptedScan(t, scriptedSpec{
		specialists: []string{"B"}, mode: "passive",
		enforcement: &enforce.Enforcement{ScanID: "scan-passive", Audit: sink},
		script: []scriptedCall{
			scriptFinish("done 1"),
			scriptShell("nmap -sT -Pn victim.invalid"),
			scriptRequest("https://victim.invalid/"),
			{"net_port_scan", map[string]string{"host": "victim.invalid"}},
			scriptFinish("done 2"),
			scriptFinish("done 3"),
		},
	})
	if run.ended != nil {
		t.Fatalf("the passive scan was ended: %+v", *run.ended)
	}
	if run.asked != 6 {
		t.Fatalf("model turns = %d, want all 6 of the script", run.asked)
	}
	if got := run.resultsContaining(finishRejectedPrefix); got != 3 {
		t.Fatalf("finish rejections = %d, want 3:\n%s", got, strings.Join(run.results(), "\n---\n"))
	}
	// The shell command and the request are refused by the gates, which hold a
	// passive scan to the passive floor. Both refusals are the floor's, not a
	// demand for an authorization, and neither counts toward ending the scan.
	if got := run.resultsContaining(shellGateBlockPrefix) + run.resultsContaining(requestGateBlockPrefix); got != 2 {
		t.Fatalf("gate refusals = %d, want the shell command and the request:\n%s", got, strings.Join(run.results(), "\n---\n"))
	}
	for _, r := range run.results() {
		gate := strings.Contains(r, shellGateBlockPrefix) || strings.Contains(r, requestGateBlockPrefix)
		if gate && (!strings.Contains(r, "passive-only scan: ") || strings.Contains(r, "needs an authorization")) {
			t.Fatalf("a gate refused a passive scan's call for a reason other than the passive floor:\n%s", r)
		}
	}
	if got := run.agent.state.AuthorizationRefusals; got != 0 {
		t.Fatalf("a passive scan's refusals were counted toward the authorization stop: %d", got)
	}
	if got := run.resultsContaining("passive-only scan: net_port_scan"); got != 1 {
		t.Fatalf("the typed capability was not refused by the passive floor:\n%s", strings.Join(run.results(), "\n---\n"))
	}
	for _, r := range sink.Records() {
		if r.Executed {
			t.Fatalf("a passive scan ran a call that reaches the target: %+v", r)
		}
	}
}

// A scan with no specialist is not under the gates. Its early finishes are
// rejected by the finish gate as before, and it keeps running.
func TestAuthorizationStopBaselineScanWithNoSpecialistKeepsRunning(t *testing.T) {
	run := runScriptedScan(t, scriptedSpec{
		script: []scriptedCall{
			scriptFinish("done 1"),
			scriptFinish("done 2"),
			scriptShell("echo local-only"),
			scriptFinish("done 3"),
		},
	})
	if run.ended != nil {
		t.Fatalf("the scan with no specialist was ended: %+v", *run.ended)
	}
	if run.asked != 4 {
		t.Fatalf("model turns = %d, want all 4 of the script", run.asked)
	}
	if got := run.resultsContaining(finishRejectedPrefix); got != 3 {
		t.Fatalf("finish rejections = %d, want 3:\n%s", got, strings.Join(run.results(), "\n---\n"))
	}
	if got := run.resultsContaining(shellGateBlockPrefix) + run.resultsContaining(requestGateBlockPrefix); got != 0 {
		t.Fatalf("a gate judged a scan with no specialist (%d refusals)", got)
	}
}
