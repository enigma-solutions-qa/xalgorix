package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/enforce"
	"github.com/xalgord/xalgorix/v4/internal/engagement"
	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// A specialist scan that is not passive and has no operational engagement can
// reach nothing, and is ended by rule: at its third gate refusal, or at its
// first finish. These tests drive the real agent loop with a scripted model for
// the scan as a whole, and the pieces of the rule directly. What the rule must
// leave alone is pinned in authorization_stop_baseline_test.go.

// unauthorizedScan is the authorization context the web layer hands a scan
// launched with no authorization: an audit sink and no engagement.
func unauthorizedScan(sink *enforce.MemorySink) *enforce.Enforcement {
	return &enforce.Enforcement{ScanID: "scan-unauthorized", Audit: sink}
}

// requireAuthorizationStop checks that the scan ended by itself, aborted for
// want of an authorization, and that it said so the way an operator needs:
// what is missing, that the target was not tested, and both ways to give an
// authorization. It returns the final summary.
func requireAuthorizationStop(t *testing.T, run scriptedScan) string {
	t.Helper()
	if run.ended == nil {
		t.Fatalf("the unauthorized scan was still running after %d model turns:\n%s", run.asked, strings.Join(run.results(), "\n---\n"))
	}
	if !run.ended.Aborted || run.ended.AbortReason != StopReasonAuthorizationRequired {
		t.Fatalf("terminal event: aborted=%v reason=%q content=%q", run.ended.Aborted, run.ended.AbortReason, run.ended.Content)
	}
	summary := run.ended.Content
	for _, want := range []string{
		"Scan stopped: it needs an authorization.",
		"The target was not tested, so an empty result here is not a clean result.",
		"start it from New Scan with the execution mode set to active, approval or attended and the Authorization card filled in (Authorized by, Authorization reference)",
		`send "authorization": {"authorized_by": "...", "attestation": "..."} with the request to POST /api/scan`,
		"A passive scan needs no authorization.",
	} {
		if !strings.Contains(summary, want) {
			t.Errorf("the final summary does not say %q:\n%s", want, summary)
		}
	}
	errs := run.eventsOfType("error")
	if len(errs) != 1 || errs[0] != "⛔ AUTHORIZATION REQUIRED: "+summary {
		t.Errorf("error events = %q, want one carrying the same summary", errs)
	}
	if got := run.resultsContaining(finishRejectedPrefix); got != 0 {
		t.Errorf("the finish gate sent the unauthorized scan back to work %d time(s):\n%s", got, strings.Join(run.results(), "\n---\n"))
	}
	if got := run.agent.CompletionOutcome(); got != CompletionStatusIncomplete {
		t.Errorf("completion outcome = %q, want %q", got, CompletionStatusIncomplete)
	}
	if got := run.agent.CompletionStopReason(); got != StopReasonAuthorizationRequired {
		t.Errorf("completion stop reason = %q, want %q", got, StopReasonAuthorizationRequired)
	}
	if run.agent.ctx.Err() == nil {
		t.Error("the scan's context is still live after the stop")
	}
	return summary
}

// requireNothingRan checks the audit trail of an unauthorized scan: the given
// number of refusals, and no call that reaches a target executed.
func requireNothingRan(t *testing.T, sink *enforce.MemorySink, wantRefusals int) {
	t.Helper()
	recs := sink.Records()
	refused := 0
	for _, r := range recs {
		if r.Executed && r.Mode != "passive" {
			t.Errorf("a call that reaches a target ran with no authorization: %+v", r)
		}
		if r.Action == "refuse" {
			refused++
		}
	}
	if refused != wantRefusals {
		t.Errorf("audited refusals = %d, want %d: %+v", refused, wantRefusals, recs)
	}
}

// The scan as a whole, refusal path: one refusal through each of the three
// gates (shell, request, typed capability) and the scan is over, on the third
// model turn, with nothing run.
func TestUnauthorizedScanEndsAtItsThirdGateRefusal(t *testing.T) {
	tripwire := filepath.Join(t.TempDir(), "tripwire")
	sink := &enforce.MemorySink{}
	run := runScriptedScan(t, scriptedSpec{
		specialists: []string{"B"}, mode: "active",
		enforcement: unauthorizedScan(sink),
		script: []scriptedCall{
			scriptShell("touch " + tripwire + "; nmap -sT -Pn victim.invalid"),
			scriptRequest("https://victim.invalid/"),
			{"net_port_scan", map[string]string{"host": "victim.invalid"}},
			scriptShell("touch " + tripwire + "; curl -s http://victim.invalid/"),
			scriptFinish("never reached"),
		},
	})
	summary := requireAuthorizationStop(t, run)
	if run.asked != AuthorizationRefusalLimit {
		t.Fatalf("model turns = %d, want %d", run.asked, AuthorizationRefusalLimit)
	}
	for _, want := range []string{
		"it was started without one",
		"The scan's gates refused 3 of its calls, and every further call that reaches a target would have been refused as well, so it was ended.",
	} {
		if !strings.Contains(summary, want) {
			t.Errorf("the final summary does not say %q:\n%s", want, summary)
		}
	}
	if got := run.agent.state.AuthorizationRefusals; got != AuthorizationRefusalLimit {
		t.Errorf("counted refusals = %d, want %d", got, AuthorizationRefusalLimit)
	}
	if shell, request, typed := run.resultsContaining(shellGateBlockPrefix), run.resultsContaining(requestGateBlockPrefix),
		run.resultsContaining("net_port_scan"); shell != 1 || request != 1 || typed < 1 {
		t.Errorf("refusals shown to the model: shell=%d request=%d typed=%d\n%s", shell, request, typed, strings.Join(run.results(), "\n---\n"))
	}
	if got := run.resultsContaining("no authorized engagement covers this scan"); got != 3 {
		t.Errorf("refusals that say there is no authorized engagement = %d, want 3", got)
	}
	if _, err := os.Stat(tripwire); err == nil {
		t.Error("a refused command ran: the tripwire file exists")
	}
	requireNothingRan(t, sink, 3)
	if got := run.agent.state.FinishAttempts; got != 0 {
		t.Errorf("the finish gate was consulted %d time(s)", got)
	}
}

// The scan as a whole, finish path: the scripted model of the staged run only
// ever says finish. It used to be rejected fifteen times; now the first finish
// ends the scan.
func TestUnauthorizedScanEndsAtItsFirstFinish(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mode    string
		cutover bool
	}{
		{"active", "active", false},
		{"profile default", "", false},
		{"approval", "approval", false},
		{"attended", "attended", false},
		{"active under the shell cutover", "active", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &enforce.MemorySink{}
			run := runScriptedScan(t, scriptedSpec{
				specialists: []string{"B"}, mode: tc.mode, cutover: tc.cutover,
				enforcement: unauthorizedScan(sink),
				script:      []scriptedCall{scriptFinish("done 1"), scriptFinish("done 2"), scriptFinish("done 3")},
			})
			summary := requireAuthorizationStop(t, run)
			if run.asked != 1 {
				t.Fatalf("model turns = %d, want 1", run.asked)
			}
			if want := "Its agent called finish, which was accepted at once because nothing more could be tested."; !strings.Contains(summary, want) {
				t.Errorf("the final summary does not say %q:\n%s", want, summary)
			}
			if got := run.agent.state.FinishAttempts; got != 0 {
				t.Errorf("the finish gate was consulted %d time(s)", got)
			}
			if got := run.agent.state.AuthorizationRefusals; got != 0 {
				t.Errorf("counted refusals = %d, want 0", got)
			}
			if run.agent.state.ShellDisabled != tc.cutover {
				t.Errorf("shell cutover on = %v, want %v", run.agent.state.ShellDisabled, tc.cutover)
			}
			requireNothingRan(t, sink, 0)
		})
	}
}

// A scan launched with nothing attached at all (no enforcement) is the same
// fail-closed case and ends the same way.
func TestScanWithNoEnforcementAttachedEndsAtItsFirstFinish(t *testing.T) {
	run := runScriptedScan(t, scriptedSpec{
		specialists: []string{"B"}, mode: "active",
		script: []scriptedCall{scriptFinish("done 1"), scriptFinish("done 2")},
	})
	requireAuthorizationStop(t, run)
	if run.asked != 1 {
		t.Fatalf("model turns = %d, want 1", run.asked)
	}
}

// A finish after one or two refusals ends the scan at once too, and the summary
// says how many calls were refused first.
func TestUnauthorizedScanFinishAfterARefusalEndsAtOnce(t *testing.T) {
	sink := &enforce.MemorySink{}
	run := runScriptedScan(t, scriptedSpec{
		specialists: []string{"B"}, mode: "active",
		enforcement: unauthorizedScan(sink),
		script: []scriptedCall{
			scriptRequest("https://victim.invalid/"),
			scriptFinish("could not reach the target"),
			scriptFinish("never reached"),
		},
	})
	summary := requireAuthorizationStop(t, run)
	if run.asked != 2 {
		t.Fatalf("model turns = %d, want 2", run.asked)
	}
	if want := "The scan's gates refused 1 of its calls; its agent then called finish, which was accepted at once because nothing more could be tested."; !strings.Contains(summary, want) {
		t.Errorf("the final summary does not say %q:\n%s", want, summary)
	}
	requireNothingRan(t, sink, 1)
}

// The count is cumulative: a local command in between, which the gates allow,
// does not reset it. (The consecutive-block nudges do reset on an allowed call,
// which is why they never ended such a scan.)
func TestUnauthorizedScanAllowedCallsDoNotResetTheCount(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "local")
	sink := &enforce.MemorySink{}
	run := runScriptedScan(t, scriptedSpec{
		specialists: []string{"B"}, mode: "active",
		enforcement: unauthorizedScan(sink),
		script: []scriptedCall{
			scriptShell("nmap -sT -Pn victim.invalid"),
			scriptShell("echo one >> " + marker),
			scriptRequest("https://victim.invalid/login"),
			scriptShell("echo two >> " + marker),
			scriptShell("curl -s http://victim.invalid/"),
			scriptFinish("never reached"),
		},
	})
	requireAuthorizationStop(t, run)
	if run.asked != 5 {
		t.Fatalf("model turns = %d, want 5 (three refused calls and two local ones)", run.asked)
	}
	if b, err := os.ReadFile(marker); err != nil || strings.Join(strings.Fields(string(b)), " ") != "one two" {
		t.Errorf("the local commands did not both run: %v %q", err, b)
	}
	if got := run.agent.state.AuthorizationRefusals; got != AuthorizationRefusalLimit {
		t.Errorf("counted refusals = %d, want %d", got, AuthorizationRefusalLimit)
	}
	requireNothingRan(t, sink, 3)
}

// Under the shell cutover an unauthorized scan that keeps trying the shell is
// ended for want of an authorization at the third attempt, before the cutover's
// own breaker (five) would end it for a reason that is beside the point. The
// cutover's counter still ran for the first two.
func TestUnauthorizedCutoverScanEndsForTheAuthorizationNotTheCutover(t *testing.T) {
	sink := &enforce.MemorySink{}
	run := runScriptedScan(t, scriptedSpec{
		specialists: []string{"B"}, mode: "active", cutover: true,
		enforcement: unauthorizedScan(sink),
		script: []scriptedCall{
			scriptShell("nmap -sT -Pn victim.invalid"),
			scriptShell("curl -s http://victim.invalid/"),
			scriptShell("nc -vz victim.invalid 22"),
			scriptShell("hydra -l admin -P words.txt ssh://victim.invalid"),
			scriptShell("ncrack -p 22 victim.invalid"),
		},
	})
	requireAuthorizationStop(t, run)
	if run.asked != AuthorizationRefusalLimit {
		t.Fatalf("model turns = %d, want %d", run.asked, AuthorizationRefusalLimit)
	}
	if got := run.resultsContaining(shellCutoverBlockPrefix); got != 3 {
		t.Errorf("cutover refusals shown to the model = %d, want 3", got)
	}
	if got := run.agent.state.CutoverShellRefusals; got != 2 {
		t.Errorf("cutover breaker count = %d, want 2 (it counted the calls before the stop)", got)
	}
}

// With the cutover on, a local command is refused by the cutover alone. That is
// not a refusal for want of an authorization, so the cutover's breaker ends the
// scan exactly as it does for an authorized one.
func TestUnauthorizedCutoverScanLocalShellIsLeftToTheCutoverBreaker(t *testing.T) {
	run := runScriptedScan(t, scriptedSpec{
		specialists: []string{"B"}, mode: "active", cutover: true,
		enforcement: unauthorizedScan(&enforce.MemorySink{}),
		script: []scriptedCall{
			scriptShell("ls -la"), scriptShell("pwd"), scriptShell("cat notes.txt"),
			scriptShell("wc -l notes.txt"), scriptShell("head -3 notes.txt"), scriptShell("ls"),
		},
	})
	if run.ended == nil || !run.ended.Aborted || run.ended.AbortReason != "capability_action_unavailable" {
		t.Fatalf("terminal event: %+v", run.ended)
	}
	if run.asked != CutoverShellRefusalKillThreshold {
		t.Fatalf("model turns = %d, want the cutover breaker's %d", run.asked, CutoverShellRefusalKillThreshold)
	}
	if got := run.agent.state.AuthorizationRefusals; got != 0 {
		t.Errorf("counted refusals = %d, want 0", got)
	}
}

// One batch of commands the shell gate refuses is that many refusals.
func TestUnauthorizedScanBatchOfRefusedCommandsEndsIt(t *testing.T) {
	sink := &enforce.MemorySink{}
	run := runScriptedScan(t, scriptedSpec{
		specialists: []string{"B"}, mode: "active", batchExec: true,
		enforcement: unauthorizedScan(sink),
		script: []scriptedCall{
			{"batch_exec", map[string]string{"commands": `["nmap -sT -Pn victim.invalid","curl -s http://victim.invalid/","nc -vz victim.invalid 22"]`}},
			scriptFinish("never reached"),
		},
	})
	requireAuthorizationStop(t, run)
	if run.asked != 1 {
		t.Fatalf("model turns = %d, want 1", run.asked)
	}
	if got := run.agent.state.AuthorizationRefusals; got != 3 {
		t.Errorf("counted refusals = %d, want 3", got)
	}
	requireNothingRan(t, sink, 3)
}

// An engagement that no longer authorizes anything (here: aborted, which is
// what a relaunch without an authorization leaves behind) is the same case, and
// the summary names it.
func TestScanWhoseEngagementNoLongerAuthorizesEndsTheSameWay(t *testing.T) {
	eng := authzEngagement(t, "eng-retired", "victim.invalid")
	eng.Status = engagement.StatusAborted
	sink := &enforce.MemorySink{}
	run := runScriptedScan(t, scriptedSpec{
		specialists: []string{"B"}, mode: "active",
		enforcement: &enforce.Enforcement{ScanID: "scan-retired", Engagement: eng, Audit: sink},
		script: []scriptedCall{
			scriptShell("nmap -sT -Pn victim.invalid"),
			scriptFinish("done"),
		},
	})
	summary := requireAuthorizationStop(t, run)
	if run.asked != 2 {
		t.Fatalf("model turns = %d, want 2", run.asked)
	}
	if want := "its engagement eng-retired is aborted, not active"; !strings.Contains(summary, want) {
		t.Errorf("the final summary does not say %q:\n%s", want, summary)
	}
	requireNothingRan(t, sink, 1)
}

// authorizationGap is the whole condition. It names a gap only for a specialist
// scan that is not passive and has no operational engagement.
func TestAuthorizationGapOnlyForAnUnauthorizedNonPassiveSpecialistScan(t *testing.T) {
	signed := &engagement.Authorization{AuthorizedBy: "ops", Attestation: "RoE-7"}
	scope := engagement.Scope{Targets: []string{"victim.invalid"}}
	with := func(e *engagement.Engagement) *enforce.Enforcement { return &enforce.Enforcement{Engagement: e} }

	becamePassive := shellGateAgent(t, "active", nil)
	becamePassive.SetActivityPolicy("passive", "passive", nil)

	cases := []struct {
		name  string
		agent *Agent
		want  string
	}{
		{"no enforcement attached", shellGateAgent(t, "active", nil), "it was started without one"},
		{"an audit sink and no engagement", shellGateAgent(t, "active", unauthorizedScan(&enforce.MemorySink{})), "it was started without one"},
		{"profile default mode", shellGateAgent(t, "", nil), "it was started without one"},
		{"approval mode", shellGateAgent(t, "approval", nil), "it was started without one"},
		{"attended mode", shellGateAgent(t, "attended", nil), "it was started without one"},
		{"draft engagement", shellGateAgent(t, "active", with(&engagement.Engagement{ID: "eng-d", Status: engagement.StatusDraft, Scope: scope, Authorization: signed})),
			"its engagement eng-d is draft, not active"},
		{"completed engagement", shellGateAgent(t, "active", with(&engagement.Engagement{ID: "eng-c", Status: engagement.StatusCompleted, Scope: scope, Authorization: signed})),
			"its engagement eng-c is completed, not active"},
		{"aborted engagement", shellGateAgent(t, "active", with(&engagement.Engagement{ID: "eng-a", Status: engagement.StatusAborted, Scope: scope, Authorization: signed})),
			"its engagement eng-a is aborted, not active"},
		{"active engagement nobody signed", shellGateAgent(t, "active", with(&engagement.Engagement{ID: "eng-u", Status: engagement.StatusActive, Scope: scope})),
			"its engagement eng-u records no authorizer and authorization reference"},
		{"active engagement with an empty scope", shellGateAgent(t, "active", with(&engagement.Engagement{ID: "eng-s", Status: engagement.StatusActive, Authorization: signed})),
			"its engagement eng-s has no target in scope"},

		{"authorized, active, in scope", shellGateAgent(t, "active", with(authzEngagement(t, "eng-ok", "victim.invalid"))), ""},
		{"authorized, target elsewhere", shellGateAgent(t, "active", with(authzEngagement(t, "eng-ok2", "elsewhere.invalid"))), ""},
		{"passive specialist, no authorization", shellGateAgent(t, "passive", nil), ""},
		{"became passive after launch", becamePassive, ""},
		{"no specialist", newBatchExecAgent(t, false), ""},
	}
	for _, tc := range cases {
		if got := tc.agent.authorizationGap(); got != tc.want {
			t.Errorf("%s: gap = %q, want %q", tc.name, got, tc.want)
		}
	}
	var none *Agent
	if got := none.authorizationGap(); got != "" {
		t.Errorf("nil agent: gap = %q", got)
	}
}

// The count is cumulative, and only a positive number of refusals moves it.
func TestNoteAuthorizationRefusalsIsCumulative(t *testing.T) {
	s := &ScanState{}
	if noteAuthorizationRefusals(s, 1) || noteAuthorizationRefusals(s, 1) {
		t.Fatal("the limit was reported before the third refusal")
	}
	if noteAuthorizationRefusals(s, 0) || noteAuthorizationRefusals(s, -4) || s.AuthorizationRefusals != 2 {
		t.Fatalf("a call with no refusal moved the count: %d", s.AuthorizationRefusals)
	}
	if !noteAuthorizationRefusals(s, 1) || s.AuthorizationRefusals != AuthorizationRefusalLimit {
		t.Fatalf("the third refusal did not reach the limit: %d", s.AuthorizationRefusals)
	}
	if !noteAuthorizationRefusals(&ScanState{}, 5) {
		t.Fatal("five refusals in one call did not reach the limit")
	}
	if noteAuthorizationRefusals(nil, 3) {
		t.Fatal("a nil state reported the limit")
	}
	if AuthorizationRefusalLimit >= CutoverShellRefusalKillThreshold {
		t.Fatalf("the limit (%d) must stay below the cutover breaker's (%d), or an unauthorized cutover scan ends for the wrong reason",
			AuthorizationRefusalLimit, CutoverShellRefusalKillThreshold)
	}
}

// Which blocked calls count: the shell gate's and the request gate's refusals,
// and a cutover refusal of a command the shell gate refuses too. A legacy
// guard's block, and a cutover refusal of a local command, do not.
func TestGateRefusalsInBlockedCall(t *testing.T) {
	a := shellGateAgent(t, "active", unauthorizedScan(&enforce.MemorySink{}))

	reason, blocked := a.guardToolCall("terminal_execute", shellArgs("nmap -sT -Pn victim.invalid"))
	if !blocked || !strings.HasPrefix(reason, shellGateBlockPrefix) {
		t.Fatalf("shell: blocked=%v reason=%q", blocked, reason)
	}
	if got := a.gateRefusalsInBlockedCall("terminal_execute", shellArgs("nmap -sT -Pn victim.invalid"), reason); got != 1 {
		t.Errorf("a shell-gate refusal counted %d", got)
	}
	reqArgs := map[string]string{"url": "https://victim.invalid/"}
	reason, blocked = a.guardToolCall("http_request", reqArgs)
	if !blocked || !strings.HasPrefix(reason, requestGateBlockPrefix) {
		t.Fatalf("request: blocked=%v reason=%q", blocked, reason)
	}
	if got := a.gateRefusalsInBlockedCall("http_request", reqArgs, reason); got != 1 {
		t.Errorf("a request-gate refusal counted %d", got)
	}
	if got := a.gateRefusalsInBlockedCall("terminal_execute", shellArgs("nmap victim.invalid"), "⛔ OUT OF SCOPE — a legacy guard's block"); got != 0 {
		t.Errorf("a legacy guard's block counted %d", got)
	}

	// Under the cutover the shell is refused before the shell gate sees it.
	a.shellCutover = true
	for _, tc := range []struct {
		cmd  string
		want int
	}{
		{"nmap -sT -Pn victim.invalid", 1},
		{"ls -la", 0},
	} {
		reason, blocked := a.guardToolCall("terminal_execute", shellArgs(tc.cmd))
		if !blocked || !strings.HasPrefix(reason, shellCutoverBlockPrefix) {
			t.Fatalf("cutover %q: blocked=%v reason=%q", tc.cmd, blocked, reason)
		}
		if got := a.gateRefusalsInBlockedCall("terminal_execute", shellArgs(tc.cmd), reason); got != tc.want {
			t.Errorf("cutover refusal of %q counted %d, want %d", tc.cmd, got, tc.want)
		}
	}
}

// Which results count: a typed capability its gate refused, and the refused
// sub-commands a batch reports. Nothing else, whatever its metadata says.
func TestGateRefusalsInResult(t *testing.T) {
	ex := &capExec{}
	_, reg := enforcedAgent(t, []string{"B", "E"}, "active", false, unauthorizedScan(&enforce.MemorySink{}), ex)

	refused := callTool(t, reg, "net_port_scan", map[string]string{"host": "victim.invalid"})
	if status(refused) != "refused" {
		t.Fatalf("net_port_scan with no authorization: status=%q", status(refused))
	}
	if got := gateRefusalsInResult("net_port_scan", refused); got != 1 {
		t.Errorf("a refused typed capability counted %d", got)
	}
	ran := callTool(t, reg, "container_image_scan", map[string]string{"image": "alpine:3.19"})
	if !ran.Success {
		t.Fatalf("the passive capability did not run: %+v", ran)
	}
	if got := gateRefusalsInResult("container_image_scan", ran); got != 0 {
		t.Errorf("a passive capability that ran counted %d", got)
	}

	for _, tc := range []struct {
		name string
		tool string
		res  tools.Result
		want int
	}{
		{"no metadata", "net_port_scan", tools.Result{Error: "refused"}, 0},
		{"held for approval, not refused", "net_port_scan", tools.Result{Metadata: map[string]any{"status": "refused", "gate": "require_approval"}}, 0},
		{"not assessable", "net_port_scan", tools.Result{Metadata: map[string]any{"status": "not_assessable", "gate": "not_assessable"}}, 0},
		{"another tool that reports a status", "update_hypothesis", tools.Result{Metadata: map[string]any{"status": "refused", "gate": "refuse"}}, 0},
		{"a batch with two refused commands", "batch_exec", tools.Result{Metadata: map[string]any{"batch_exec": true, "blocked": 3, batchExecGateRefusedKey: 2}}, 2},
		{"a batch with none", "batch_exec", tools.Result{Metadata: map[string]any{"batch_exec": true, "blocked": 3}}, 0},
		{"the batch key on another tool", "terminal_execute", tools.Result{Metadata: map[string]any{batchExecGateRefusedKey: 2}}, 0},
	} {
		if got := gateRefusalsInResult(tc.tool, tc.res); got != tc.want {
			t.Errorf("%s: counted %d, want %d", tc.name, got, tc.want)
		}
	}
}

// batch_exec reports the sub-commands the shell gate refused only for a scan
// with no authorization. For every other scan its result is what it was.
func TestBatchExecReportsGateRefusalsOnlyWithoutAnAuthorization(t *testing.T) {
	const commands = `["nmap -sT -Pn elsewhere.invalid","echo local","curl -s http://elsewhere.invalid/"]`

	unauth := shellGateAgent(t, "active", unauthorizedScan(&enforce.MemorySink{}))
	res, err := unauth.batchExecTool(map[string]string{"commands": commands})
	if err != nil {
		t.Fatal(err)
	}
	if res.Metadata["blocked"] != 2 || res.Metadata["ran"] != 1 || res.Metadata[batchExecGateRefusedKey] != 2 {
		t.Fatalf("unauthorized scan: metadata %v", res.Metadata)
	}

	authorized := shellGateAgent(t, "active", &enforce.Enforcement{Engagement: authzEngagement(t, "eng-batch", "lab.invalid")})
	res, err = authorized.batchExecTool(map[string]string{"commands": commands})
	if err != nil {
		t.Fatal(err)
	}
	if res.Metadata["blocked"] != 2 || res.Metadata["ran"] != 1 || len(res.Metadata) != 4 {
		t.Fatalf("authorized scan: metadata %v, want the four keys it always had", res.Metadata)
	}
	if _, has := res.Metadata[batchExecGateRefusedKey]; has {
		t.Fatalf("authorized scan: the batch result carries %q", batchExecGateRefusedKey)
	}
}

// An authorized scan, a passive scan and a scan with no specialist are never
// counted and never stopped, whatever is fed to the rule.
func TestAuthorizationStopNeverTouchesOtherScans(t *testing.T) {
	passive := shellGateAgent(t, "passive", nil)
	bare := newBatchExecAgent(t, false)
	authorized := shellGateAgent(t, "active", &enforce.Enforcement{Engagement: authzEngagement(t, "eng-lab", "lab.invalid")})

	// A real refusal by the shell gate in the authorized scan: out of scope.
	outOfScope := shellArgs("nmap -sT -Pn elsewhere.invalid")
	reason, blocked := authorized.guardToolCall("terminal_execute", outOfScope)
	if !blocked || !strings.HasPrefix(reason, shellGateBlockPrefix) {
		t.Fatalf("authorized, out of scope: blocked=%v reason=%q", blocked, reason)
	}

	for name, a := range map[string]*Agent{"authorized": authorized, "passive": passive, "no specialist": bare} {
		cancelled := false
		a.cancel = func() { cancelled = true }
		a.events = make(chan Event, 8)
		if got := a.gateRefusalsInBlockedCall("terminal_execute", outOfScope, reason); got != 0 {
			t.Errorf("%s: a gate refusal counted %d", name, got)
		}
		for i := 0; i < 2*AuthorizationRefusalLimit; i++ {
			if a.authorizationStopDue(1) {
				t.Errorf("%s: the stop came due", name)
			}
		}
		if a.authorizationStopDue(10) {
			t.Errorf("%s: the stop came due on ten refusals at once", name)
		}
		if a.state.AuthorizationRefusals != 0 {
			t.Errorf("%s: counted %d refusals", name, a.state.AuthorizationRefusals)
		}
		if a.stopForMissingAuthorization(true, 0) || a.stopForMissingAuthorization(false, 0) {
			t.Errorf("%s: the scan was stopped", name)
		}
		if cancelled || a.stopped.Load() || len(a.events) != 0 || a.state.CompletionStopReason != "" {
			t.Errorf("%s: the refused stop left a trace: cancelled=%v stopped=%v events=%d reason=%q",
				name, cancelled, a.stopped.Load(), len(a.events), a.state.CompletionStopReason)
		}
	}
}

// An agent the scan delegated to inherits the gate and the gap. It is stopped
// by the same rule, on its own count, and stops only itself: the scan's context
// is the coordinator's to cancel.
func TestDelegatedAgentOfAnUnauthorizedScanStopsOnlyItself(t *testing.T) {
	parent := shellGateAgent(t, "active", unauthorizedScan(&enforce.MemorySink{}))
	child := newBatchExecAgent(t, false)
	child.targets = nil
	parent.inheritShellGate(child)
	child.state.DelegatedAgent = true
	cancelled := false
	child.cancel = func() { cancelled = true }
	child.events = make(chan Event, 8)

	if got := child.authorizationGap(); got != "it was started without one" {
		t.Fatalf("child gap = %q", got)
	}
	calls := []struct {
		tool string
		args map[string]string
	}{
		{"terminal_execute", shellArgs("nmap -sT -Pn victim.invalid")},
		{"http_request", map[string]string{"url": "https://victim.invalid/"}},
		{"terminal_execute", shellArgs("curl -s http://victim.invalid/")},
	}
	for i, c := range calls {
		reason, blocked := child.guardToolCall(c.tool, c.args)
		if !blocked {
			t.Fatalf("call %d ran in a child of an unauthorized scan", i+1)
		}
		due := child.authorizationStopDue(child.gateRefusalsInBlockedCall(c.tool, c.args, reason))
		if due != (i == len(calls)-1) {
			t.Fatalf("call %d: stop due = %v", i+1, due)
		}
	}
	if parent.state.AuthorizationRefusals != 0 {
		t.Errorf("the child's refusals were counted on the coordinator: %d", parent.state.AuthorizationRefusals)
	}
	if !child.stopForMissingAuthorization(false, 0) {
		t.Fatal("the child was not stopped")
	}
	if cancelled {
		t.Error("a delegated agent cancelled the scan")
	}
	if !child.stopped.Load() {
		t.Error("the delegated agent is not marked stopped")
	}
	close(child.events)
	var got []Event
	for e := range child.events {
		got = append(got, e)
	}
	if len(got) != 2 || got[0].Type != "error" || got[1].Type != "finished" || !got[1].Aborted ||
		got[1].AbortReason != StopReasonAuthorizationRequired {
		t.Fatalf("child events: %+v", got)
	}
	if !strings.HasPrefix(got[1].Content, "Delegated agent stopped: the scan needs an authorization.") {
		t.Errorf("child summary: %q", got[1].Content)
	}

	// The coordinator, stopped by the same rule, does cancel the scan.
	rootCancelled := false
	parent.cancel = func() { rootCancelled = true }
	parent.events = make(chan Event, 8)
	if !parent.stopForMissingAuthorization(true, 0) || !rootCancelled || !parent.stopped.Load() {
		t.Fatalf("coordinator: cancelled=%v stopped=%v", rootCancelled, parent.stopped.Load())
	}
}

// The summary is the operator's whole explanation, so each form of it is
// pinned: the trigger, the gap, and the count's grammar.
func TestAuthorizationRequiredSummaryForms(t *testing.T) {
	const gap = "it was started without one"
	for _, tc := range []struct {
		name      string
		refusals  int
		atFinish  bool
		delegated bool
		want      []string
	}{
		{"limit", 3, false, false, []string{
			"Scan stopped: it needs an authorization. A specialist scan that is not passive may reach its target only under a recorded authorization with the target in scope, and it was started without one. ",
			"The scan's gates refused 3 of its calls, and every further call that reaches a target would have been refused as well, so it was ended.",
		}},
		{"finish, nothing refused", 0, true, false, []string{
			"Its agent called finish, which was accepted at once because nothing more could be tested.",
		}},
		{"finish after one refusal", 1, true, false, []string{
			"The scan's gates refused 1 of its calls; its agent then called finish, which was accepted at once because nothing more could be tested.",
		}},
		{"delegated agent", 3, false, true, []string{
			"Delegated agent stopped: the scan needs an authorization. ",
		}},
	} {
		got := authorizationRequiredSummary(gap, tc.refusals, tc.atFinish, tc.delegated)
		for _, want := range append(tc.want,
			"The target was not tested, so an empty result here is not a clean result. Findings already saved are kept.",
			"To run this scan with an authorization, start it from New Scan",
			"POST /api/scan",
		) {
			if !strings.Contains(got, want) {
				t.Errorf("%s: the summary does not say %q:\n%s", tc.name, want, got)
			}
		}
	}
}

// The rule and the passive-reconnaissance floor. A full scan whose
// reconnaissance is passive-only is held to passive work while it does that
// first step, whatever its authorization, so what is refused then says nothing
// about the authorization and is not counted. Once the step is over the scan
// is an unauthorized specialist scan like any other, and the rule ends it.
func TestAuthorizationStopWaitsForThePassiveReconStep(t *testing.T) {
	sink := &enforce.MemorySink{}
	run := runScriptedScan(t, scriptedSpec{
		specialists: []string{"B"}, mode: "active", reconMode: "passive",
		enforcement: &enforce.Enforcement{ScanID: "scan-recon-unauthorized", Audit: sink},
		script: []scriptedCall{
			// The passive first step: three refusals by the floor.
			scriptShell("nmap -sT -Pn victim.invalid"),
			scriptRequest("https://victim.invalid/"),
			scriptShell("nmap -sT -Pn -p 443 victim.invalid"),
			// Passive evidence ends the step.
			{"web_search", map[string]string{"query": "victim.invalid public search results"}},
			{"web_search", map[string]string{"query": "victim.invalid certificate transparency"}},
			// Now the scan has no authorization to show: three more refusals end it.
			scriptShell("nmap -sT -Pn victim.invalid"),
			scriptRequest("https://victim.invalid/"),
			scriptShell("nmap -sT -Pn -p 443 victim.invalid"),
			scriptFinish("not reached"),
		},
	})
	if run.ended == nil || !run.ended.Aborted || run.ended.AbortReason != StopReasonAuthorizationRequired {
		t.Fatalf("the scan was not ended for want of an authorization: %+v\n%s", run.ended, strings.Join(run.results(), "\n---\n"))
	}
	if run.asked != 8 {
		t.Fatalf("model turns = %d, want 8: the three refusals of the passive step must not count\n%s", run.asked, strings.Join(run.results(), "\n---\n"))
	}
	if got := run.resultsContaining("no authorized engagement covers this scan"); got != AuthorizationRefusalLimit {
		t.Fatalf("refusals for want of an authorization = %d, want %d:\n%s", got, AuthorizationRefusalLimit, strings.Join(run.results(), "\n---\n"))
	}
	if got := run.agent.state.AuthorizationRefusals; got != AuthorizationRefusalLimit {
		t.Fatalf("refusals counted = %d, want %d", got, AuthorizationRefusalLimit)
	}
	if got := run.resultsContaining(enforce.PassiveReconLead); got != 3 {
		t.Fatalf("refusals by the passive-reconnaissance floor = %d, want 3:\n%s", got, strings.Join(run.results(), "\n---\n"))
	}
	for _, r := range sink.Records() {
		if r.Executed && r.Mode != "passive" {
			t.Fatalf("a call that reaches the target ran: %+v", r)
		}
	}
}
