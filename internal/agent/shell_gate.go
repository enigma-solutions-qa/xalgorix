package agent

import (
	"sort"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/enforce"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
	"github.com/xalgord/xalgorix/v4/internal/shellgate"
)

// The shell reach gate.
//
// A specialist scan that is not passive reaches its target through typed
// capabilities, and the capability gate refuses each one unless the scan runs
// under an authorized, active engagement whose scope contains the target. The
// free-form shell (terminal_execute, batch_exec, python_action) is the other way
// to reach a target, and the legacy guards on it are heuristics: a model refused
// net_port_scan could run nmap. This gate holds the shell to the same
// authorization (see enforce.JudgeShell) and writes the same audit trail.
//
// It is armed by default for every specialist scan, and is inherited by the
// agents the scan delegates to and by the verifier. A scan with no specialist
// selected has no authorization context and is not held to one.
//
// A passive scan is held to the passive floor by this gate, whether or not a
// specialist is selected: only local file processing and the fixed passive
// lookups run, with or without an engagement. The gate used to step aside for a
// passive scan and leave it to the older activity policy, which matches tool
// names and the target's host name in the call's text: a command that used
// neither (the target's address, an interpreter one-liner, /dev/tcp) went
// through, and the verifier, which never consulted that policy, re-tested
// findings against the target. The older policy still runs after the gate.
//
// It runs after the capability cutover guard (which, when the operator opts in,
// refuses the shell outright) and before every legacy guard, so it composes with
// all of them and widens none: a command must pass the gate AND each legacy guard.

// shellGateBlockPrefix is the block-message prefix of the shell reach gate.
const shellGateBlockPrefix = "⛔ SHELL GATE — "

// shellGateNote is appended to every refusal: the policy is deterministic, so the
// model gains nothing by rephrasing.
const shellGateNote = "\nThis is a fixed policy applied to the command's text, not a judgement: rephrasing the command, running it through another shell or interpreter, or moving it into a script does not change it. " +
	"Use the typed capability for this discipline where one exists, process what you already have locally, or record what could not be tested."

// shellGateArmed reports whether this agent's shell is under the gate: a
// specialist scan, or an agent a specialist scan delegated to.
func (a *Agent) shellGateArmed() bool {
	return a != nil && (len(a.specialists) > 0 || a.shellGateBase != nil)
}

// shellGatePassiveNow reports whether this agent is held to the passive floor
// now, whether by its own activity policy (a passive scan, or reconnaissance that
// is passive-only while it governs) or by the scan it was delegated by.
func (a *Agent) shellGatePassiveNow() bool {
	if a.activityIsPassive() {
		return true
	}
	return a.shellGatePassive != nil && a.shellGatePassive()
}

// passiveFloorForDelegates is the part of this agent's passive floor an agent it
// delegates to inherits: a passive scan, and reconnaissance that is passive-only
// for the whole run. The passive reconnaissance a full scan does first is each
// agent's own step: a delegated agent is given the activity policy, starts in
// that step itself and counts its own lookups, exactly as the activity policy
// has always had it, so that part is not handed down.
func (a *Agent) passiveFloorForDelegates() bool {
	if a.scanIsPassive() || a.passiveReconWholeRun() {
		return true
	}
	return a.shellGatePassive != nil && a.shellGatePassive()
}

// passiveReconHint is added to a gate's refusal while an agent of a full scan is
// still in the passive reconnaissance it does first. Unlike a passive scan this
// one moves on, and the model should know what moves it.
const passiveReconHint = "\nOnly the reconnaissance of this scan is passive-only: this floor lifts once this agent has collected passive evidence (web_search, the passive lookups, files already collected)."

// passiveReconHintFor returns that hint for a refusal the passive floor made
// during that step, and nothing for any other refusal.
func (a *Agent) passiveReconHintFor(reason string) string {
	if strings.HasPrefix(reason, enforce.PassiveReconLead) && a.passiveReconGuardNow() && !a.passiveReconWholeRun() {
		return passiveReconHint
	}
	return ""
}

// shellGateOn reports whether the shell and request gates judge this agent's
// calls now: a specialist scan (or an agent one delegated to), which is held to
// its authorization, or any scan that is floored at passive, which is held to
// the passive floor and needs no authorization context for that.
func (a *Agent) shellGateOn() bool {
	return a != nil && (a.shellGateArmed() || a.shellGatePassiveNow())
}

// enforcementForScan returns this agent's copy of the scan's authorization
// context, for the typed capability gate and the shell gate alike. It is a copy
// because the per-agent seams set below must not leak into a shared instance. With
// no enforcement attached it is the zero value, which is fail-closed.
func (a *Agent) enforcementForScan() enforce.Enforcement {
	enf := enforce.Enforcement{}
	switch {
	case a.enforcement != nil:
		enf = *a.enforcement
	case a.shellGateBase != nil:
		enf = *a.shellGateBase
	}
	if enf.ScanID == "" && a.scanCtx != nil {
		enf.ScanID = a.scanCtx.ID
	}
	if enf.LocalGuard == nil {
		guard := a.localGuard
		enf.LocalGuard = func(target string) bool { return scopeguard.IsLocalOrListener(guard, target) }
	}
	// The activity policy (scan intensity) is applied AFTER capabilities are
	// registered, so read it at call time rather than capturing it here.
	enf.Passive = a.activityIsPassive
	enf.PassiveRecon = a.passiveFloorIsRecon
	if enf.HumanPresent == nil {
		enf.HumanPresent = a.attendedHumanPresent
	}
	return enf
}

// shellGateHumanNow reports whether an operator attends the scan: this agent's
// own selection, or that of the scan it was delegated by.
func (a *Agent) shellGateHumanNow() bool {
	if a.attendedHumanPresent() {
		return true
	}
	return a.shellGateHuman != nil && a.shellGateHuman()
}

// shellGateEnforcement is the enforcement the shell gate judges with: the scan's
// own, plus the passive floor and the operator attendance of the scan this agent
// was delegated by.
func (a *Agent) shellGateEnforcement() *enforce.Enforcement {
	enf := a.enforcementForScan()
	if inherited := a.shellGatePassive; inherited != nil {
		own := enf.Passive
		enf.Passive = func() bool { return own() || inherited() }
	}
	if inherited := a.shellGateHuman; inherited != nil {
		own := enf.HumanPresent
		enf.HumanPresent = func() bool { return (own != nil && own()) || inherited() }
	}
	return &enf
}

// inheritShellGate arms a delegated agent with this agent's gate. The child shares
// the parent's engagement and audit sink and reads the parent's passive floor live.
//
// A parent with no specialist arms nothing. Its child is under the gates only
// while the scan is passive, which it reads from the activity policy it is given
// and, live, from the parent; it is handed the scan's audit trail so that what
// the passive floor refuses it is recorded as well. Neither an Enforcement nor
// the passive seam arms an agent.
func (a *Agent) inheritShellGate(sub *Agent) {
	if sub == nil {
		return
	}
	if !a.shellGateArmed() {
		if sub.enforcement == nil {
			sub.enforcement = a.enforcement
		}
		sub.shellGatePassive = a.passiveFloorForDelegates
		return
	}
	base := a.enforcement
	if base == nil {
		base = a.shellGateBase
	}
	if base == nil {
		base = &enforce.Enforcement{} // armed with nothing attached: fail closed for the child too
	}
	sub.shellGateBase = base
	sub.shellGatePassive = a.passiveFloorForDelegates
	sub.shellGateHuman = a.shellGateHumanNow
}

type shellJudgment struct {
	tool    string
	text    string
	verdict enforce.ShellVerdict
}

// shellTexts returns the text(s) a shell-like tool call will run: the parameter
// the tool takes, and the raw text the registry maps onto it when it is absent.
func shellTexts(args map[string]string, keys ...string) []string {
	var out []string
	seen := map[string]bool{}
	for _, k := range append(keys, "_raw") {
		if t := args[k]; strings.TrimSpace(t) != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

// judgeShellCall judges every text the call would run. It returns nothing for a
// tool that is not a shell, or when the gate does not apply (a scan with no
// specialist that is not passive). It has no side effects.
func (a *Agent) judgeShellCall(toolName string, toolArgs map[string]string) []shellJudgment {
	if !a.shellGateOn() {
		return nil
	}
	tool := strings.ToLower(strings.TrimSpace(toolName))
	var texts []string
	var read func(string) shellgate.Result
	switch tool {
	case "terminal_execute":
		texts, read = shellTexts(toolArgs, "command"), shellgate.Analyze
	case "python_action":
		texts, read = shellTexts(toolArgs, "code", "script"), shellgate.AnalyzePython
	default:
		// batch_exec's sub-commands are judged one by one, as terminal_execute.
		return nil
	}
	enf := a.shellGateEnforcement()
	out := make([]shellJudgment, 0, len(texts))
	for _, t := range texts {
		out = append(out, shellJudgment{tool: tool, text: t, verdict: enf.JudgeShell(tool, read(t))})
	}
	return out
}

// shouldBlockForShellReach is the guard in the tool-block chain.
func (a *Agent) shouldBlockForShellReach(toolName string, toolArgs map[string]string) (bool, string) {
	for _, j := range a.judgeShellCall(toolName, toolArgs) {
		if !j.verdict.Allowed {
			return true, j.verdict.Reason + a.passiveReconHintFor(j.verdict.Reason) + shellGateNote
		}
	}
	return false, ""
}

// auditShellVerdicts writes the gate's verdicts on one call to the audit trail:
// the refusals (refused=true) or the releases (refused=false).
func (a *Agent) auditShellVerdicts(toolName string, toolArgs map[string]string, refused bool) {
	js := a.judgeShellCall(toolName, toolArgs)
	if len(js) == 0 {
		return
	}
	enf := a.shellGateEnforcement()
	contextID := ""
	if a.scanCtx != nil {
		contextID = a.scanCtx.ID
	}
	label, approvals := a.releasedEffect(toolName, toolArgs)
	for _, j := range js {
		if j.verdict.Allowed == refused {
			continue
		}
		j.verdict.Effect, j.verdict.Approval = label, approvals
		enf.AuditShell(j.tool, j.text, contextID, j.verdict)
	}
}

// auditShellCutoverRefusal records a shell call the capability cutover refused.
// The cutover guard runs before the shell gate, so the gate never judges such a
// call and would leave no trace of it, yet under the cutover that refusal is
// the one every shell attempt gets. The record is the gate's own kind
// (shell.exec or shell.python, refused, not executed). The gate's analyzer reads
// the command only to name its destination in the record: the verdict is the
// cutover's, whatever the analyzer would have said. A passive scan's refusals
// are recorded like any other, as the gate's own are.
func (a *Agent) auditShellCutoverRefusal(toolName string, toolArgs map[string]string, why string) {
	if !a.shellGateOn() {
		return
	}
	tool := strings.ToLower(strings.TrimSpace(toolName))
	var texts []string
	var read func(string) shellgate.Result
	switch tool {
	case "terminal_execute":
		texts, read = shellTexts(toolArgs, "command"), shellgate.Analyze
	case "batch_exec":
		// Refused as a whole, before its sub-commands are split out: one
		// record that carries the batch as it was written.
		texts = shellTexts(toolArgs, "commands")
	case "python_action":
		texts, read = shellTexts(toolArgs, "code", "script"), shellgate.AnalyzePython
	default:
		return
	}
	enf := a.shellGateEnforcement()
	contextID := ""
	if a.scanCtx != nil {
		contextID = a.scanCtx.ID
	}
	for _, t := range texts {
		var v enforce.ShellVerdict
		if read != nil {
			v = enf.JudgeShell(tool, read(t))
		}
		v.Allowed, v.Audited, v.Reason = false, true, why
		enf.AuditShell(tool, t, contextID, v)
	}
}

// guardToolCall is the tool-block chain plus the audit of the shell and request
// gates' refusals and the effect hold's approval request: the single entry point
// the dispatch loop and batch_exec use. A
// refusal is final, so it is recorded here. A call another guard refused is not
// recorded (the gate did not judge it to the end, and that guard's own refusal is
// what the model sees), with one exception: the capability cutover's refusal of
// a shell call, which stands in for the gate's whenever the cutover is on.
func (a *Agent) guardToolCall(toolName string, toolArgs map[string]string) (string, bool) {
	reason, blocked := a.firstToolBlockReason(toolName, toolArgs)
	switch {
	case blocked && strings.HasPrefix(reason, shellCutoverBlockPrefix):
		a.auditShellCutoverRefusal(toolName, toolArgs, strings.TrimPrefix(reason, shellCutoverBlockPrefix))
	case blocked && strings.HasPrefix(reason, shellGateBlockPrefix):
		a.auditShellVerdicts(toolName, toolArgs, true)
	case blocked && strings.HasPrefix(reason, requestGateBlockPrefix):
		a.auditRequestVerdict(toolName, toolArgs, true)
	case blocked && strings.HasPrefix(reason, activityPolicyBlockPrefix):
		a.auditActivityPolicyRefusal(toolName, toolArgs, strings.TrimPrefix(reason, activityPolicyBlockPrefix))
	case blocked && strings.HasPrefix(reason, effectHoldBlockPrefix):
		// The hold asks an operator and is recorded here; the message then
		// carries the approval ids (effect_hold.go).
		if msg := a.applyHolds(toolName, toolArgs); msg != "" {
			reason = msg
		}
	}
	return reason, blocked
}

// auditActivityPolicyRefusal writes the audit record of a call the activity
// policy refused. The gates come before that policy in the chain and record
// what they refuse; this is the call both of them released and the policy then
// stopped: a lookup the gates read as passive that the policy does not (whois
// of the scan's own target), or a typed capability aimed at that target. Such a
// refusal used to leave no record.
//
// A shell command or a request is recorded as the gates record one, with the
// policy's reason; any other tool gets a record of its own kind.
func (a *Agent) auditActivityPolicyRefusal(toolName string, toolArgs map[string]string, why string) {
	enf := a.shellGateEnforcement()
	contextID := a.requestContextID()
	tool := strings.ToLower(strings.TrimSpace(toolName))
	if js := a.judgeShellCall(tool, toolArgs); len(js) > 0 {
		for _, j := range js {
			v := j.verdict
			v.Allowed, v.Audited, v.Reason = false, true, why
			enf.AuditShell(j.tool, j.text, contextID, v)
		}
		return
	}
	if j := a.judgeRequestCall(toolName, toolArgs); j != nil {
		v := j.verdict
		v.Allowed, v.Reason = false, why
		enf.AuditRequest(j.read.call, j.read.summary, contextID, v)
		return
	}
	enf.AuditPolicyRefusal(tool, toolArgsSummary(toolArgs), contextID, why)
}

// toolArgsSummary is a call's arguments as one line for an audit record:
// key=value pairs in a fixed order, cut to a readable length.
func toolArgsSummary(toolArgs map[string]string) string {
	keys := make([]string, 0, len(toolArgs))
	for k := range toolArgs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(k + "=" + strings.TrimSpace(toolArgs[k]))
	}
	const max = 600
	if s := b.String(); len(s) > max {
		return s[:max] + " …"
	}
	return b.String()
}

// releaseShellCall records that the gate released a call that every guard let
// through. It is called at the point of execution, not at the guard: a call a
// later hook skips or a deadline stops must not be recorded as run. Local
// commands are not recorded.
func (a *Agent) releaseShellCall(toolName string, toolArgs map[string]string) {
	a.auditShellVerdicts(toolName, toolArgs, false)
	// The request gate's release, on the same terms (request_gate.go). A
	// verify/probe tool is audited request by request where it sends them.
	a.auditRequestVerdict(toolName, toolArgs, false)
	a.noteRequestTool(toolName)
}

// guardShellOnly applies the shell gate to a call that does not pass through the
// whole chain, such as a verifier re-test. A refusal is audited here.
func (a *Agent) guardShellOnly(toolName string, toolArgs map[string]string) (string, bool) {
	blocked, why := a.shouldBlockForShellReach(toolName, toolArgs)
	if !blocked {
		return "", false
	}
	a.auditShellVerdicts(toolName, toolArgs, true)
	return shellGateBlockPrefix + why, true
}
