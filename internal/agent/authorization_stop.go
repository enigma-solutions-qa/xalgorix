package agent

import (
	"fmt"
	"log"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/capability"
	"github.com/xalgord/xalgorix/v4/internal/engagement"
	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// Ending a scan that has no authorization.
//
// A specialist scan that is not passive reaches its target through typed
// capabilities, the shell and the request tools, and each of the three gates
// refuses such a call unless the scan runs under an operational engagement
// (authorized, active, with a scope). A scan started without one therefore
// reaches nothing. It also used not to end: the finish gate answered every
// finish with "run more tests before finishing", which sent the model back to
// calls that could only be refused, until the finish-rejection ceiling or
// another breaker stopped the scan.
//
// Whether a scan is in that position is a fact the engine holds before the
// model says anything (the engagement is attached once, when the scan starts),
// so the scan is ended by rule and not by the model's judgement:
//
//   - the call that brings the gates' refusals to AuthorizationRefusalLimit
//     ends it;
//   - a finish ends it at once. The finish gate is not consulted, because
//     nothing it asks for can be done.
//
// Either way the scan ends aborted, with StopReasonAuthorizationRequired and a
// summary that says what is missing and how to supply it.
//
// Nothing here opens a gate: no call runs that a gate, the cutover or a legacy
// guard refused. The rule applies only while authorizationGap reports a gap, so
// an authorized scan, a passive scan and a scan with no specialist are never
// counted and never ended by it.

// StopReasonAuthorizationRequired is the abort reason of a scan that was ended
// because it has no operational engagement. The scan record carries it as its
// stop reason.
const StopReasonAuthorizationRequired = "authorization_required"

// AuthorizationRefusalLimit is how many refusals by the gates a scan with no
// operational engagement collects before it is ended. Three lets a model try
// each way into the target once (a typed capability, the shell, a request) and
// read why it was refused. It is below CutoverShellRefusalKillThreshold, so an
// unauthorized scan under the cutover is ended for the reason that matters.
const AuthorizationRefusalLimit = 3

// batchExecGateRefusedKey is the key under which a batch_exec result reports
// how many of its sub-commands the shell gate refused. It is set only for a
// scan with no authorization.
const batchExecGateRefusedKey = "gate_refused"

// authorizationGap says why this agent's scan can reach no target at all: it is
// a specialist scan (or an agent of one), it is not passive, and it has no
// operational engagement. It returns "" for every other scan. It is read at
// call time, as the gates read it: the passive floor can be set after the agent
// is built.
func (a *Agent) authorizationGap() string {
	if a == nil || !a.shellGateArmed() || a.shellGatePassiveNow() {
		return ""
	}
	enf := a.enforcementForScan()
	eng := enf.Engagement
	switch {
	case eng == nil:
		return "it was started without one"
	case eng.Operational():
		return ""
	case eng.Status != engagement.StatusActive:
		return fmt.Sprintf("its engagement %s is %s, not active", eng.ID, eng.Status)
	case !eng.Authorization.Valid():
		return fmt.Sprintf("its engagement %s records no authorizer and authorization reference", eng.ID)
	default:
		return fmt.Sprintf("its engagement %s has no target in scope", eng.ID)
	}
}

// gateRefusedBlockedCall reports whether a call the guard chain blocked was
// refused by the shell gate or the request gate. The cutover refuses a shell
// call before the shell gate sees it: such a call counts when the shell gate
// refuses it as well, so a local command that only the cutover refuses is left
// to the cutover's own breaker.
func (a *Agent) gateRefusedBlockedCall(toolName string, toolArgs map[string]string, blockReason string) bool {
	switch {
	case strings.HasPrefix(blockReason, shellGateBlockPrefix),
		strings.HasPrefix(blockReason, requestGateBlockPrefix):
		return true
	case strings.HasPrefix(blockReason, shellCutoverBlockPrefix):
		blocked, _ := a.shouldBlockForShellReach(toolName, toolArgs)
		return blocked
	}
	return false
}

// gateRefusalsInBlockedCall is the number of gate refusals (0 or 1) a blocked
// call adds to the count of a scan with no authorization. It is 0, with no
// further work, for every other scan.
func (a *Agent) gateRefusalsInBlockedCall(toolName string, toolArgs map[string]string, blockReason string) int {
	if a.authorizationGap() == "" || !a.gateRefusedBlockedCall(toolName, toolArgs, blockReason) {
		return 0
	}
	return 1
}

// gateRefusalsInResult is the number of gate refusals the result of a call that
// ran stands for: one for a typed capability its gate refused, and one for each
// sub-command of a batch the shell gate refused. A typed capability is refused
// inside the call, not by the guard chain, so the result is the only place the
// run loop can see it.
func gateRefusalsInResult(toolName string, result tools.Result) int {
	if result.Metadata == nil {
		return 0
	}
	if toolName == "batch_exec" {
		n, _ := result.Metadata[batchExecGateRefusedKey].(int)
		return n
	}
	if _, typed := capability.ByToolName(toolName); !typed {
		return 0
	}
	if gate, _ := result.Metadata["gate"].(string); gate != "refuse" {
		return 0
	}
	if status, _ := result.Metadata["status"].(string); status != string(capability.StatusRefused) {
		return 0
	}
	return 1
}

// noteAuthorizationRefusals adds refusals to the count and reports whether it
// has reached AuthorizationRefusalLimit. The count is cumulative: an allowed
// call in between (a note, a local command, a passive lookup) does not reset
// it, because it does not change what the scan may reach.
func noteAuthorizationRefusals(state *ScanState, refusals int) bool {
	if state == nil || refusals <= 0 {
		return false
	}
	state.AuthorizationRefusals += refusals
	return state.AuthorizationRefusals >= AuthorizationRefusalLimit
}

// authorizationStopDue records the gate refusals of one call and reports
// whether the scan must end now. Nothing is recorded, and it reports false,
// for a scan that has an operational engagement, is passive, or has no
// specialist.
func (a *Agent) authorizationStopDue(refusals int) bool {
	if refusals <= 0 || a == nil || a.state == nil || a.authorizationGap() == "" {
		return false
	}
	return noteAuthorizationRefusals(a.state, refusals)
}

// authorizationRequiredSummary is the final summary of a scan (or, when
// delegated, of one agent of it) ended for want of an authorization. It is
// written for the person who started the scan: what is missing, what that
// meant for this run, and the two ways to supply it.
func authorizationRequiredSummary(gap string, refusals int, atFinish, delegated bool) string {
	var b strings.Builder
	if delegated {
		b.WriteString("Delegated agent stopped: the scan needs an authorization. ")
	} else {
		b.WriteString("Scan stopped: it needs an authorization. ")
	}
	b.WriteString("A specialist scan that is not passive may reach its target only under a recorded authorization with the target in scope, and ")
	b.WriteString(gap)
	b.WriteString(". ")
	switch {
	case atFinish && refusals == 0:
		b.WriteString("Its agent called finish, which was accepted at once because nothing more could be tested.")
	case atFinish:
		fmt.Fprintf(&b, "The scan's gates refused %s; its agent then called finish, which was accepted at once because nothing more could be tested.", callCount(refusals))
	default:
		fmt.Fprintf(&b, "The scan's gates refused %s, and every further call that reaches a target would have been refused as well, so it was ended.", callCount(refusals))
	}
	b.WriteString(" The target was not tested, so an empty result here is not a clean result. Findings already saved are kept.\n\n")
	b.WriteString("To run this scan with an authorization, start it from New Scan with the execution mode set to active, approval or attended and the Authorization card filled in (Authorized by, Authorization reference), ")
	b.WriteString(`or send "authorization": {"authorized_by": "...", "attestation": "..."} with the request to POST /api/scan. A passive scan needs no authorization.`)
	return b.String()
}

func callCount(n int) string {
	if n == 1 {
		return "1 of its calls"
	}
	return fmt.Sprintf("%d of its calls", n)
}

// stopForMissingAuthorization ends the scan (or, for a delegated agent, that
// agent alone) with the authorization-required result, in the shape of the
// other deterministic stops: an error event that says why, then a finished
// event marked aborted with the typed reason. It reports whether it did: false
// means the scan has no authorization gap and nothing was done.
func (a *Agent) stopForMissingAuthorization(atFinish bool, tokens int) bool {
	gap := a.authorizationGap()
	if gap == "" || a.state == nil {
		return false
	}
	detail := authorizationRequiredSummary(gap, a.state.AuthorizationRefusals, atFinish, a.state.DelegatedAgent)
	a.state.CompletionStatus = CompletionStatusIncomplete
	a.state.CompletionStopReason = StopReasonAuthorizationRequired
	a.emit(Event{Type: "error", Content: "⛔ AUTHORIZATION REQUIRED: " + detail, TotalTokens: tokens})
	scanID := ""
	if a.scanCtx != nil {
		scanID = a.scanCtx.ID
	}
	log.Printf("[authorization] stop scan=%s agent=%s refusals=%d at_finish=%v reason=%s",
		scanID, a.ID, a.state.AuthorizationRefusals, atFinish, StopReasonAuthorizationRequired)
	a.stopped.Store(true)
	if !a.state.DelegatedAgent {
		if a.cancel != nil {
			a.cancel()
		}
		if a.scanCtx != nil && a.scanCtx.Terminal != nil {
			a.scanCtx.Terminal.KillAll()
		}
	}
	a.emit(Event{Type: "finished", Content: detail, TotalTokens: tokens, Aborted: true, AbortReason: StopReasonAuthorizationRequired})
	return true
}
