package agent

import "github.com/xalgord/xalgorix/v4/internal/tools/terminal"

// normalizeTerminalCommand applies the pre-dispatch rewrites a terminal_execute
// command receives before it runs: tool-flag fixups, the scan's request-rate
// policy, scan/attribution header injection, and the content-discovery runtime
// cap. It is the single source of truth for both the main dispatch loop and
// batch_exec, so a batched command is rate-limited and header-stamped exactly
// like a lone terminal_execute command. The returned note explains any rewrite.
func (a *Agent) normalizeTerminalCommand(command string) (normalized, note string) {
	contextID := ""
	if a.scanCtx != nil {
		contextID = a.scanCtx.ID
	}
	// Fix options the tool would reject first, so the rate policy then caps the
	// real flag (e.g. arjun --threads → -t).
	normalized, flagNote := terminal.NormalizeToolFlags(command)
	normalized, rateNote := terminal.NormalizeCommandForRequestRatePolicy(contextID, normalized)
	note = flagNote + rateNote
	normalized = terminal.InjectScanHeadersIntoCommand(normalized)
	normalized = terminal.CapDirbusterRuntime(normalized)
	return normalized, note
}

// shellCutoverBlockPrefix is the block-message prefix emitted when the free-form
// shell is refused because the specialist engagement runs under the capability
// cutover (ScanState.ShellDisabled). It is also how the dispatch loop attributes
// a block to the cutover for the persistent-block breaker — see
// noteCutoverShellRefusal.
const shellCutoverBlockPrefix = "⛔ CAPABILITY CUTOVER — SHELL DISABLED — "

// toolBlockGuard is one pre-execution block guard with the prefix used when it
// blocks a call.
type toolBlockGuard struct {
	prefix string
	check  func(toolName string, toolArgs map[string]string) (bool, string)
}

// activityPolicyBlockPrefix opens the refusal of a call the activity policy
// stopped (a passive scan, or reconnaissance that is passive-only).
const activityPolicyBlockPrefix = "⛔ ACTIVITY POLICY BLOCKED TOOL — "

// toolBlockGuards is the ordered list of block guards every tool call passes
// before it runs. The main dispatch loop and batch_exec both evaluate this one
// list, so a sub-command batch_exec runs cannot skip a guard the loop enforces
// (the drift that let an earlier batch design bypass scope and rate limits).
func (a *Agent) toolBlockGuards() []toolBlockGuard {
	return []toolBlockGuard{
		{shellCutoverBlockPrefix, a.shouldBlockForShellCutover},
		{shellGateBlockPrefix, a.shouldBlockForShellReach},
		{requestGateBlockPrefix, a.shouldBlockForRequestReach},
		{activityPolicyBlockPrefix, a.shouldBlockForActivityPolicy},
		{"⛔ PHASE RESTRICTION BLOCKED TOOL — ", a.shouldBlockForPhaseRestriction},
		{"⛔ AUTH PREREQUISITE GUARD BLOCKED TOOL — ", a.shouldBlockForMissingAuthPrerequisites},
		{"⛔ OUT-OF-SCOPE TARGET BLOCKED — ", a.shouldBlockForOutOfScope},
		{"⛔ OUTSIDE SCAN BOUNDARY — ", a.shouldBlockForTargetScope},
		// Last on purpose: the effect hold asks an operator, so it only judges
		// a call every guard above released (effect_hold.go).
		{effectHoldBlockPrefix, a.shouldBlockForEffectHold},
	}
}

// firstToolBlockReason returns the block message (guard prefix + reason) from the
// first guard that refuses (name, args), and whether any guard blocked. It writes
// nothing to the audit trail and asks for no approval: guardToolCall does both,
// once the whole chain has decided. Its one side effect is the activity
// policy's count of the passive lookups an agent makes in its passive first
// step (recordPassiveReconLookup). A caller that wants the
// consecutive-blocked-call streak updated (the main dispatch loop does this once
// per tool call) appends noteBlockedToolCall itself. batch_exec checks many
// sub-commands in one tool call, so it must NOT bump that per-call streak counter
// per sub-command.
func (a *Agent) firstToolBlockReason(toolName string, toolArgs map[string]string) (string, bool) {
	for _, g := range a.toolBlockGuards() {
		if blocked, reason := g.check(toolName, toolArgs); blocked {
			return g.prefix + reason, true
		}
	}
	return "", false
}
