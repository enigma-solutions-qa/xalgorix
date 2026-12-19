package agent

import (
	"github.com/xalgord/xalgorix/v4/internal/capability"
	"github.com/xalgord/xalgorix/v4/internal/capability/wire"
	"github.com/xalgord/xalgorix/v4/internal/specialist"
	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// registerSpecialistCapabilities surfaces the typed capability layer for any
// selected A–S discipline that has implemented capabilities (internal/capability).
// Pilot: Category B (Network).
//
// SHADOW MODE (default): capabilities are registered ALONGSIDE the existing
// tools — terminal_execute is NOT hidden — so a B engagement can run typed
// capabilities and the shell side by side for comparison before any hard cutover.
// The capability gate still enforces effect×mode×policy per call, and execution
// still flows through the guarded terminal path (ExecuteCommandForContext via
// wire.NewTerminalExecutor), so scope and process limits are unchanged.
//
// CUTOVER (opt-in, cfg.SpecialistHideShell / XALGORIX_SPECIALIST_HIDE_SHELL):
// once capabilities have been surfaced for the engagement, terminal_execute is
// withheld from the model's tool schema (reg.SetSchemaHidden) so the model's
// only reach into the target is the typed, gated capabilities. The shell stays
// registered and executable; only its schema visibility is removed. This is the
// per-design "shadow → hard-hide via config-flag" step and is only sensible for
// a discipline whose capabilities fully cover its work (B today).
//
// It is a no-op when no specialist is selected or none of the selected
// disciplines has implemented capabilities, so non-specialist scans (and
// specialists without a capability catalog yet) are byte-for-byte unchanged —
// and the hide never fires in those cases because no capability was registered.
// attendedHumanPresent reports whether the engagement may satisfy the
// attendance prerequisite of attended-only capabilities. It requires BOTH that
// the operator selected the attended execution mode AND that the scan was not
// started by a machine API token — an API caller cannot stand in for the
// present operator that attended mode exists to require.
func (a *Agent) attendedHumanPresent() bool {
	return !a.machineOrigin && a.specialistMode == string(specialist.ModeAttended)
}

// scanIsPassive reports whether the whole scan is floored at passive: a passive
// specialist mode, or a passive scan intensity ("Testing phases: Passive only")
// set by SetActivityPolicy.
func (a *Agent) scanIsPassive() bool {
	return a.specialistModeIsPassive() || a.scanIntensity == activityModePassive
}

// activityIsPassive reports whether the activity policy holds this agent to
// passive work right now: the whole scan is passive, or its reconnaissance is
// passive-only ("Recon phase: Passive only") and the agent is in the part of the
// run that selector governs. It is read at call time by the capability gate and
// by the shell and request gates.
func (a *Agent) activityIsPassive() bool {
	return a.scanIsPassive() || a.passiveReconNow()
}

// passiveFloorIsRecon reports whether the passive floor this agent is under
// comes from its reconnaissance being passive-only and not from the scan being
// passive. The floor is the same either way; this only words a refusal, so that
// a scan whose testing is active is not told it is a passive-only scan.
func (a *Agent) passiveFloorIsRecon() bool {
	return !a.scanIsPassive() && a.passiveReconNow()
}

func (a *Agent) registerSpecialistCapabilities(reg *tools.Registry) {
	if a == nil || reg == nil || len(a.specialists) == 0 {
		return
	}
	cat, err := specialist.Builtin()
	if err != nil || cat == nil {
		return
	}

	// Collect implemented capabilities for the selected disciplines, de-duplicated
	// by tool name (a multi-specialist engagement may list the same cap twice).
	var caps []*capability.Capability
	seen := make(map[string]bool)
	for _, id := range a.specialists {
		p, ok := cat.Lookup(id)
		if !ok {
			continue
		}
		for _, ref := range p.Capabilities {
			c, ok := capability.ByID(ref.ID)
			if !ok || seen[c.ToolName] {
				continue
			}
			seen[c.ToolName] = true
			caps = append(caps, c)
		}
	}
	if len(caps) == 0 {
		return
	}

	// Record the capability tool names surfaced for this engagement so the
	// completion gate can count capability calls as real testing (see
	// ScanState.CapabilityToolNames / hookWorkTracker). seen is exactly that set.
	a.capabilityToolNames = seen

	ec := capability.EngagementCtx{
		ContextID: a.scanCtx.ID,
		Policy: capability.NewEngagementPolicy(cat.EngagementPolicy.ReadOnlyHosts, cat.EngagementPolicy.LabSubstitutes).
			WithExploitation(cat.EngagementPolicy.ExploitationRules()),
		// Attended capabilities (e.g. network.capture) require an operator present; in an
		// autonomous scan that holds only when the operator explicitly selected the
		// attended execution mode. Otherwise the gate returns not_assessable.
		// A machine (API-token) origin can never satisfy attendance: an API caller
		// is not the present operator the attended mode exists to require, so the
		// attended claim is refused regardless of the selected mode (mirrors the
		// !sess.machineOrigin guard on the Bluetooth web path).
		HumanPresent: a.attendedHumanPresent(),
		// Bluetooth runs only in the dedicated Bluetooth scan, which reaches the
		// adapter through the wireless sidecar. This container has no adapter, so
		// say so instead of letting the tools fail here. Other hardware kinds keep
		// the "unknown, let the tool decide" behaviour of a nil hook.
		HardwarePresent: func(kind string) bool { return kind != "bluetooth" },
		// InScope stays unset: the legacy hook is a bare predicate whose nil value
		// SKIPS the check, which is how authorised scope used to be advisory here.
		// Scope and authorization are enforced by the Authority wired just below.
	}

	// Hard enforcement. The scan's authorization context (engagement + scope,
	// approval queue, audit sink) is wired into the gate so that anything that is
	// not purely passive is refused AT EXECUTION unless the scan runs under an
	// active, authorized engagement whose scope contains the target, and held
	// capabilities need an operator approval. With no enforcement supplied the
	// gate is fail-closed (deny-all for non-passive), never fail-open. Passive
	// capabilities are never asked: passive recon stays open with no engagement.
	enf := a.enforcementForScan()
	ec = enf.Apply(ec, a.specialistModeIsPassive())

	exec := a.capabilityExecutor
	if exec == nil {
		exec = wire.NewTerminalExecutor()
	}
	capability.RegisterProfile(reg, caps, ec, exec)

	// Cutover (opt-in): now that the engagement reaches the target through typed
	// capabilities, withhold terminal_execute from the model's schema. Merge with
	// any names another layer already hid so this only adds terminal_execute.
	if a.cfg != nil && a.cfg.SpecialistHideShell {
		hidden := reg.SchemaHiddenNames()
		already := false
		for _, n := range hidden {
			if n == "terminal_execute" {
				already = true
				break
			}
		}
		if !already {
			hidden = append(hidden, "terminal_execute")
		}
		reg.SetSchemaHidden(hidden)
		// Schema-hide alone does not stop a model that emits terminal_execute
		// anyway (schemaHidden is consulted only when rendering the tool schema,
		// never at execution). Arm the execution-time refusal so the shell is
		// genuinely unreachable for this engagement and the typed capabilities
		// are the only path to the target.
		a.shellCutover = true
	}
}
