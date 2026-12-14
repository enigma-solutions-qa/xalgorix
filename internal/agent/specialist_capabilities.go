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
// SHADOW MODE: capabilities are registered ALONGSIDE the existing tools —
// terminal_execute is NOT hidden — so a B engagement can run typed capabilities
// and the shell side by side for comparison before any hard cutover. The
// capability gate still enforces effect×mode×policy per call, and execution still
// flows through the guarded terminal path (ExecuteCommandForContext via
// wire.NewTerminalExecutor), so scope and process limits are unchanged.
//
// It is a no-op when no specialist is selected or none of the selected
// disciplines has implemented capabilities, so non-specialist scans (and
// specialists without a capability catalog yet) are byte-for-byte unchanged.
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

	ec := capability.EngagementCtx{
		ContextID: a.scanCtx.ID,
		Policy: capability.NewEngagementPolicy(cat.EngagementPolicy.ReadOnlyHosts, cat.EngagementPolicy.LabSubstitutes).
			WithExploitation(cat.EngagementPolicy.ExploitationRules()),
		// Attended capabilities (e.g. network.capture) require an operator present; in an
		// autonomous scan that holds only when the operator explicitly selected the
		// attended execution mode. Otherwise the gate returns not_assessable.
		HumanPresent: a.specialistMode == string(specialist.ModeAttended),
		// InScope is left unset deliberately: authorised scope is enforced
		// downstream by the guarded terminal path and the dial guard (exactly as
		// for terminal_execute today). The agent's IsLocalOrListener predicate is a
		// local/SSRF check, not an authorised-scope check, so wiring it here would
		// wrongly refuse legitimate remote targets.
	}

	capability.RegisterProfile(reg, caps, ec, wire.NewTerminalExecutor())
}
