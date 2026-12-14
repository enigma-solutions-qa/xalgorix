package agent

// discipline_methodology.go wires the per-discipline methodology registry
// (internal/methodology) into the agent for a single non-web specialist
// engagement. It is the "evolve in place" C-pilot seam: when exactly one
// non-web discipline (e.g. C = Wi-Fi/Bluetooth) is selected, the agent teaches
// THAT discipline's phases instead of the canonical web 22-phase checklist,
// and plan-task phase ids are validated against that discipline's block.
//
// Every entry point here is GUARDED: a web engagement, a no-specialist build,
// a multi-discipline selection, or a discovery/delegated child resolves to the
// web methodology and the historical behaviour is byte-for-byte unchanged. The
// phase gate itself keys on a.allowedPhases (the scan's selected phase ids),
// which the methodology package's widened ValidPhase/Allows already accept for
// discipline blocks — so this file only owns the prompt body and phase clamp.

import (
	"fmt"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/methodology"
)

// singleDisciplineMethodology returns the discipline methodology for an
// engagement that selected EXACTLY ONE non-web specialist discipline, and
// false otherwise. Discovery and delegated children always resolve false: they
// run bounded lanes whose prompt is replaced elsewhere.
func (a *Agent) singleDisciplineMethodology() (methodology.Methodology, bool) {
	if a == nil || a.discoveryMode || a.delegatedAgentID != "" {
		return methodology.Methodology{}, false
	}
	if len(a.specialists) != 1 {
		return methodology.Methodology{}, false
	}
	id := strings.ToUpper(strings.TrimSpace(a.specialists[0]))
	if id == "" || id == "A" { // A reuses the web methodology — no override
		return methodology.Methodology{}, false
	}
	m, ok := methodology.Methodologies[id]
	if !ok || len(m.Phases) == 0 {
		return methodology.Methodology{}, false
	}
	return m, true
}

// disciplineChecklist renders the assessment-methodology body for a single
// discipline engagement: the discipline's ordered phases with their canonical
// ids, plus the disposition contract. It replaces the web 22-phase checklist in
// the system prompt, so a wireless scan is taught wireless phases, not web ones.
func disciplineChecklist(m methodology.Methodology) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s — Assessment Methodology\n\n", m.Name)
	fmt.Fprintf(&b, "Run this engagement as a %s assessment. Work the applicable phases below — this discipline's methodology, NOT the generic web-application checklist. Phase numbers are taxonomy, not a required order: schedule work from observed applicability, and a later phase may run before an earlier one.\n\n", m.Name)
	b.WriteString("For EVERY phase reach an explicit, evidence-backed disposition before the engagement can finish: a concrete finding, or a typed disposition (not_applicable / blocked / not_assessable) with the surface fact that justifies it. When a phase needs hardware, credentials, or an environment you do not have, mark it not_assessable with the reason — never fabricate, assume, or fake a result.\n\n")
	b.WriteString("## Phases\n\n")
	for _, p := range m.Phases {
		fmt.Fprintf(&b, "- Phase %d — %s: %s\n", p.ID, p.Name, p.Description)
	}
	b.WriteString("\nUse build_plan to lay out tasks mapped to these phase numbers, update_plan to record progress and typed dispositions, and report_vulnerability for each proven issue. Close with the Final Report phase: findings, per-phase dispositions, and honest completion.\n")
	return b.String()
}

// clampTaskPhase normalises an LLM-supplied plan-task phase id to the valid
// range for the current engagement. For a single-discipline engagement the
// discipline's contiguous phase block is the valid range; otherwise the web
// 1-22 clamp applies unchanged.
func (a *Agent) clampTaskPhase(p int) int {
	if dm, ok := a.singleDisciplineMethodology(); ok {
		first := dm.Phases[0].ID
		last := dm.Phases[len(dm.Phases)-1].ID
		if p < first {
			return first
		}
		if p > last {
			return last
		}
		return p
	}
	return clampPhase(p)
}
