package web

import (
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/methodology"
	"github.com/xalgord/xalgorix/v4/internal/specialist"
)

// disciplineMethodologyPhases returns the phase-id selection a scan should carry
// when the operator selected EXACTLY ONE non-web specialist discipline and left
// the phase selection at the web default (empty, or a subset of the web 1-22
// phases), and false otherwise. A wireless scan then plans, gates, progresses
// and displays in its own phases instead of the web 1-22 default. A selection
// already pinned to a discipline block is the operator's and is kept.
func disciplineMethodologyPhases(specialists []string, requested []int) ([]int, bool) {
	if len(specialists) != 1 {
		return nil, false
	}
	id := strings.ToUpper(strings.TrimSpace(specialists[0]))
	if id == "" || id == "A" {
		return nil, false
	}
	if _, ok := methodology.Methodologies[id]; !ok {
		return nil, false
	}
	for _, p := range requested {
		if p < 1 || p > methodology.PhaseCount {
			return nil, false
		}
	}
	return methodology.PhaseIDsFor([]string{id}), true
}

// specialistExecutionModes are the execution modes an operator may select for a
// specialist. Only "passive" is currently a backend floor (agent.WithSpecialists
// forces passive scan intensity); the others are surfaced in the agent prompt.
// Unknown or empty values normalize to "" (each profile's own default applies).
var specialistExecutionModes = map[string]bool{
	"passive":  true,
	"active":   true,
	"approval": true,
	"attended": true,
}

// resolveScanSpecialists decides the effective A–S specialist discipline ids for
// a scan and the effective execution mode:
//
//   - Explicit operator selection (manual / multi) wins and is validated against
//     the built-in catalog — unknown ids/slugs are dropped, the rest returned in
//     canonical catalog order.
//   - Otherwise the request text (instruction + target) is auto-classified. A
//     selection in which no key is known is no selection: it is classified the
//     same way, and never taken as "this scan has no discipline".
//
// ids may be empty when the text selects nothing. A scan the server launches
// does not run that way: see sessionDisciplines. mode is lower-cased and
// validated; invalid/empty -> "".
func resolveScanSpecialists(manual []string, mode, instruction, target string) (ids []string, effectiveMode string) {
	effectiveMode = strings.ToLower(strings.TrimSpace(mode))
	if !specialistExecutionModes[effectiveMode] {
		effectiveMode = ""
	}
	cat, err := specialist.Builtin()
	if err != nil || cat == nil {
		return nil, effectiveMode
	}
	if len(manual) > 0 {
		profiles, _ := cat.Resolve(manual) // unknown keys dropped; validated ids only
		ids = make([]string, 0, len(profiles))
		for _, p := range profiles {
			ids = append(ids, p.ID)
		}
		if len(ids) > 0 {
			return ids, effectiveMode
		}
		// Every key was unknown. Dropping them all must not leave the scan with
		// no discipline: only a discipline arms a scan's authorization checks,
		// so a list of unknown keys would be a launch parameter that switches
		// them off.
	}
	req := strings.TrimSpace(instruction + " " + target)
	if req == "" {
		return nil, effectiveMode
	}
	return cat.Classify(req), effectiveMode
}

// fallbackDiscipline is the discipline a server-launched scan carries when
// neither the operator's selection nor the text of the request selects one: the
// web application discipline, the one every instruction the server builds for a
// URL or host target selects anyway.
const fallbackDiscipline = "A"

// sessionDisciplines is resolveScanSpecialists for a scan the server launches
// (the dashboard, the API, a schedule, a queued or resumed scan). It never
// returns none.
//
// A scan's authorization checks are armed by its disciplines: one that carries
// none is held to the passive floor only, and may reach its target with the
// shell and the request tools without an authorized engagement. Every
// instruction the server builds today selects at least one
// (TestEveryLaunchPathAssignsDisciplines), but that is a property of their
// wording and of the classifier's keyword list. This makes it a property of the
// launch: whatever the text or the selection, the scan is held to an
// authorization.
func sessionDisciplines(manual []string, mode, instruction, target string) (ids []string, effectiveMode string) {
	ids, effectiveMode = resolveScanSpecialists(manual, mode, instruction, target)
	if len(ids) == 0 {
		ids = []string{fallbackDiscipline}
	}
	return ids, effectiveMode
}
