package web

import (
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/specialist"
)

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

// resolveScanSpecialists decides the effective A–R specialist discipline ids for
// a scan and the effective execution mode:
//
//   - Explicit operator selection (manual / multi) wins and is validated against
//     the built-in catalog — unknown ids/slugs are dropped, the rest returned in
//     canonical catalog order.
//   - Otherwise the request text (instruction + target) is auto-classified.
//
// ids may be empty (no specialist layer — base prompt unchanged, preserving
// existing behaviour). mode is lower-cased and validated; invalid/empty -> "".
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
		return ids, effectiveMode
	}
	req := strings.TrimSpace(instruction + " " + target)
	if req == "" {
		return nil, effectiveMode
	}
	return cat.Classify(req), effectiveMode
}
