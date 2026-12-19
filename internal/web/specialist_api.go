package web

import (
	"net/http"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/capability"
	"github.com/xalgord/xalgorix/v4/internal/specialist"
)

// specialist_api.go serves the embedded A–S specialist-profile catalog to the
// dashboard. Both handlers are READ-ONLY and consume the existing
// internal/specialist machinery (Builtin/Classify) unchanged — they add no new
// backend behaviour, only a JSON view of what scan creation already uses via
// resolveScanSpecialists. Stable snake_case json keys give the web client a
// contract independent of the internal YAML struct.

// specialistProfileDTO is the JSON shape served for one A–S discipline.
type specialistProfileDTO struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
	// Status is the maturity tier: strong | working | thin. "thin" (formerly
	// "gap") means shallow depth, NOT absent — the discipline is present.
	Status string `json:"status"`
	// CapsWired is true when a typed capability (internal/capability) is
	// registered for this discipline, derived from the capability registry so it
	// cannot drift from the catalog. Distinct from Status: a "thin" discipline
	// (K/Q/R) still has caps wired; only O (AI/LLM) is caps_wired=false today.
	CapsWired bool `json:"caps_wired"`
	// CapsNote explains a caps_wired=false so "typed caps: no" never reads as
	// "broken/empty": either the caps are reached via the discipline's engagement
	// (e.g. S / Red Team), or none is implemented yet. Empty when CapsWired.
	CapsNote              string   `json:"caps_note,omitempty"`
	DefaultMode           string   `json:"default_mode"`
	Role                  string   `json:"role"`
	Objectives            []string `json:"objectives"`
	SkillCategories       []string `json:"skill_categories"`
	KeySkills             []string `json:"key_skills"`
	RelevantTools         []string `json:"relevant_tools"`
	ExecutionModes        []string `json:"execution_modes"`
	MandatoryRestrictions string   `json:"mandatory_restrictions"`
	LocalTestTarget       string   `json:"local_test_target"`
	TargetHint            string   `json:"target_hint,omitempty"`
	Gaps                  string   `json:"gaps"`
	NewSkillsNeeded       []string `json:"new_skills_needed"`
}

// executionModeDTO describes one operator-selectable execution mode. Enforced is
// true only for the mode the backend guarantees on EVERY tool path (the passive
// floor). Active, approval and attended are enforced by three gates on a
// specialist scan: typed capabilities (internal/capability), shell commands
// (internal/shellgate) and the request tools and browser
// (internal/agent/request_gate.go) each need an active, authorized engagement
// whose scope contains the target (internal/enforce, scan_engagement.go), and
// typed capabilities that change the target also need an operator's approval or
// presence. Enforced stays false for those modes all the same: the shell and
// request gates read text rather than sandbox the process, they hold no
// intrusive command or state-changing request for approval, and a scan with no
// specialist is under none of them. The UI says exactly that instead of
// claiming more than holds.
type executionModeDTO struct {
	ID       string `json:"id"`
	Enforced bool   `json:"enforced"`
}

// specialistCatalogDTO is the envelope for GET /api/specialists.
type specialistCatalogDTO struct {
	Version        string                  `json:"version"`
	Updated        string                  `json:"updated"`
	ExecutionModes []executionModeDTO      `json:"execution_modes"`
	Profiles       []specialistProfileDTO  `json:"profiles"`
}

// collapseWS turns a YAML folded multi-line string into one tidy line.
func collapseWS(s string) string { return strings.Join(strings.Fields(s), " ") }

// specialistExecutionModeList returns the selectable execution modes in canonical
// order, flagging which are backend-enforced. Derived from the same map the scan
// resolver validates against (specialist_select.go), so UI and backend cannot drift.
func specialistExecutionModeList() []executionModeDTO {
	order := []string{"passive", "active", "approval", "attended"}
	out := make([]executionModeDTO, 0, len(order))
	for _, m := range order {
		if specialistExecutionModes[m] {
			out = append(out, executionModeDTO{ID: m, Enforced: m == "passive"})
		}
	}
	return out
}

// specialistCapsNote explains why a discipline shows caps_wired=false: either its
// typed caps are hosted on its engagement rather than its profile (e.g. S / Red
// Team — an emulate engagement whose rt_inventory/rt_c2 live under the redteam
// policy discipline, see internal/capability/redteam.go), or none is implemented
// yet. Honest so "typed caps: no" never reads as "the discipline is broken/empty".
func specialistCapsNote(id string) string {
	for _, c := range capability.All() {
		if c.Category == id {
			return "typed caps exist for this discipline but are reached via its engagement, not surfaced on the profile"
		}
	}
	return "no typed capability implemented yet"
}

func buildSpecialistCatalogDTO(cat *specialist.Catalog) specialistCatalogDTO {
	out := specialistCatalogDTO{
		Version:        cat.Version,
		Updated:        cat.Updated,
		ExecutionModes: specialistExecutionModeList(),
		Profiles:       make([]specialistProfileDTO, 0, len(cat.Profiles)),
	}
	for i := range cat.Profiles {
		p := cat.Profiles[i]
		// caps_wired: does this discipline surface at least one capability that is
		// actually implemented in the registry? Same resolution the agent uses
		// (registerSpecialistCapabilities), so the flag and the live tool-reach agree.
		capsWired := false
		for _, ref := range p.Capabilities {
			if _, ok := capability.ByID(ref.ID); ok {
				capsWired = true
				break
			}
		}
		capsNote := ""
		if !capsWired {
			capsNote = specialistCapsNote(p.ID)
		}
		out.Profiles = append(out.Profiles, specialistProfileDTO{
			ID:                    p.ID,
			Name:                  p.Name,
			Slug:                  p.Slug,
			Status:                p.Status,
			CapsWired:             capsWired,
			CapsNote:              capsNote,
			DefaultMode:           p.DefaultMode,
			Role:                  collapseWS(p.Role),
			Objectives:            p.Objectives,
			SkillCategories:       p.ExistingSkillCategories,
			KeySkills:             p.KeyExistingSkills,
			RelevantTools:         p.RelevantTools,
			ExecutionModes:        p.ExecutionModes,
			MandatoryRestrictions: collapseWS(p.MandatoryRestrictions),
			LocalTestTarget:       p.LocalTestTarget,
			TargetHint:            p.TargetHint,
			Gaps:                  p.Gaps,
			NewSkillsNeeded:       p.NewSkillsNeeded,
		})
	}
	return out
}

// handleListSpecialists serves the built-in A–S catalog (GET /api/specialists).
func (s *Server) handleListSpecialists(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	cat, err := specialist.Builtin()
	if err != nil || cat == nil {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]string{"error": "specialist catalog not initialized"})
		return
	}
	writeJSONStatus(w, http.StatusOK, buildSpecialistCatalogDTO(cat))
}

// handleClassifySpecialists runs the deterministic auto-classifier over the
// operator's request text (GET /api/specialists/classify?instruction=&target=)
// and returns the matching discipline ids in canonical A–S order. It mirrors the
// auto path of resolveScanSpecialists EXACTLY (same combined request text and
// Classify call) so the dashboard preview matches what a scan would select.
func (s *Server) handleClassifySpecialists(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	cat, err := specialist.Builtin()
	if err != nil || cat == nil {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]string{"error": "specialist catalog not initialized"})
		return
	}
	req := strings.TrimSpace(r.URL.Query().Get("instruction") + " " + r.URL.Query().Get("target"))
	ids := []string{}
	if req != "" {
		if matched := cat.Classify(req); len(matched) > 0 {
			ids = matched
		}
	}
	writeJSONStatus(w, http.StatusOK, map[string]any{"ids": ids})
}
