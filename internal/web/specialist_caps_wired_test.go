package web

import (
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/specialist"
)

// TestSpecialistCapsWiredInvariants locks the Gate 3/4 contract so the catalog
// can never silently ship a discipline that reads as "empty" or half-wired:
//   - caps_wired is derived from the capability registry (not hand-set), so it
//     agrees with the agent's actual typed-tool reach;
//   - every discipline is either caps_wired, or carries a caps_note explaining
//     why not (engagement-hosted, or not yet implemented) — never a bare "no";
//   - O (AI/LLM) IS wired (ai.go registers its probes; O's profile surfaces them);
//   - S (Red Team) is caps_wired=false BY DESIGN — its caps are reached via the
//     emulate engagement, not surfaced on the profile — and says so.
func TestSpecialistCapsWiredInvariants(t *testing.T) {
	cat, err := specialist.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	dto := buildSpecialistCatalogDTO(cat)

	byID := map[string]specialistProfileDTO{}
	for _, p := range dto.Profiles {
		byID[p.ID] = p
	}

	// No discipline is half-wired or a bare "no": wired xor explained.
	for _, p := range dto.Profiles {
		if !p.CapsWired && strings.TrimSpace(p.CapsNote) == "" {
			t.Errorf("discipline %s (%s) is caps_wired=false with no caps_note — reads as empty/broken", p.ID, p.Name)
		}
		if p.CapsWired && p.CapsNote != "" {
			t.Errorf("discipline %s is caps_wired but still carries a caps_note (%q)", p.ID, p.CapsNote)
		}
	}

	// O must stay wired (regression guard: ai.go uses a variable ToolName, easy to break).
	if o, ok := byID["O"]; !ok {
		t.Fatal("no discipline O in catalog")
	} else if !o.CapsWired {
		t.Errorf("O (AI/LLM) must be caps_wired=true; ai.go registers its probes and O's profile surfaces them")
	}

	// S is intentionally engagement-hosted, not profile-surfaced.
	if s, ok := byID["S"]; !ok {
		t.Fatal("no discipline S in catalog")
	} else {
		if s.CapsWired {
			t.Errorf("S (Red Team) is an engagement, not a profile discipline — expected caps_wired=false")
		}
		if !strings.Contains(strings.ToLower(s.CapsNote), "engagement") {
			t.Errorf("S caps_note should explain the engagement-hosting; got %q", s.CapsNote)
		}
	}
}
