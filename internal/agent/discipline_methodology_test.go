package agent

import (
	"sort"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/methodology"
)

// registeredNonWebDisciplines returns every registered discipline id except A,
// in deterministic order — the full set the per-discipline seam must handle.
func registeredNonWebDisciplines() []string {
	var ids []string
	for id := range methodology.Methodologies {
		if id != "A" {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

func TestSingleDisciplineMethodologyGuards(t *testing.T) {
	cases := []struct {
		name        string
		a           *Agent
		wantOK      bool
		wantDiscipl string
	}{
		{"no specialists → web", &Agent{}, false, ""},
		{"web discipline A → web", &Agent{specialists: []string{"A"}}, false, ""},
		{"multi-discipline → web", &Agent{specialists: []string{"B", "C"}}, false, ""},
		{"single non-web B → B", &Agent{specialists: []string{"B"}}, true, "B"},
		{"single non-web b (lowercase) → B", &Agent{specialists: []string{"b"}}, true, "B"},
		{"single non-web C → C", &Agent{specialists: []string{"c"}}, true, "C"},
		{"single non-web N → N", &Agent{specialists: []string{"N"}}, true, "N"},
		{"delegated child → web", &Agent{specialists: []string{"C"}, delegatedAgentID: "child"}, false, ""},
		{"discovery → web", &Agent{specialists: []string{"C"}, discoveryMode: true}, false, ""},
	}
	for _, tc := range cases {
		m, ok := tc.a.singleDisciplineMethodology()
		if ok != tc.wantOK {
			t.Fatalf("%s: ok=%v want %v", tc.name, ok, tc.wantOK)
		}
		if ok && m.Discipline != tc.wantDiscipl {
			t.Fatalf("%s: discipline=%q want %q", tc.name, m.Discipline, tc.wantDiscipl)
		}
	}
}

func TestClampTaskPhase(t *testing.T) {
	// Web engagement keeps the historical 1-22 clamp.
	web := &Agent{}
	for in, want := range map[int]int{0: 1, -5: 1, 1: 1, 6: 6, 22: 22, 99: 22} {
		if got := web.clampTaskPhase(in); got != want {
			t.Fatalf("web clampTaskPhase(%d)=%d want %d", in, got, want)
		}
	}
	// Each discipline engagement clamps into that discipline's contiguous block.
	for _, discipline := range registeredNonWebDisciplines() {
		a := &Agent{specialists: []string{discipline}}
		ph := methodology.Methodologies[discipline].Phases
		first, last := ph[0].ID, ph[len(ph)-1].ID
		for in, want := range map[int]int{1: first, 0: first, first: first, first + 1: first + 1, last: last, 9999: last} {
			if got := a.clampTaskPhase(in); got != want {
				t.Fatalf("%s clampTaskPhase(%d)=%d want %d", discipline, in, got, want)
			}
		}
	}
}

func TestDisciplineChecklist(t *testing.T) {
	for _, discipline := range registeredNonWebDisciplines() {
		m := methodology.Methodologies[discipline]
		body := disciplineChecklist(m)
		if !strings.Contains(body, m.Name) {
			t.Fatalf("%s: checklist missing discipline name %q", discipline, m.Name)
		}
		for _, p := range m.Phases {
			if !strings.Contains(body, p.Name) {
				t.Fatalf("%s: checklist missing phase %q", discipline, p.Name)
			}
		}
		// It must not leak canonical web phases into a non-web methodology.
		for _, web := range []string{"Injection Testing", "Directory & File Discovery", "SSRF"} {
			if strings.Contains(body, web) {
				t.Fatalf("%s: discipline checklist leaked web phase text %q", discipline, web)
			}
		}
		if !strings.Contains(body, "not_assessable") {
			t.Fatalf("%s: checklist missing the not_assessable disposition contract", discipline)
		}
	}
}
