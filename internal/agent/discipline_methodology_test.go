package agent

import (
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/methodology"
)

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
		{"single non-web C → C", &Agent{specialists: []string{"c"}}, true, "C"},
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
	// C engagement clamps into C's contiguous block.
	c := &Agent{specialists: []string{"C"}}
	cph := methodology.Methodologies["C"].Phases
	first, last := cph[0].ID, cph[len(cph)-1].ID
	for in, want := range map[int]int{1: first, 0: first, first: first, first + 1: first + 1, last: last, 9999: last} {
		if got := c.clampTaskPhase(in); got != want {
			t.Fatalf("C clampTaskPhase(%d)=%d want %d", in, got, want)
		}
	}
}

func TestDisciplineChecklist(t *testing.T) {
	m := methodology.Methodologies["C"]
	body := disciplineChecklist(m)
	if !strings.Contains(body, m.Name) {
		t.Fatalf("checklist missing discipline name %q", m.Name)
	}
	for _, p := range m.Phases {
		if !strings.Contains(body, p.Name) {
			t.Fatalf("checklist missing phase %q", p.Name)
		}
	}
	// It must not leak canonical web phases into a wireless methodology.
	for _, web := range []string{"Injection Testing", "Directory & File Discovery", "SSRF"} {
		if strings.Contains(body, web) {
			t.Fatalf("discipline checklist leaked web phase text %q", web)
		}
	}
	if !strings.Contains(body, "not_assessable") {
		t.Fatal("checklist missing the not_assessable disposition contract")
	}
}
