package web

import (
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/methodology"
)

func TestDisciplineMethodologyPhases(t *testing.T) {
	wantC := methodology.PhaseIDsFor([]string{"C"})

	// Single non-web discipline, no operator phase selection → adopt C ids.
	if ids, ok := disciplineMethodologyPhases([]string{"C"}, nil); !ok || len(ids) != len(wantC) {
		t.Fatalf("C/empty: ok=%v len=%d want %d", ok, len(ids), len(wantC))
	}
	// Operator left a web-default subset → still adopt the discipline phases.
	if _, ok := disciplineMethodologyPhases([]string{"c"}, []int{1, 6, 22}); !ok {
		t.Fatal("C with a web-phase subset should adopt the discipline phases")
	}
	// Operator already pinned a discipline-specific subset → keep it (false).
	if _, ok := disciplineMethodologyPhases([]string{"C"}, []int{wantC[0]}); ok {
		t.Fatal("a discipline-pinned subset must be left to the operator")
	}
	// Web / multi / none → never adopt.
	if _, ok := disciplineMethodologyPhases([]string{"A"}, nil); ok {
		t.Fatal("web discipline A must not adopt")
	}
	if _, ok := disciplineMethodologyPhases([]string{"B", "C"}, nil); ok {
		t.Fatal("multi-discipline must not adopt")
	}
	if _, ok := disciplineMethodologyPhases(nil, nil); ok {
		t.Fatal("no specialist must not adopt")
	}
}

func TestMethodologyPhasesForScan(t *testing.T) {
	cph := methodology.Methodologies["C"].Phases

	// Single C specialist → C phases, in order, with names.
	got := methodologyPhasesForScan([]string{"C"}, nil)
	if len(got) != len(cph) {
		t.Fatalf("by-specialist: got %d want %d", len(got), len(cph))
	}
	if got[0].ID != cph[0].ID || got[0].Name != cph[0].Name {
		t.Fatalf("first phase mismatch: %+v vs %+v", got[0], cph[0])
	}

	// Web / default → nil (UI falls back to its built-in list).
	if methodologyPhasesForScan(nil, nil) != nil {
		t.Fatal("web default should be nil")
	}
	if methodologyPhasesForScan([]string{"A"}, nil) != nil {
		t.Fatal("web discipline A should be nil")
	}
	if methodologyPhasesForScan(nil, []int{1, 6, 22}) != nil {
		t.Fatal("web phase ids should be nil")
	}

	// Discipline phase ids carried without a specialist record → mapped by id.
	got = methodologyPhasesForScan(nil, methodology.PhaseIDsFor([]string{"C"}))
	if len(got) != len(cph) {
		t.Fatalf("by-ids: got %d want %d", len(got), len(cph))
	}
}
