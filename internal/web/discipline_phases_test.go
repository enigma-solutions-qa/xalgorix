package web

import (
	"sort"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/methodology"
)

// registeredNonWebDisciplines returns every registered discipline id except A,
// in deterministic order — the full set adoption/serialization must handle.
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

func TestDisciplineMethodologyPhases(t *testing.T) {
	for _, discipline := range registeredNonWebDisciplines() {
		want := methodology.PhaseIDsFor([]string{discipline})

		// Single non-web discipline, no operator phase selection → adopt its ids.
		if ids, ok := disciplineMethodologyPhases([]string{discipline}, nil); !ok || len(ids) != len(want) {
			t.Fatalf("%s/empty: ok=%v len=%d want %d", discipline, ok, len(ids), len(want))
		}
		// Operator left a web-default subset → still adopt the discipline phases.
		if _, ok := disciplineMethodologyPhases([]string{strings.ToLower(discipline)}, []int{1, 6, 22}); !ok {
			t.Fatalf("%s with a web-phase subset should adopt the discipline phases", discipline)
		}
		// Operator already pinned a discipline-specific subset → keep it (false).
		if _, ok := disciplineMethodologyPhases([]string{discipline}, []int{want[0]}); ok {
			t.Fatalf("%s: a discipline-pinned subset must be left to the operator", discipline)
		}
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
	for _, discipline := range registeredNonWebDisciplines() {
		ph := methodology.Methodologies[discipline].Phases

		// Single specialist → that discipline's phases, in order, with names.
		got := methodologyPhasesForScan([]string{discipline}, nil)
		if len(got) != len(ph) {
			t.Fatalf("%s by-specialist: got %d want %d", discipline, len(got), len(ph))
		}
		if got[0].ID != ph[0].ID || got[0].Name != ph[0].Name {
			t.Fatalf("%s first phase mismatch: %+v vs %+v", discipline, got[0], ph[0])
		}

		// Discipline phase ids carried without a specialist record → mapped by id.
		got = methodologyPhasesForScan(nil, methodology.PhaseIDsFor([]string{discipline}))
		if len(got) != len(ph) {
			t.Fatalf("%s by-ids: got %d want %d", discipline, len(got), len(ph))
		}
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
}

// TestFirstSelectedPhaseDisciplineAware locks that the scan's initial
// "current phase" sits inside a discipline's own block instead of defaulting
// to web Phase 1, while web/empty selections resolve exactly as before.
func TestFirstSelectedPhaseDisciplineAware(t *testing.T) {
	if got := firstSelectedPhase(nil); got != 1 {
		t.Fatalf("empty selection: got %d want 1", got)
	}
	// Web selection — unchanged: lowest web phase.
	if got := firstSelectedPhase([]int{9, 3, 6}); got != 3 {
		t.Fatalf("web selection: got %d want 3", got)
	}
	// Mixed (shouldn't occur, but web wins deterministically).
	if got := firstSelectedPhase([]int{101, 1}); got != 1 {
		t.Fatalf("mixed selection: got %d want 1", got)
	}
	// Unknown ids only → safe default 1.
	if got := firstSelectedPhase([]int{9999}); got != 1 {
		t.Fatalf("unknown ids: got %d want 1", got)
	}
	// Each discipline: the lowest id of its own block, not web Phase 1.
	for _, discipline := range registeredNonWebDisciplines() {
		ids := methodology.PhaseIDsFor([]string{discipline})
		want := ids[0]
		if got := firstSelectedPhase(ids); got != want {
			t.Fatalf("%s: firstSelectedPhase=%d want %d (must stay in the discipline block)", discipline, got, want)
		}
	}
}

// TestPhaseAllowedDisciplineAware locks that phaseAllowed accepts a discipline's
// own phase ids under a discipline selection (so progress mentions and the
// final-report phase are not dropped as out-of-range), while web behaviour is
// unchanged.
func TestPhaseAllowedDisciplineAware(t *testing.T) {
	// Web: unchanged.
	if !phaseAllowed(nil, 6) {
		t.Fatal("empty selection should allow web phase 6")
	}
	if phaseAllowed(nil, 23) {
		t.Fatal("phase 23 is not a registered phase")
	}
	if !phaseAllowed([]int{1, 6, 22}, 6) {
		t.Fatal("web selection should allow a selected web phase")
	}
	// Discipline selection accepts its own ids, rejects web + unknown ids.
	b := methodology.PhaseIDsFor([]string{"B"})
	if !phaseAllowed(b, b[0]) || !phaseAllowed(b, b[len(b)-1]) {
		t.Fatal("B selection should allow its own first/last phase")
	}
	if phaseAllowed(b, 6) {
		t.Fatal("B selection must not allow web phase 6")
	}
	if phaseAllowed(b, 9999) {
		t.Fatal("unregistered id must never be allowed")
	}
}
