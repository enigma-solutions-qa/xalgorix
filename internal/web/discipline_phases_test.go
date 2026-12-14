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
