package methodology

import (
	"strings"
	"testing"
)

func TestMethodologiesCoverAtoR(t *testing.T) {
	for _, r := range canonicalOrder {
		id := string(r)
		m, ok := Methodologies[id]
		if !ok {
			t.Fatalf("missing methodology %q", id)
		}
		if m.Discipline != id {
			t.Errorf("%s: Discipline = %q", id, m.Discipline)
		}
		if len(m.Phases) == 0 {
			t.Errorf("%s: no phases", id)
		}
		last := m.Phases[len(m.Phases)-1].Name
		if !strings.Contains(last, "Report") {
			t.Errorf("%s: last phase %q is not a terminal report phase", id, last)
		}
	}
	if len(Methodologies) != len(canonicalOrder) {
		t.Fatalf("got %d methodologies, want %d", len(Methodologies), len(canonicalOrder))
	}
}

func TestMethodologyAReusesWebPhases(t *testing.T) {
	a := Methodologies["A"]
	if len(a.Phases) != len(Phases) {
		t.Fatalf("A has %d phases, web has %d", len(a.Phases), len(Phases))
	}
	for i := range Phases {
		if a.Phases[i].ID != Phases[i].ID {
			t.Fatalf("A phase %d ID = %d, web = %d", i, a.Phases[i].ID, Phases[i].ID)
		}
	}
}

func TestPhaseIDsGloballyUnique(t *testing.T) {
	seen := map[int]string{} // id -> "disc/name"
	for _, r := range canonicalOrder {
		id := string(r)
		for _, p := range Methodologies[id].Phases {
			if prev, dup := seen[p.ID]; dup {
				t.Errorf("duplicate phase ID %d: %s and %s/%s", p.ID, prev, id, p.Name)
			}
			seen[p.ID] = id + "/" + p.Name
		}
	}
	// Non-A disciplines must not collide with the web 1–22 block.
	for _, r := range canonicalOrder {
		id := string(r)
		if id == "A" {
			continue
		}
		for _, p := range Methodologies[id].Phases {
			if p.ID <= PhaseCount {
				t.Errorf("%s phase %q has ID %d inside the web 1–%d block", id, p.Name, p.ID, PhaseCount)
			}
		}
	}
}

func TestPhasesForSelection(t *testing.T) {
	// empty -> web default
	if got := PhasesFor(nil); len(got) != len(Phases) || got[0].ID != 1 {
		t.Fatalf("empty selection did not return web phases (%d phases)", len(got))
	}
	// unknown -> web default
	if got := PhasesFor([]string{"ZZ"}); got[0].ID != 1 {
		t.Fatalf("unknown selection did not fall back to web")
	}
	// single discipline
	c := PhasesFor([]string{"C"})
	if len(c) != len(Methodologies["C"].Phases) || c[0].ID != 201 {
		t.Fatalf("C selection wrong: %d phases, first id %d", len(c), c[0].ID)
	}
	// multi, given out of order -> canonical A–R order, deduped
	multi := PhasesFor([]string{"C", "b", "C"})
	wantLen := len(Methodologies["B"].Phases) + len(Methodologies["C"].Phases)
	if len(multi) != wantLen {
		t.Fatalf("multi selection len = %d, want %d (deduped)", len(multi), wantLen)
	}
	if multi[0].ID != 101 { // B block comes before C in canonical order
		t.Fatalf("multi selection not in canonical order: first id %d", multi[0].ID)
	}
}

func TestLookupAcrossMethodologies(t *testing.T) {
	if n := AnyPhaseName(201); !strings.Contains(n, "Adapter") {
		t.Errorf("AnyPhaseName(201) = %q", n)
	}
	if n := AnyPhaseName(1); n == "" {
		t.Errorf("AnyPhaseName(1) web phase not found")
	}
	if _, ok := LookupPhase(999999); ok {
		t.Error("LookupPhase returned ok for unknown id")
	}
	ids := PhaseIDsFor([]string{"C"})
	if len(ids) != len(Methodologies["C"].Phases) || ids[0] != 201 {
		t.Fatalf("PhaseIDsFor(C) = %v", ids)
	}
}
