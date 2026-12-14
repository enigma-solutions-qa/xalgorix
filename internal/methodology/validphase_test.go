package methodology

import (
	"sort"
	"testing"
)

// registeredNonWebDisciplines returns every registered discipline id except A
// (A reuses the web methodology), in deterministic order — the full set the
// per-discipline seam must accept.
func registeredNonWebDisciplines() []string {
	var ids []string
	for id := range Methodologies {
		if id != "A" {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

// TestValidPhaseAcceptsDisciplinePhases locks the widening of ValidPhase: the
// web phases (1-22) stay valid, registered discipline phases become valid, and
// unregistered ids stay invalid. Allows must accept a discipline phase under a
// discipline selection and still reject a web phase there.
func TestValidPhaseAcceptsDisciplinePhases(t *testing.T) {
	for _, id := range []int{1, 11, 22} {
		if !ValidPhase(id) {
			t.Fatalf("web phase %d should be valid", id)
		}
	}
	for _, id := range []int{0, -1, 23, 99, 250, 9999} { // none registered
		if ValidPhase(id) {
			t.Fatalf("phase %d should be invalid", id)
		}
	}
	// Each wired non-web discipline: its phases are valid and self-allowed, and
	// a web phase is never allowed inside that discipline's selection.
	for _, discipline := range registeredNonWebDisciplines() {
		ids := PhaseIDsFor([]string{discipline})
		if len(ids) == 0 {
			t.Fatalf("%s methodology has no phases", discipline)
		}
		for _, id := range ids {
			if !ValidPhase(id) {
				t.Fatalf("%s phase %d should be valid", discipline, id)
			}
			if !Allows(ids, id) {
				t.Fatalf("Allows(%s-selection, %d) should be true", discipline, id)
			}
		}
		if Allows(ids, 6) {
			t.Fatalf("web phase 6 must not be allowed under a %s selection", discipline)
		}
	}
	// Web behaviour is unchanged: empty selection still allows any web phase.
	if !Allows(nil, 6) {
		t.Fatal("empty selection should still allow web phase 6")
	}
}
