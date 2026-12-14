package methodology

import "testing"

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
	cids := PhaseIDsFor([]string{"C"})
	if len(cids) == 0 {
		t.Fatal("C methodology has no phases")
	}
	for _, id := range cids {
		if !ValidPhase(id) {
			t.Fatalf("C phase %d should be valid", id)
		}
		if !Allows(cids, id) {
			t.Fatalf("Allows(C-selection, %d) should be true", id)
		}
	}
	// A web phase must not be allowed inside a C selection.
	if Allows(cids, 6) {
		t.Fatal("web phase 6 must not be allowed under a C selection")
	}
	// Web behaviour is unchanged: empty selection still allows any web phase.
	if !Allows(nil, 6) {
		t.Fatal("empty selection should still allow web phase 6")
	}
}
