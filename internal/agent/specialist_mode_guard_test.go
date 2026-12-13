package agent

import "testing"

// A passive specialist profile must force passive scan intensity as a backend
// floor — the enforcement the universal-chatbot spec's passive-only test relies
// on (active operations refused regardless of the system prompt).
func TestSpecialistPassiveModeForcesPassiveFloorAtConstruction(t *testing.T) {
	a := &Agent{}
	WithSpecialists([]string{"G"}, "passive")(a)
	if a.scanIntensity != activityModePassive || a.reconMode != activityModePassive {
		t.Fatalf("passive floor not applied at construction: scan=%q recon=%q", a.scanIntensity, a.reconMode)
	}
}

func TestSpecialistPassiveFloorSurvivesActivePolicy(t *testing.T) {
	a := &Agent{}
	WithSpecialists([]string{"G"}, "passive")(a)
	// A later active activity policy must NOT lift the passive floor.
	a.SetActivityPolicy("active", "active", nil)
	if a.scanIntensity != activityModePassive {
		t.Fatalf("active policy lifted the passive floor: scan=%q", a.scanIntensity)
	}
	if a.reconMode != activityModePassive {
		t.Fatalf("recon not forced passive under the passive floor: recon=%q", a.reconMode)
	}
}

func TestSpecialistActiveModeAllowsActive(t *testing.T) {
	a := &Agent{}
	WithSpecialists([]string{"A"}, "active")(a)
	a.SetActivityPolicy("active", "active", nil)
	if a.scanIntensity != activityModeActive {
		t.Fatalf("active specialist should allow active scan intensity: scan=%q", a.scanIntensity)
	}
}

func TestNoSpecialistLeavesActivityPolicyToCaller(t *testing.T) {
	a := &Agent{}
	a.SetActivityPolicy("active", "active", nil)
	if a.scanIntensity != activityModeActive {
		t.Fatalf("no specialist: caller active policy should stand: scan=%q", a.scanIntensity)
	}
	a.SetActivityPolicy("passive", "passive", nil)
	if a.scanIntensity != activityModePassive || a.reconMode != activityModePassive {
		t.Fatalf("no specialist: caller passive policy should apply: scan=%q recon=%q", a.scanIntensity, a.reconMode)
	}
}
