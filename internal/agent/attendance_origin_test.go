package agent

import (
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/specialist"
)

// Slice 3: a machine (API-token) origin can never satisfy the attendance
// prerequisite of attended-only capabilities, even when the attended specialist
// mode is selected. Without this an autonomous/API-driven scan could claim human
// presence and unlock attended/intrusive capabilities with no operator present.
func TestAttendedHumanPresentOriginGate(t *testing.T) {
	attended := string(specialist.ModeAttended)
	cases := []struct {
		name          string
		machineOrigin bool
		mode          string
		want          bool
	}{
		{"interactive + attended -> present", false, attended, true},
		{"machine + attended -> NOT present", true, attended, false},
		{"interactive + passive -> not present", false, "passive", false},
		{"machine + passive -> not present", true, "passive", false},
		{"interactive + empty mode -> not present", false, "", false},
	}
	for _, tc := range cases {
		a := &Agent{machineOrigin: tc.machineOrigin, specialistMode: tc.mode}
		if got := a.attendedHumanPresent(); got != tc.want {
			t.Errorf("%s: attendedHumanPresent()=%v, want %v", tc.name, got, tc.want)
		}
	}
}

// WithMachineOrigin sets the field the gate reads.
func TestWithMachineOriginOption(t *testing.T) {
	a := &Agent{}
	WithMachineOrigin(true)(a)
	if !a.machineOrigin {
		t.Fatal("WithMachineOrigin(true) did not set machineOrigin")
	}
	WithMachineOrigin(false)(a)
	if a.machineOrigin {
		t.Fatal("WithMachineOrigin(false) did not clear machineOrigin")
	}
}
