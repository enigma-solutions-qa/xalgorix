package orchestrator

import (
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/capability"
)

func TestSummarizeCoverageOnlyFromAssessed(t *testing.T) {
	// network (B): port_scan (102) assessed, dns_enum (103) assessed,
	// tls_assess (104) NOT assessable, nuclei_scan (106) refused.
	r := Summarize("B", []CapabilityOutcome{
		{"network.port_scan", capability.StatusFound, 2},
		{"network.dns_enum", capability.StatusClean, 0},
		{"network.tls_assess", capability.StatusNotAssessable, 0},
		{"network.nuclei_scan", capability.StatusRefused, 0},
	})
	// Covered phases: 102, 103 only. 104 (not-assessable) and 106 (refused) MUST
	// NOT appear — a test that did not run cannot cover its phase.
	if len(r.PhasesCovered) != 2 || r.PhasesCovered[0] != 102 || r.PhasesCovered[1] != 103 {
		t.Fatalf("PhasesCovered = %v, want [102 103]", r.PhasesCovered)
	}
	if r.FindingCount != 2 {
		t.Fatalf("FindingCount = %d, want 2", r.FindingCount)
	}
	if len(r.NotAssessable) != 1 || r.NotAssessable[0] != "network.tls_assess" {
		t.Fatalf("NotAssessable = %v", r.NotAssessable)
	}
	if len(r.Refused) != 1 || r.Refused[0] != "network.nuclei_scan" {
		t.Fatalf("Refused = %v", r.Refused)
	}
	if r.Complete() {
		t.Fatal("Complete() must be false when a capability was blocked/refused")
	}
}

func TestCoverageFractionHonest(t *testing.T) {
	// B has 9 phases (101..109). Covering 2 of them -> 2/9, never rounded to a
	// false high number.
	r := Summarize("B", []CapabilityOutcome{
		{"network.port_scan", capability.StatusFound, 1},
		{"network.dns_enum", capability.StatusFound, 1},
	})
	if len(r.PhasesTotal) != 9 {
		t.Fatalf("network should have 9 phases, got %d", len(r.PhasesTotal))
	}
	got := r.CoverageFraction()
	want := 2.0 / 9.0
	if got < want-1e-9 || got > want+1e-9 {
		t.Fatalf("CoverageFraction = %v, want %v", got, want)
	}
}

func TestCompleteWhenAllAssessed(t *testing.T) {
	r := Summarize("B", []CapabilityOutcome{
		{"network.port_scan", capability.StatusFound, 1},
		{"network.host_discovery", capability.StatusClean, 0},
	})
	if !r.Complete() {
		t.Fatal("Complete() should be true when every capability was assessed")
	}
}

func TestErroredDoesNotCover(t *testing.T) {
	r := Summarize("B", []CapabilityOutcome{
		{"network.capture", capability.StatusError, 0}, // phase 107, but it errored
	})
	if len(r.PhasesCovered) != 0 {
		t.Fatalf("an errored capability must cover no phase, got %v", r.PhasesCovered)
	}
	if len(r.Errored) != 1 {
		t.Fatalf("Errored = %v, want [network.capture]", r.Errored)
	}
	if r.Complete() {
		t.Fatal("Complete() must be false with an errored capability")
	}
}

func TestCollectorConsumesRunResult(t *testing.T) {
	c := NewCollector("B")
	c.Record("network.port_scan", capability.RunResult{
		Status:   capability.StatusFound,
		Findings: []capability.Finding{{Title: "open port"}, {Title: "banner"}},
	})
	c.Record("network.tls_assess", capability.RunResult{Status: capability.StatusNotAssessable})
	r := c.Result()
	if r.FindingCount != 2 {
		t.Fatalf("collector finding count = %d, want 2", r.FindingCount)
	}
	if len(r.PhasesCovered) != 1 || r.PhasesCovered[0] != 102 {
		t.Fatalf("collector PhasesCovered = %v, want [102]", r.PhasesCovered)
	}
	if r.Complete() {
		t.Fatal("not-assessable tls_assess must make Complete() false")
	}
}

func TestCoverageFractionZeroWhenNoPhases(t *testing.T) {
	// A discipline-letter with no methodology would give 0, not a divide panic.
	// (All real letters have phases; this guards the empty case.)
	r := DisciplineResult{PhasesTotal: nil, PhasesCovered: []int{1}}
	if r.CoverageFraction() != 0 {
		t.Fatalf("empty PhasesTotal must give 0 coverage, got %v", r.CoverageFraction())
	}
}
