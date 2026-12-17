package engagement

import (
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/capability"
)

func TestAttackPathViewsProjectsGraph(t *testing.T) {
	findings := []capability.Finding{
		{CapabilityID: "network.port_scan", Target: "host", Title: "open 80", Severity: "medium",
			Pivots: []capability.Pivot{{CapabilityID: "web.sqli_probe", Reason: "test the web app on 80"}}},
		{CapabilityID: "web.sqli_probe", Target: "host", Title: "sqli", Severity: "high"},
	}
	views := AttackPathViews(findings)
	if len(views) != 1 {
		t.Fatalf("views = %d, want 1", len(views))
	}
	v := views[0]
	if !v.CrossDiscipline {
		t.Error("network->web path must be cross-discipline")
	}
	if len(v.Steps) != 2 {
		t.Fatalf("steps = %d, want 2", len(v.Steps))
	}
	if v.Steps[0].Via != "" {
		t.Error("first step must have no via")
	}
	if v.Steps[1].Via != "test the web app on 80" {
		t.Errorf("second step via = %q, want the pivot reason", v.Steps[1].Via)
	}
}

func TestAttackPathViewsEmptyWhenNoPivots(t *testing.T) {
	findings := []capability.Finding{
		{CapabilityID: "network.port_scan", Target: "host", Title: "open 80"},
	}
	if views := AttackPathViews(findings); views != nil {
		t.Fatalf("no pivots -> no paths, got %v", views)
	}
}

// Build must copy supplied attack paths into the consolidated report verbatim
// and omit the section when none are supplied.
func TestBuildCarriesAttackPaths(t *testing.T) {
	paths := []AttackPathView{{
		CrossDiscipline: true,
		Steps: []AttackPathStep{
			{CapabilityID: "network.port_scan", Discipline: "network", Title: "open 80"},
			{CapabilityID: "web.sqli_probe", Discipline: "web", Title: "sqli", Via: "test the web app"},
		},
	}}
	res, err := Build(Input{EngagementID: "scan-x", AttackPaths: paths})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(res.Consolidated.AttackPaths) != 1 {
		t.Fatalf("consolidated attack paths = %d, want 1", len(res.Consolidated.AttackPaths))
	}
	if res.Consolidated.AttackPaths[0].Steps[1].Via != "test the web app" {
		t.Error("attack path not carried through verbatim")
	}

	// None supplied -> empty section (not a fabricated one).
	res2, err := Build(Input{EngagementID: "scan-y"})
	if err != nil {
		t.Fatalf("build 2: %v", err)
	}
	if len(res2.Consolidated.AttackPaths) != 0 {
		t.Fatal("no attack paths supplied must yield an empty section")
	}
}
