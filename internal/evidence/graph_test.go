package evidence

import (
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/capability"
)

func f(capID, target, title string, pivots ...capability.Pivot) capability.Finding {
	return capability.Finding{CapabilityID: capID, Target: target, Title: title, Severity: "high", Status: capability.StatusFound, Pivots: pivots}
}

func piv(capID, reason string) capability.Pivot {
	return capability.Pivot{CapabilityID: capID, Reason: reason}
}

func TestBuildEdgesFromPivots(t *testing.T) {
	findings := []capability.Finding{
		f("network.port_scan", "host", "open 22", piv("network.vuln_scan", "probe the exposed service")),
		f("network.vuln_scan", "host", "weak service"),
	}
	g := Build(findings)
	if len(g.Nodes) != 2 {
		t.Fatalf("nodes = %d, want 2", len(g.Nodes))
	}
	if len(g.Edges) != 1 {
		t.Fatalf("edges = %d, want 1", len(g.Edges))
	}
	if g.Edges[0].Reason != "probe the exposed service" {
		t.Errorf("edge reason = %q", g.Edges[0].Reason)
	}
	if g.Edges[0].Lateral {
		t.Error("same-target edge must not be lateral")
	}
}

func TestNoEdgeWhenPivotTargetMissing(t *testing.T) {
	// A pivots to a capability that produced NO finding -> no edge.
	findings := []capability.Finding{
		f("network.port_scan", "host", "open 22", piv("network.vuln_scan", "x")),
	}
	g := Build(findings)
	if len(g.Edges) != 0 {
		t.Fatalf("edges = %d, want 0 (pivot target produced no finding)", len(g.Edges))
	}
}

func TestCrossDisciplinePath(t *testing.T) {
	// network recon -> web vuln -> password crack: a 3-node, 3-discipline chain.
	findings := []capability.Finding{
		f("network.port_scan", "host", "open 80", piv("web.sqli_probe", "test the web app on 80")),
		f("web.sqli_probe", "host", "sqli", piv("password.hash_crack", "crack dumped hashes")),
		f("password.hash_crack", "host", "weak password"),
	}
	g := Build(findings)
	paths := g.Paths()
	if len(paths) == 0 {
		t.Fatal("expected at least one path")
	}
	longest := paths[0]
	if len(longest.Nodes) != 3 {
		t.Fatalf("longest path len = %d, want 3", len(longest.Nodes))
	}
	if !longest.CrossDiscipline {
		t.Error("a path across network/web/password must be cross-discipline")
	}
	// ordered: port_scan -> sqli_probe -> hash_crack
	want := []string{"network.port_scan", "web.sqli_probe", "password.hash_crack"}
	for i, n := range longest.Nodes {
		if n.CapabilityID != want[i] {
			t.Fatalf("path[%d] = %s, want %s", i, n.CapabilityID, want[i])
		}
	}
}

func TestLateralEdgeFlag(t *testing.T) {
	findings := []capability.Finding{
		f("network.port_scan", "host-a", "open", piv("network.port_scan", "scan the next host")),
		// a second finding from the same capability on a DIFFERENT target
		f("network.port_scan", "host-b", "open"),
	}
	g := Build(findings)
	if len(g.Edges) != 1 {
		t.Fatalf("edges = %d, want 1", len(g.Edges))
	}
	if !g.Edges[0].Lateral {
		t.Error("edge across different targets must be flagged lateral")
	}
}

func TestCycleTerminates(t *testing.T) {
	// A -> B -> A. Must not hang; must still yield a bounded path.
	findings := []capability.Finding{
		f("a.one", "h", "x", piv("b.two", "to b")),
		f("b.two", "h", "y", piv("a.one", "back to a")),
	}
	g := Build(findings)
	paths := g.Paths() // must return, not loop forever
	if len(paths) == 0 {
		t.Fatal("expected a bounded path out of the cycle")
	}
	for _, p := range paths {
		if len(p.Nodes) > maxPathDepth {
			t.Fatalf("path exceeded depth guard: %d", len(p.Nodes))
		}
	}
}

func TestSingleNodeNoPath(t *testing.T) {
	// one finding, no edges -> no multi-node path
	g := Build([]capability.Finding{f("network.port_scan", "h", "x")})
	if len(g.Paths()) != 0 {
		t.Fatal("a lone node is not an attack path")
	}
}
