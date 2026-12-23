package reporting

import (
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/attackchain"
)

func allowAll(string) error { return nil }

// buildChain returns a small compromised chain: target -> db (admin) -> cache.
func buildChain(t *testing.T) *attackchain.Chain {
	t.Helper()
	c := attackchain.NewChain()
	root := c.AddTarget("target.example.com", "web")
	c.Compromise(root.ID, attackchain.AccessUser, "F-rce")
	db, _, err := c.Pivot(root.ID, "10.0.0.5", "db", "credential-reuse", "F-1", allowAll)
	if err != nil {
		t.Fatal(err)
	}
	c.Compromise(db.ID, attackchain.AccessAdmin, "F-2")
	if _, _, err := c.Pivot(db.ID, "10.0.0.9", "cache", "ssh-key", "F-3", allowAll); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAttackChainSummary(t *testing.T) {
	s := AttackChainSummary(buildChain(t))
	if s.Hosts != 3 || s.Compromised != 2 || s.Pivots != 2 || s.Hops != 2 || s.Depth != 2 {
		t.Fatalf("unexpected stats: %+v", s)
	}
	// nil chain is a zero summary, not a panic.
	if (AttackChainSummary(nil) != AttackChainStats{}) {
		t.Fatalf("nil chain should produce zero stats")
	}
}

func TestAttackChainSummaryLine(t *testing.T) {
	line := AttackChainSummaryLine(buildChain(t))
	for _, want := range []string{"3 host(s)", "2 compromised", "2 pivot host(s)", "2 lateral move(s)", "depth 2"} {
		if !strings.Contains(line, want) {
			t.Fatalf("summary line %q missing %q", line, want)
		}
	}
}

func TestAttackChainNodeRows(t *testing.T) {
	rows := AttackChainNodeRows(buildChain(t))
	if len(rows) != 3 {
		t.Fatalf("expected 3 node rows, got %d", len(rows))
	}
	if rows[0].Host != "web (target.example.com)" || rows[0].Kind != "Target" || rows[0].Access != "User" {
		t.Fatalf("unexpected root row: %+v", rows[0])
	}
	// Via reflects the latest foothold finding: Pivot set it to F-1, then
	// Compromise updated it to F-2 (the finding that established the foothold).
	if rows[1].Kind != "Pivot" || rows[1].Access != "Admin" || rows[1].Via != "F-2" {
		t.Fatalf("unexpected pivot row: %+v", rows[1])
	}
	// Host with a label that equals the host should not duplicate.
	c := attackchain.NewChain()
	c.AddTarget("plain.example.com", "")
	r := AttackChainNodeRows(c)
	if r[0].Host != "plain.example.com" || r[0].Access != "None" || r[0].Via != "-" {
		t.Fatalf("unexpected plain row: %+v", r[0])
	}
}

func TestAttackChainHopRows(t *testing.T) {
	rows := AttackChainHopRows(buildChain(t))
	if len(rows) != 2 {
		t.Fatalf("expected 2 hop rows, got %d", len(rows))
	}
	// Hops resolve node IDs back to host names.
	if rows[0].From != "web (target.example.com)" || rows[0].To != "db (10.0.0.5)" {
		t.Fatalf("hop 0 hosts not resolved: %+v", rows[0])
	}
	if rows[0].Method != "credential-reuse" || rows[0].Finding != "F-1" {
		t.Fatalf("unexpected hop 0: %+v", rows[0])
	}
	if rows[1].From != "db (10.0.0.5)" || rows[1].Method != "ssh-key" {
		t.Fatalf("unexpected hop 1: %+v", rows[1])
	}
}

func TestAttackChainRowsNil(t *testing.T) {
	if AttackChainNodeRows(nil) != nil || AttackChainHopRows(nil) != nil {
		t.Fatalf("nil chain should render no rows")
	}
}

// A dangling edge (unknown endpoint) falls back to the raw ID rather than being
// dropped, so nothing is silently lost in the report.
func TestAttackChainHopRowsDanglingEdge(t *testing.T) {
	c := attackchain.NewChain()
	root := c.AddTarget("a", "")
	c.Edges = append(c.Edges, &attackchain.Edge{From: root.ID, To: "ghost", Method: "x"})
	rows := AttackChainHopRows(c)
	if len(rows) != 1 || rows[0].To != "ghost" {
		t.Fatalf("expected fallback to raw id, got %+v", rows)
	}
}
