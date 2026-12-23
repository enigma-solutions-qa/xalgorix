package attackchain

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// allowAll is a scope gate that permits every host.
func allowAll(string) error { return nil }

// denyHosts returns a scope gate that refuses the named hosts.
func denyHosts(blocked ...string) ScopeFunc {
	set := map[string]bool{}
	for _, h := range blocked {
		set[strings.ToLower(h)] = true
	}
	return func(host string) error {
		if set[strings.ToLower(strings.TrimSpace(host))] {
			return fmt.Errorf("host %q is out of scope", host)
		}
		return nil
	}
}

func TestAddTargetDedupesAndDoesNotGate(t *testing.T) {
	c := NewChain()
	a := c.AddTarget("target.example.com", "web")
	if a == nil || a.ID != "n1" || a.Kind != NodeTarget {
		t.Fatalf("unexpected target node: %+v", a)
	}
	// Re-adding the same host (case-insensitively) returns the same node.
	b := c.AddTarget("TARGET.example.com", "ignored")
	if b != a {
		t.Fatalf("AddTarget did not dedupe by host: %+v vs %+v", a, b)
	}
	if len(c.Nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(c.Nodes))
	}
	if c.AddTarget("  ", "") != nil {
		t.Fatalf("blank host should return nil")
	}
}

func TestPivotRequiresCompromisedSource(t *testing.T) {
	c := NewChain()
	root := c.AddTarget("target.example.com", "")

	// Source exists but is not compromised yet.
	if _, _, err := c.Pivot(root.ID, "10.0.0.5", "db", "cred-reuse", "F-1", allowAll); !errors.Is(err, ErrSourceNotCompromised) {
		t.Fatalf("expected ErrSourceNotCompromised, got %v", err)
	}
	if len(c.Edges) != 0 || len(c.Nodes) != 1 {
		t.Fatalf("rejected pivot must not mutate the chain: %d nodes, %d edges", len(c.Nodes), len(c.Edges))
	}

	// Unknown source.
	if _, _, err := c.Pivot("nope", "10.0.0.5", "", "", "", allowAll); !errors.Is(err, ErrUnknownSource) {
		t.Fatalf("expected ErrUnknownSource, got %v", err)
	}
}

func TestPivotSucceedsAndBuildsGraph(t *testing.T) {
	c := NewChain()
	root := c.AddTarget("target.example.com", "web")
	c.Compromise(root.ID, AccessUser, "F-rce")

	dst, edge, err := c.Pivot(root.ID, "10.0.0.5", "db", "credential-reuse", "F-1", allowAll)
	if err != nil {
		t.Fatalf("unexpected pivot error: %v", err)
	}
	if dst.Kind != NodePivot || dst.ID != "n2" || dst.Host != "10.0.0.5" {
		t.Fatalf("unexpected pivot node: %+v", dst)
	}
	if edge.From != root.ID || edge.To != dst.ID || edge.Method != "credential-reuse" || edge.FindingID != "F-1" {
		t.Fatalf("unexpected edge: %+v", edge)
	}

	// Pivoting again to the same host reuses the node but adds another edge.
	c.Compromise(dst.ID, AccessAdmin, "F-2")
	dst2, _, err := c.Pivot(dst.ID, "10.0.0.5", "", "re-check", "F-3", allowAll)
	if err != nil {
		t.Fatalf("unexpected error on repeat pivot: %v", err)
	}
	if dst2 != dst {
		t.Fatalf("expected the same node to be reused")
	}
	if len(c.Nodes) != 2 || len(c.Edges) != 2 {
		t.Fatalf("expected 2 nodes / 2 edges, got %d / %d", len(c.Nodes), len(c.Edges))
	}
}

func TestPivotScopeGateRefusesOutOfScopeHost(t *testing.T) {
	c := NewChain()
	root := c.AddTarget("target.example.com", "")
	c.Compromise(root.ID, AccessUser, "F-rce")

	// The scope gate refuses the operator's box.
	_, _, err := c.Pivot(root.ID, "127.0.0.1", "", "cred", "F-1", denyHosts("127.0.0.1"))
	if err == nil {
		t.Fatalf("expected scope refusal, got nil")
	}
	if !strings.Contains(err.Error(), "out of scope") {
		t.Fatalf("expected out-of-scope error, got %v", err)
	}
	// Nothing was added.
	if len(c.Nodes) != 1 || len(c.Edges) != 0 {
		t.Fatalf("refused pivot must not mutate chain: %d nodes, %d edges", len(c.Nodes), len(c.Edges))
	}
}

func TestPivotNilScopeIsDenyAll(t *testing.T) {
	c := NewChain()
	root := c.AddTarget("target.example.com", "")
	c.Compromise(root.ID, AccessUser, "F-rce")
	if _, _, err := c.Pivot(root.ID, "10.0.0.9", "", "", "", nil); err == nil {
		t.Fatalf("nil scope gate must refuse the pivot")
	}
	if len(c.Nodes) != 1 {
		t.Fatalf("nil-scope pivot must not mutate the chain")
	}
}

// Every hop is re-validated: a multi-hop chain re-checks each destination
// independently, so an in-scope first hop does not launder an out-of-scope
// second hop.
func TestEachHopRevalidated(t *testing.T) {
	c := NewChain()
	root := c.AddTarget("target.example.com", "")
	c.Compromise(root.ID, AccessUser, "F-rce")

	gate := denyHosts("169.254.169.254") // block cloud metadata on the second hop

	hop1, _, err := c.Pivot(root.ID, "10.0.0.5", "db", "cred", "F-1", gate)
	if err != nil {
		t.Fatalf("first hop should be allowed: %v", err)
	}
	c.Compromise(hop1.ID, AccessAdmin, "F-2")

	if _, _, err := c.Pivot(hop1.ID, "169.254.169.254", "", "ssrf", "F-3", gate); err == nil {
		t.Fatalf("second hop to a blocked host should be refused")
	}
	// Only the first hop survived.
	if len(c.Nodes) != 2 || len(c.Edges) != 1 {
		t.Fatalf("expected 2 nodes / 1 edge, got %d / %d", len(c.Nodes), len(c.Edges))
	}
}

func TestDepthAndPath(t *testing.T) {
	c := NewChain()
	root := c.AddTarget("a.example.com", "")
	c.Compromise(root.ID, AccessUser, "F-1")
	b, _, _ := c.Pivot(root.ID, "b.internal", "", "m", "F-2", allowAll)
	c.Compromise(b.ID, AccessUser, "F-3")
	d, _, _ := c.Pivot(b.ID, "c.internal", "", "m", "F-4", allowAll)

	if got := c.Depth(); got != 2 {
		t.Fatalf("expected depth 2, got %d", got)
	}
	path := c.PathTo(d.ID)
	want := []string{root.ID, b.ID, d.ID}
	if len(path) != len(want) {
		t.Fatalf("expected path %v, got %v", want, path)
	}
	for i := range want {
		if path[i] != want[i] {
			t.Fatalf("path[%d]=%q want %q", i, path[i], want[i])
		}
	}
	if c.PathTo("missing") != nil {
		t.Fatalf("PathTo of unknown node should be nil")
	}
	if c.Depth() != 2 {
		t.Fatalf("Depth should be stable")
	}
}

func TestDepthToleratesCycle(t *testing.T) {
	c := NewChain()
	root := c.AddTarget("a", "")
	c.Compromise(root.ID, AccessUser, "")
	b, _, _ := c.Pivot(root.ID, "b", "", "m", "", allowAll)
	c.Compromise(b.ID, AccessUser, "")
	// Manufacture a back-edge b->a to create a cycle.
	c.Edges = append(c.Edges, &Edge{From: b.ID, To: root.ID, Method: "loop"})
	if got := c.Depth(); got != 1 {
		t.Fatalf("expected depth 1 with a cycle, got %d", got)
	}
}

func TestValidate(t *testing.T) {
	c := NewChain()
	root := c.AddTarget("a", "")
	c.Compromise(root.ID, AccessUser, "")
	if _, _, err := c.Pivot(root.ID, "b", "", "m", "", allowAll); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("valid chain reported error: %v", err)
	}
	// Dangling edge.
	c.Edges = append(c.Edges, &Edge{From: root.ID, To: "ghost"})
	if err := c.Validate(); err == nil {
		t.Fatalf("expected validation error for dangling edge")
	}
}

func TestCompromiseNeverDowngrades(t *testing.T) {
	c := NewChain()
	n := c.AddTarget("a", "")
	c.Compromise(n.ID, AccessAdmin, "F-root")
	c.Compromise(n.ID, AccessUser, "F-user") // must not downgrade
	if n.Access != AccessAdmin {
		t.Fatalf("access downgraded to %q", n.Access)
	}
	if c.Compromise("missing", AccessUser, "") {
		t.Fatalf("Compromise of unknown id should return false")
	}
}

// The chain must survive a JSON round-trip (the execution checkpoint stores
// ScanState, which embeds the chain), and node IDs must stay stable so a later
// AddTarget/Pivot does not collide.
func TestJSONRoundTripAndStableIDs(t *testing.T) {
	c := NewChain()
	root := c.AddTarget("a.example.com", "web")
	c.Compromise(root.ID, AccessUser, "F-1")
	b, _, _ := c.Pivot(root.ID, "10.0.0.5", "db", "cred", "F-2", allowAll)
	c.Compromise(b.ID, AccessAdmin, "F-3")

	data, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var restored Chain
	if err := json.Unmarshal(data, &restored); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(restored.Nodes) != 2 || len(restored.Edges) != 1 {
		t.Fatalf("round-trip lost data: %d nodes, %d edges", len(restored.Nodes), len(restored.Edges))
	}
	// Next ID after restore must not collide with an existing one.
	c3 := restored.AddTarget("new.example.com", "")
	if restored.Node(c3.ID) == nil || c3.ID == root.ID || c3.ID == b.ID {
		t.Fatalf("restore produced a colliding/unknown ID %q", c3.ID)
	}
	if restored.Node(root.ID) == nil || !restored.Node(b.ID).Compromised {
		t.Fatalf("restored nodes lost identity/state")
	}
}

func TestMermaidDeterministic(t *testing.T) {
	c := NewChain()
	root := c.AddTarget("a.example.com", "web")
	c.Compromise(root.ID, AccessUser, "F-1")
	b, _, _ := c.Pivot(root.ID, "10.0.0.5", "db", "credential-reuse", "F-2", allowAll)
	c.Compromise(b.ID, AccessAdmin, "F-3")

	got := c.Mermaid()
	if !strings.HasPrefix(got, "graph LR\n") {
		t.Fatalf("missing mermaid header: %q", got)
	}
	for _, want := range []string{
		`n1["!web (a.example.com) [user]"]`,
		`n2["!db (10.0.0.5) [admin]"]`,
		"n1 -->|credential-reuse| n2",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("mermaid output missing %q in:\n%s", want, got)
		}
	}
	if NewChain().Mermaid() != "" {
		t.Fatalf("empty chain should render empty mermaid")
	}
}
