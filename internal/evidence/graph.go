// Package evidence builds the attack-path graph across findings: the ordered,
// evidence-backed chains the revamp calls for and that the reporting engine does
// not produce. The reporting engine already correlates findings by identity
// (duplicate) and by asset (same-asset) — both FLAT groupings. This package adds
// the DIRECTED relationship: finding A "enables" finding B when A offers a Pivot
// to the capability that produced B. Walking those edges yields attack paths,
// and a path whose findings come from more than one discipline is a
// cross-discipline narrative.
//
// It is additive and derives entirely from existing data (capability.Finding's
// CapabilityID + Pivots); it invents no relationships that the findings do not
// already assert.
package evidence

import (
	"sort"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/capability"
)

// Node is one finding in the graph.
type Node struct {
	ID           string `json:"id"` // synthesized stable key (findings carry no id)
	CapabilityID string `json:"capability_id"`
	Discipline   string `json:"discipline"` // the capability id's discipline prefix
	Target       string `json:"target"`
	Severity     string `json:"severity"`
	Title        string `json:"title"`
}

// Edge is a directed "enables" relationship: From offers a pivot to the
// capability that produced To.
type Edge struct {
	From   string `json:"from"`   // node id
	To     string `json:"to"`     // node id
	Reason string `json:"reason"` // the pivot's reason
	Lateral bool  `json:"lateral,omitempty"` // true when the target changed along the edge
}

// Graph is the attack-path graph.
type Graph struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}

func disciplineOf(capID string) string {
	if i := strings.IndexByte(capID, '.'); i > 0 {
		return capID[:i]
	}
	return capID
}

func nodeKey(f capability.Finding) string {
	return f.CapabilityID + "|" + f.Target + "|" + f.Title
}

// Build constructs the attack-path graph from a set of findings. An edge A->B is
// added when finding A offers a Pivot whose CapabilityID equals finding B's
// producing CapabilityID. Self-edges are skipped; duplicate edges are elided.
func Build(findings []capability.Finding) Graph {
	var g Graph
	// Index nodes by synthesized id, and group node ids by producing capability.
	byCap := map[string][]int{} // capabilityID -> indices into g.Nodes
	keySeen := map[string]int{}  // node key -> node index
	for _, f := range findings {
		k := nodeKey(f)
		if _, ok := keySeen[k]; ok {
			continue // same finding seen twice; one node
		}
		idx := len(g.Nodes)
		g.Nodes = append(g.Nodes, Node{
			ID:           k,
			CapabilityID: f.CapabilityID,
			Discipline:   disciplineOf(f.CapabilityID),
			Target:       f.Target,
			Severity:     f.Severity,
			Title:        f.Title,
		})
		keySeen[k] = idx
		byCap[f.CapabilityID] = append(byCap[f.CapabilityID], idx)
	}
	// Edges from pivots.
	edgeSeen := map[string]bool{}
	for _, f := range findings {
		fromIdx, ok := keySeen[nodeKey(f)]
		if !ok {
			continue
		}
		from := g.Nodes[fromIdx]
		for _, p := range f.Pivots {
			for _, toIdx := range byCap[p.CapabilityID] {
				if toIdx == fromIdx {
					continue // no self-edge
				}
				to := g.Nodes[toIdx]
				ek := from.ID + "\x00" + to.ID
				if edgeSeen[ek] {
					continue
				}
				edgeSeen[ek] = true
				g.Edges = append(g.Edges, Edge{
					From:    from.ID,
					To:      to.ID,
					Reason:  p.Reason,
					Lateral: from.Target != "" && to.Target != "" && from.Target != to.Target,
				})
			}
		}
	}
	return g
}

// Path is an ordered attack path through the graph.
type Path struct {
	Nodes           []Node `json:"nodes"`
	CrossDiscipline bool   `json:"cross_discipline"`
}

const (
	maxPathDepth = 16  // guard against pathological depth
	maxPaths     = 200 // guard against exponential blow-up
)

// Paths returns the maximal attack paths through the graph (each ending at a
// node with no outgoing edge, or where continuing would revisit a node), longest
// first. A path spanning more than one discipline is flagged CrossDiscipline.
// Cycles are broken by a per-path visited set, so the walk always terminates.
func (g Graph) Paths() []Path {
	adj := map[string][]string{}
	indeg := map[string]int{}
	nodeByID := map[string]Node{}
	for _, n := range g.Nodes {
		nodeByID[n.ID] = n
		if _, ok := indeg[n.ID]; !ok {
			indeg[n.ID] = 0
		}
	}
	for _, e := range g.Edges {
		adj[e.From] = append(adj[e.From], e.To)
		indeg[e.To]++
	}
	// Sources: in-degree 0. If a pure cycle leaves none, every node is a source
	// (so a cyclic cluster still yields paths).
	var sources []string
	for _, n := range g.Nodes {
		if indeg[n.ID] == 0 {
			sources = append(sources, n.ID)
		}
	}
	if len(sources) == 0 {
		for _, n := range g.Nodes {
			sources = append(sources, n.ID)
		}
	}
	sort.Strings(sources)

	var out []Path
	var walk func(id string, acc []string, visited map[string]bool)
	walk = func(id string, acc []string, visited map[string]bool) {
		if len(out) >= maxPaths {
			return
		}
		acc = append(acc, id)
		visited[id] = true
		extended := false
		if len(acc) < maxPathDepth {
			for _, nxt := range adj[id] {
				if visited[nxt] {
					continue
				}
				extended = true
				// copy visited for each branch
				v2 := make(map[string]bool, len(visited))
				for k := range visited {
					v2[k] = true
				}
				walk(nxt, append([]string(nil), acc...), v2)
			}
		}
		if !extended && len(acc) >= 2 { // a maximal path of at least one edge
			nodes := make([]Node, len(acc))
			discs := map[string]bool{}
			for i, nid := range acc {
				nodes[i] = nodeByID[nid]
				discs[nodes[i].Discipline] = true
			}
			out = append(out, Path{Nodes: nodes, CrossDiscipline: len(discs) > 1})
		}
	}
	for _, s := range sources {
		walk(s, nil, map[string]bool{})
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].Nodes) > len(out[j].Nodes) })
	return out
}
