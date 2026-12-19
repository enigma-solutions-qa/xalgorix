package engagement

import (
	"github.com/xalgord/xalgorix/v4/internal/capability"
	"github.com/xalgord/xalgorix/v4/internal/evidence"
)

// AttackPathViews builds the report-ready attack-path narratives from findings
// that carry pivots, by delegating to the internal/evidence graph (slice 11) and
// projecting its paths into AttackPathView. The caller (the web layer, which has
// the capability.Finding set before it is projected to reporting.Vuln) passes
// the result as Input.AttackPaths.
//
// It adds nothing the evidence graph did not derive: no path, no edge and no
// "via" reason appears here that the findings did not already assert through
// their pivots.
func AttackPathViews(findings []capability.Finding) []AttackPathView {
	g := evidence.Build(findings)
	paths := g.Paths()
	if len(paths) == 0 {
		return nil
	}
	// Index edges by (from,to) so each step can name the pivot reason that led to
	// it and whether the hop was lateral.
	type edgeInfo struct {
		reason  string
		lateral bool
	}
	edges := make(map[string]edgeInfo, len(g.Edges))
	for _, e := range g.Edges {
		edges[e.From+"\x00"+e.To] = edgeInfo{reason: e.Reason, lateral: e.Lateral}
	}

	out := make([]AttackPathView, 0, len(paths))
	for _, p := range paths {
		steps := make([]AttackPathStep, 0, len(p.Nodes))
		for i, n := range p.Nodes {
			step := AttackPathStep{
				CapabilityID: n.CapabilityID,
				Discipline:   n.Discipline,
				Target:       n.Target,
				Severity:     n.Severity,
				Title:        n.Title,
			}
			if i > 0 {
				if ei, ok := edges[p.Nodes[i-1].ID+"\x00"+n.ID]; ok {
					step.Via = ei.reason
					step.Lateral = ei.lateral
				}
			}
			steps = append(steps, step)
		}
		out = append(out, AttackPathView{Steps: steps, CrossDiscipline: p.CrossDiscipline})
	}
	return out
}
