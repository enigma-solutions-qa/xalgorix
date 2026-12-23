package reporting

import (
	"fmt"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/attackchain"
)

// This file is the report-side projection of an attack chain. The rendering
// LOGIC (summary + table rows) is kept here as pure functions so it can be unit
// tested independently of the PDF byte output; generate.go only lays the rows
// out on the page.

// AttackChainStats is a numeric summary of a chain.
type AttackChainStats struct {
	Hosts       int // total nodes
	Compromised int // nodes with a foothold
	Pivots      int // pivot (non-root) nodes
	Hops        int // lateral-movement edges
	Depth       int // longest hop distance from a root
}

// AttackChainSummary computes the numeric summary of a chain.
func AttackChainSummary(c *attackchain.Chain) AttackChainStats {
	var s AttackChainStats
	if c == nil {
		return s
	}
	s.Hosts = len(c.Nodes)
	s.Hops = len(c.Edges)
	s.Depth = c.Depth()
	for _, n := range c.Nodes {
		if n.Compromised {
			s.Compromised++
		}
		if n.Kind == attackchain.NodePivot {
			s.Pivots++
		}
	}
	return s
}

// AttackChainSummaryLine renders the summary as a single human sentence for the
// section intro.
func AttackChainSummaryLine(c *attackchain.Chain) string {
	s := AttackChainSummary(c)
	return fmt.Sprintf(
		"%d host(s) in the attack chain, %d compromised; %d pivot host(s) reached across %d lateral move(s) (max chain depth %d).",
		s.Hosts, s.Compromised, s.Pivots, s.Hops, s.Depth)
}

// AttackChainNodeRow is one row of the Hosts table.
type AttackChainNodeRow struct {
	Ref    string // stable node reference (the node ID)
	Host   string
	Kind   string // "Target" or "Pivot"
	Access string // "None" / "User" / "Admin"
	Via    string // finding/technique that established the foothold ("-" when none)
}

// AttackChainNodeRows projects a chain's nodes into table rows, in insertion
// order.
func AttackChainNodeRows(c *attackchain.Chain) []AttackChainNodeRow {
	if c == nil {
		return nil
	}
	rows := make([]AttackChainNodeRow, 0, len(c.Nodes))
	for _, n := range c.Nodes {
		rows = append(rows, AttackChainNodeRow{
			Ref:    n.ID,
			Host:   hostDisplay(n),
			Kind:   kindLabel(n.Kind),
			Access: accessLabel(n),
			Via:    dash(n.Via),
		})
	}
	return rows
}

// AttackChainHopRow is one row of the Lateral Movement table.
type AttackChainHopRow struct {
	From    string // source host (resolved from the edge's From ID)
	To      string // destination host
	Method  string
	Finding string // finding id that justifies the hop ("-" when none)
}

// AttackChainHopRows projects a chain's edges into table rows, in insertion
// order. Endpoint IDs are resolved to host names; an edge referencing an
// unknown node falls back to the raw ID so nothing is silently dropped.
func AttackChainHopRows(c *attackchain.Chain) []AttackChainHopRow {
	if c == nil {
		return nil
	}
	rows := make([]AttackChainHopRow, 0, len(c.Edges))
	for _, e := range c.Edges {
		rows = append(rows, AttackChainHopRow{
			From:    resolveHost(c, e.From),
			To:      resolveHost(c, e.To),
			Method:  dash(e.Method),
			Finding: dash(e.FindingID),
		})
	}
	return rows
}

func resolveHost(c *attackchain.Chain, id string) string {
	if n := c.Node(id); n != nil {
		return hostDisplay(n)
	}
	return id
}

// hostDisplay renders a node's host with its label when the label adds
// information.
func hostDisplay(n *attackchain.Node) string {
	if n == nil {
		return ""
	}
	if n.Label != "" && !strings.EqualFold(n.Label, n.Host) {
		return fmt.Sprintf("%s (%s)", n.Label, n.Host)
	}
	return n.Host
}

func kindLabel(k attackchain.NodeKind) string {
	switch k {
	case attackchain.NodeTarget:
		return "Target"
	case attackchain.NodePivot:
		return "Pivot"
	default:
		return string(k)
	}
}

func accessLabel(n *attackchain.Node) string {
	switch n.Access {
	case attackchain.AccessAdmin:
		return "Admin"
	case attackchain.AccessUser:
		return "User"
	default:
		if n.Compromised {
			return "Foothold"
		}
		return "None"
	}
}

func dash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
