// Package attackchain models a pentest attack chain: a directed graph of hosts
// (nodes) and the lateral moves that reached them (edges), together with the
// scope gate that every pivot hop must pass.
//
// It closes the Core Impact "Network Map View + pivot-from-compromised-host"
// gap at the MODEL layer: it records that host B was reached THROUGH an
// already-compromised host A, and it refuses to add a pivot host that does not
// pass the engagement's scope gate. It does NOT itself execute anything — live
// routing of a command through a compromised node (and SOCKS tunneling) is a
// later slice that records its moves here.
//
// DESIGN PRINCIPLE: this package is a LEAF. It imports nothing from the
// xalgorix tree so both the agent (which owns scan state) and the reporting
// layer (which renders the chain) can depend on it without an import cycle —
// the same discipline internal/scopeguard follows. The scope gate is therefore
// injected as a ScopeFunc rather than imported, which also makes every scope
// rule here unit-testable with a stub gate and no live target.
package attackchain

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// AccessLevel is the highest level of access obtained on a host.
type AccessLevel string

const (
	// AccessNone marks a host that is known/reached but not compromised.
	AccessNone AccessLevel = ""
	// AccessUser is an unprivileged foothold (a normal user/session).
	AccessUser AccessLevel = "user"
	// AccessAdmin is a privileged foothold (root/Administrator/SYSTEM).
	AccessAdmin AccessLevel = "admin"
)

// NodeKind distinguishes an originally in-scope target from a host that was
// only reached by pivoting through a compromised node.
type NodeKind string

const (
	// NodeTarget is an originally in-scope target: a root of the chain.
	NodeTarget NodeKind = "target"
	// NodePivot is a host reached THROUGH a compromised node.
	NodePivot NodeKind = "pivot"
)

// Node is one host in the attack chain. All fields are exported and
// JSON-serializable so a Chain persists through the agent's execution
// checkpoint with no extra plumbing.
type Node struct {
	ID           string      `json:"id"`
	Host         string      `json:"host"`
	Label        string      `json:"label,omitempty"`
	Kind         NodeKind    `json:"kind"`
	Access       AccessLevel `json:"access,omitempty"`
	Compromised  bool        `json:"compromised,omitempty"`
	Via          string      `json:"via,omitempty"` // finding id / technique that established the foothold
	Notes        string      `json:"notes,omitempty"`
	DiscoveredAt time.Time   `json:"discovered_at,omitempty"`
}

// Edge records how a host was reached: a lateral move FROM a compromised node
// TO another host.
type Edge struct {
	From      string    `json:"from"`   // source node ID (the compromised host the move launched from)
	To        string    `json:"to"`     // destination node ID (the host reached)
	Method    string    `json:"method"` // how the hop was made (credential-reuse, web-rce, ssh-key, tunnel, ...)
	FindingID string    `json:"finding_id,omitempty"`
	CreatedAt time.Time `json:"created_at,omitempty"`
}

// Chain is the attack-chain graph for a scan.
type Chain struct {
	Nodes []*Node `json:"nodes"`
	Edges []*Edge `json:"edges"`
}

// ScopeFunc validates that host may be reached/acted upon as a pivot hop. It
// returns a non-nil error — the human-readable refusal reason — when the host
// is out of scope (the operator's own machine/listener, or outside the
// engagement boundary). A nil return means the hop is allowed. Chain.Pivot
// calls it on EVERY hop, so each hop is re-validated independently.
type ScopeFunc func(host string) error

// Common errors Pivot returns; callers can match with errors.Is.
var (
	// ErrUnknownSource is returned when the source node ID does not exist.
	ErrUnknownSource = errors.New("attackchain: unknown source node")
	// ErrSourceNotCompromised is returned when pivoting from a host that has
	// not been compromised — you cannot launch a follow-on action from a host
	// you do not hold.
	ErrSourceNotCompromised = errors.New("attackchain: source node is not compromised")
	// ErrEmptyHost is returned when a blank host is supplied.
	ErrEmptyHost = errors.New("attackchain: empty host")
)

// NewChain returns an empty chain with initialized slices.
func NewChain() *Chain {
	return &Chain{Nodes: []*Node{}, Edges: []*Edge{}}
}

// Empty reports whether the chain has no nodes.
func (c *Chain) Empty() bool {
	return c == nil || len(c.Nodes) == 0
}

// normHost lowercases and trims a host for identity comparison. The raw form is
// preserved on the node; only lookup/dedup uses the normalized form.
func normHost(host string) string {
	return strings.ToLower(strings.TrimSpace(host))
}

// nextID returns a restore-safe node ID derived from the current node count, so
// IDs survive a JSON round-trip through the checkpoint (an unexported counter
// would reset to zero on restore and collide).
func (c *Chain) nextID() string {
	return fmt.Sprintf("n%d", len(c.Nodes)+1)
}

// Node returns the node with the given ID, or nil.
func (c *Chain) Node(id string) *Node {
	if c == nil {
		return nil
	}
	for _, n := range c.Nodes {
		if n.ID == id {
			return n
		}
	}
	return nil
}

// NodeByHost returns the first node whose host matches (case-insensitively), or
// nil.
func (c *Chain) NodeByHost(host string) *Node {
	if c == nil {
		return nil
	}
	h := normHost(host)
	if h == "" {
		return nil
	}
	for _, n := range c.Nodes {
		if normHost(n.Host) == h {
			return n
		}
	}
	return nil
}

// AddTarget adds (or returns the existing) root target node for host. A target
// is an originally in-scope, already-authorized target, so it is NOT re-gated —
// only pivots are. Returns nil for a blank host.
func (c *Chain) AddTarget(host, label string) *Node {
	if c == nil {
		return nil
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return nil
	}
	if existing := c.NodeByHost(host); existing != nil {
		return existing
	}
	n := &Node{
		ID:           c.nextID(),
		Host:         host,
		Label:        label,
		Kind:         NodeTarget,
		DiscoveredAt: time.Now().UTC(),
	}
	c.Nodes = append(c.Nodes, n)
	return n
}

// Compromise marks a node as held and records the highest access obtained and
// the finding/technique that established the foothold. A later call never
// downgrades access. Returns false when the node ID is unknown.
func (c *Chain) Compromise(id string, access AccessLevel, via string) bool {
	n := c.Node(id)
	if n == nil {
		return false
	}
	n.Compromised = true
	if accessRank(access) > accessRank(n.Access) {
		n.Access = access
	}
	if via != "" {
		n.Via = via
	}
	return true
}

func accessRank(a AccessLevel) int {
	switch a {
	case AccessAdmin:
		return 2
	case AccessUser:
		return 1
	default:
		return 0
	}
}

// Pivot records a lateral move FROM an already-compromised node TO host, after
// re-validating host against the scope gate. It is the model-level expression
// of "run the next action from a compromised intermediate host".
//
// It (1) requires the source node to exist and be compromised, (2) calls
// scope(host) and refuses on any error — mutating nothing, so a rejected hop
// leaves the chain unchanged — and only then (3) adds (or reuses) a pivot node
// for host and appends the From->To edge.
//
// scope is REQUIRED: a nil gate is treated as "deny all" so a caller can never
// accidentally add an un-gated pivot.
func (c *Chain) Pivot(fromID, host, label, method, findingID string, scope ScopeFunc) (*Node, *Edge, error) {
	if c == nil {
		return nil, nil, errors.New("attackchain: nil chain")
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, nil, ErrEmptyHost
	}
	src := c.Node(fromID)
	if src == nil {
		return nil, nil, fmt.Errorf("%w: %q", ErrUnknownSource, fromID)
	}
	if !src.Compromised {
		return nil, nil, fmt.Errorf("%w: %q (%s)", ErrSourceNotCompromised, fromID, src.Host)
	}
	if scope == nil {
		return nil, nil, fmt.Errorf("attackchain: pivot to %q refused: no scope gate supplied", host)
	}
	if err := scope(host); err != nil {
		return nil, nil, fmt.Errorf("attackchain: pivot to %q out of scope: %w", host, err)
	}

	dst := c.NodeByHost(host)
	if dst == nil {
		dst = &Node{
			ID:           c.nextID(),
			Host:         host,
			Label:        label,
			Kind:         NodePivot,
			Via:          findingID,
			DiscoveredAt: time.Now().UTC(),
		}
		c.Nodes = append(c.Nodes, dst)
	}
	edge := &Edge{
		From:      src.ID,
		To:        dst.ID,
		Method:    method,
		FindingID: findingID,
		CreatedAt: time.Now().UTC(),
	}
	c.Edges = append(c.Edges, edge)
	return dst, edge, nil
}

// Roots returns the target (root) nodes, in insertion order.
func (c *Chain) Roots() []*Node {
	var out []*Node
	if c == nil {
		return out
	}
	for _, n := range c.Nodes {
		if n.Kind == NodeTarget {
			out = append(out, n)
		}
	}
	return out
}

// CompromisedNodes returns every held node, in insertion order.
func (c *Chain) CompromisedNodes() []*Node {
	var out []*Node
	if c == nil {
		return out
	}
	for _, n := range c.Nodes {
		if n.Compromised {
			out = append(out, n)
		}
	}
	return out
}

// outgoing returns the edges leaving node id.
func (c *Chain) outgoing(id string) []*Edge {
	var out []*Edge
	for _, e := range c.Edges {
		if e.From == id {
			out = append(out, e)
		}
	}
	return out
}

// Depth returns the longest hop distance from any root to any node (0 when the
// chain has only roots or is empty). Cycles are tolerated: each node is counted
// at most once along a path.
func (c *Chain) Depth() int {
	if c == nil || len(c.Nodes) == 0 {
		return 0
	}
	best := 0
	var walk func(id string, seen map[string]bool, d int)
	walk = func(id string, seen map[string]bool, d int) {
		if d > best {
			best = d
		}
		for _, e := range c.outgoing(id) {
			if seen[e.To] {
				continue
			}
			seen[e.To] = true
			walk(e.To, seen, d+1)
			delete(seen, e.To)
		}
	}
	for _, r := range c.Roots() {
		walk(r.ID, map[string]bool{r.ID: true}, 0)
	}
	return best
}

// PathTo returns a shortest hop path (as node IDs) from any root to the node
// with the given ID, or nil when the node is unreachable from a root. The
// starting root is included as the first element.
func (c *Chain) PathTo(id string) []string {
	if c == nil || c.Node(id) == nil {
		return nil
	}
	// Breadth-first from all roots at once.
	type qi struct {
		id   string
		path []string
	}
	seen := map[string]bool{}
	var queue []qi
	for _, r := range c.Roots() {
		if r.ID == id {
			return []string{r.ID}
		}
		seen[r.ID] = true
		queue = append(queue, qi{r.ID, []string{r.ID}})
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, e := range c.outgoing(cur.id) {
			if seen[e.To] {
				continue
			}
			next := append(append([]string{}, cur.path...), e.To)
			if e.To == id {
				return next
			}
			seen[e.To] = true
			queue = append(queue, qi{e.To, next})
		}
	}
	return nil
}

// Validate checks the chain's integrity: unique node IDs, non-empty hosts, and
// every edge referencing existing endpoints. It returns the first problem
// found, or nil.
func (c *Chain) Validate() error {
	if c == nil {
		return nil
	}
	ids := make(map[string]bool, len(c.Nodes))
	for _, n := range c.Nodes {
		if n == nil {
			return errors.New("attackchain: nil node")
		}
		if n.ID == "" {
			return fmt.Errorf("attackchain: node with empty ID (host %q)", n.Host)
		}
		if ids[n.ID] {
			return fmt.Errorf("attackchain: duplicate node ID %q", n.ID)
		}
		if strings.TrimSpace(n.Host) == "" {
			return fmt.Errorf("attackchain: node %q has empty host", n.ID)
		}
		ids[n.ID] = true
	}
	for i, e := range c.Edges {
		if e == nil {
			return fmt.Errorf("attackchain: nil edge at index %d", i)
		}
		if !ids[e.From] {
			return fmt.Errorf("attackchain: edge %d references unknown source %q", i, e.From)
		}
		if !ids[e.To] {
			return fmt.Errorf("attackchain: edge %d references unknown destination %q", i, e.To)
		}
	}
	return nil
}

// Mermaid renders the chain as a deterministic Mermaid flowchart string, ready
// for an interactive Network Map View or a report figure. Node order follows
// insertion; edge order follows insertion. Returns "" for an empty chain.
func (c *Chain) Mermaid() string {
	if c.Empty() {
		return ""
	}
	var b strings.Builder
	b.WriteString("graph LR\n")
	for _, n := range c.Nodes {
		label := n.Host
		if n.Label != "" {
			label = n.Label + " (" + n.Host + ")"
		}
		access := ""
		switch n.Access {
		case AccessAdmin:
			access = " [admin]"
		case AccessUser:
			access = " [user]"
		}
		marker := ""
		if n.Compromised {
			marker = "!"
		}
		fmt.Fprintf(&b, "  %s[\"%s%s%s\"]\n", n.ID, marker, mermaidEscape(label), access)
	}
	for _, e := range c.Edges {
		if e.Method != "" {
			fmt.Fprintf(&b, "  %s -->|%s| %s\n", e.From, mermaidEscape(e.Method), e.To)
		} else {
			fmt.Fprintf(&b, "  %s --> %s\n", e.From, e.To)
		}
	}
	return b.String()
}

// mermaidEscape neutralizes the few characters that break Mermaid node labels.
func mermaidEscape(s string) string {
	r := strings.NewReplacer(`"`, "'", "[", "(", "]", ")", "|", "/", "\n", " ")
	return r.Replace(s)
}

// SortNodesByID returns the node IDs sorted, a helper for deterministic
// rendering/tests independent of insertion order.
func (c *Chain) SortNodesByID() []string {
	ids := make([]string, 0, len(c.Nodes))
	for _, n := range c.Nodes {
		ids = append(ids, n.ID)
	}
	sort.Strings(ids)
	return ids
}
