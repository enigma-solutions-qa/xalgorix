# Attack Chain / Network Map — Design

Status: **slices 1 and 2 implemented.**
- Slice 1: data model + scope-gating + persistence + report rendering.
- Slice 2: live routing through a compromised node + SOCKS tunnel transport,
  behind an opt-in approval gate, every hop re-validated through the scope gate
  (fail closed) — see "Slice 2" below.

What is still out of scope: populating the chain and the live transports from a
real post-exploitation session (that is the sibling post-ex/credential-store
session's work), agent hooks that record footholds during a scan, and the
interactive Network Map View in the web UI (see "Remaining").

## Motivation

Core Impact's flagship differentiators over Xalgorix are its **Network Map View**
of an attack chain, **pivoting** (running a module from an already-compromised
intermediate host), and **SOCKS tunneling**. Xalgorix today scopes each scan to a
single target boundary (see `internal/agent/target_scope.go`) with no model of
"host B was reached *through* compromised host A", and the report has no
chain/graph surface.

This slice gives Xalgorix the **data model**, **scope enforcement for every
hop**, **persistence on scan state**, and a **report surface** for attack chains,
without yet wiring live execution through a compromised node. The result is
verifiable with unit tests and without any live target.

## Data model

A chain is a directed graph. Package `internal/attackchain` owns it as a **leaf
package** (it imports nothing from the Xalgorix tree), mirroring how
`internal/scopeguard` is a leaf so both the agent and the reporting layer can
depend on it without an import cycle.

- **Node = a host.** (`attackchain.Node`)
  - `ID` — stable, restore-safe (`n1`, `n2`, … assigned from the current node
    count so it survives a JSON round-trip through the execution checkpoint).
  - `Host` — host or `host:port`.
  - `Label` — human label (hostname/role).
  - `Kind` — `target` (an originally in-scope target: a chain root) or `pivot`
    (a host reached *through* a compromised node).
  - `Access` — highest access obtained: `""` (discovered, not compromised),
    `user`, or `admin` (root/Administrator/SYSTEM).
  - `Compromised` — a foothold/session exists on this host. Only a compromised
    node may be the *source* of a pivot hop.
  - `Via` — the finding id / technique that established the foothold (pivots).
  - `DiscoveredAt`.

- **Edge = how a host was reached.** (`attackchain.Edge`)
  - `From` / `To` — source and destination node IDs. `From` is the compromised
    intermediate host the follow-on action launched from; `To` is the host it
    reached.
  - `Method` — how the hop was made (`credential-reuse`, `web-rce`, `ssh-key`,
    `tunnel`, …). Free-form label, not an enum, so new techniques need no schema
    change.
  - `FindingID` — the finding that establishes/justifies the hop.
  - `CreatedAt`.

- **Chain** (`attackchain.Chain`) — `Nodes []*Node`, `Edges []*Edge`, with graph
  helpers: `Node(id)`, `NodeByHost`, `Roots` (target nodes), `CompromisedNodes`,
  `Depth` (longest hop distance from a root), `PathTo` (hops from a root to a
  node), `Validate` (integrity), `Empty`, and `Mermaid()` (a deterministic
  Mermaid graph string for the UI/report).

All fields are exported and JSON-serializable: the chain persists for free
through the existing execution checkpoint (below), and a node's `ID` is derived
from the node count rather than an unexported counter, so IDs are stable across a
save/restore.

## Routing a follow-on action through a compromised node

The single entry point is:

```go
func (c *Chain) Pivot(fromID, host, label, method, findingID string,
    scope ScopeFunc) (*Node, *Edge, error)
```

`Pivot` is the model-level expression of "run the next action *from* an
already-compromised host against `host`":

1. The source node `fromID` must exist and be `Compromised` — you cannot pivot
   from a host you do not hold.
2. `host` is **re-validated against the scope gate** (next section) *before* a
   node or edge is created. A refusal returns an error and mutates nothing.
3. On success, a `pivot` node for `host` is created (or reused if already known)
   and an edge `fromID → host` with `method` / `findingID` is appended.

When live execution lands (next slice), the executor records each successful
foothold and lateral move by calling `Pivot`, then routes the command through the
`From` host's session/tunnel. This slice only builds and gates the graph.

## Scope enforcement — every hop re-validated

**A pivot host must itself pass the scope gate**, exactly as the original target
did. `attackchain` stays a pure leaf and takes the gate as an injected function:

```go
// Returns a non-nil refusal reason when host is out of scope.
type ScopeFunc func(host string) error
```

The agent supplies the real gate via `(*Agent).PivotScopeGate()`
(`internal/agent/pivot_scope.go`), which composes the two existing authorities
and so inherits all of their hardening for free:

- **`scopeguard.IsLocalOrListener`** — the host must not be the operator's own
  machine, loopback, unspecified, a local interface, or the dashboard's own
  bind:port listener. This is the same guard
  `internal/agent/agent_guard.go#shouldBlockForOutOfScope` applies to every
  gated tool, so a pivot can never be turned into a self-scan of the operator's
  box.
- **`hostInTargetBoundary`** (`internal/agent/target_scope.go`) — the host must
  lie inside the operator's engagement boundary: not another port of a
  port-pinned target, and (in a single-host scan) not a sibling subdomain of a
  different organization.

Because `Pivot` calls `scope(host)` on **every** call, each hop is validated
independently — a three-hop chain A→B→C re-checks B and C separately. The gate is
the model's safety contract: it is the same boundary logic the live tool guards
already enforce, so when live pivoting is wired, the executor gates the hop at
the model layer *and* the underlying tool call is still independently gated by
`shouldBlockForOutOfScope` / `checkDialAddr`. Defense in depth, no new bypass.

Chain **roots** (`AddTarget`) are the configured, already-authorized targets and
are not re-gated; only pivots are.

## Persistence

The chain lives on `agent.ScanState.AttackChain` (`internal/agent/hooks.go`),
initialized by `NewScanState`. `ScanState` is already JSON-marshaled whole into
the execution checkpoint (`internal/agent/execution_checkpoint.go`:
`json.Marshal(executionCheckpoint{… a.state …})`), so the chain is saved and
restored with the rest of scan state across resumes with no extra plumbing.

## UI / report surface

The chain flows to the PDF report through the existing projection pipeline:

```
ScanState.AttackChain
  → web.ScanRecord.AttackChain           (persisted scan record)
  → web.toReportingScan                  (projection)
  → reporting.Scan.AttackChain
  → reporting.Generate                   (PDF)
```

`reporting.Generate` renders an **"Attack Chain / Network Map"** section when a
chain is present, mirroring the existing OWASP/PTES coverage tables in
`internal/reporting/generate.go`:

- a one-line summary (hosts, compromised count, pivot hops, max depth);
- a **Hosts** table (host, kind, access level, how compromised);
- a **Lateral Movement** table (from → to, method, via finding).

The pure, testable rendering logic (`AttackChainSummary`, `AttackChainNodeRows`,
`AttackChainHopRows`) lives in `internal/reporting/attackchain.go` and is unit
tested independently of PDF byte output. `attackchain.Chain.Mermaid()` provides a
ready graph string for a future interactive Network Map View in the web UI.

> First-slice wiring note: the `AttackChain` field is plumbed end-to-end through
> `ScanRecord` → `reporting.Scan` and rendered, and the renderers are unit
> tested with synthetic chains. **Populating** `ScanRecord.AttackChain` from live
> scan state is deferred to the next slice (it requires the agent to record
> footholds/hops during execution, which is the live-pivot work).

## Slice 2 (live pivot execution) — implemented

Package `internal/pivot` adds the live transport and routing, built on the
slice-1 model:

- **Transport abstraction** — `pivot.Transport` opens a connection to a
  destination AS IF it originated from a compromised node. It is a live handle,
  deliberately NOT part of the serialized chain, kept in a `pivot.Registry`
  keyed by node ID (a post-exploitation executor registers a node's transport
  once it has a session there).
- **SOCKS tunneling** — `pivot.SOCKS5Transport` carries connections through a
  SOCKS5 proxy endpoint (the scanner-side end of a tunnel over a node's
  session), built on `golang.org/x/net/proxy`. `Describe()` is secret-free.
- **Router** — `pivot.Router.DialVia` / `DialerFor` / `HTTPClient` route a
  follow-on action through a node. It **fails closed**, refusing unless, in
  order: live pivoting is opted in; a scope gate is present (nil denies all);
  the source node exists and is `Compromised`; the destination parses; the
  **scope gate passes for the destination host on this dial**; and a transport
  is registered. `HTTPClient` sets no proxy and no fallback dialer, so a refused
  route errors rather than silently taking a direct connection.
- **Per-hop re-validation** — the scope gate runs inside `DialVia` on every
  connection, after the address is known, so DNS-rebinding and per-connection
  changes cannot slip a destination past the gate. The gate is
  `(*Agent).PivotScopeGate()` — the same local-machine + target-boundary
  authorities a direct tool call clears.
- **Approval gate** — live routing is gated behind the opt-in
  `config.AllowPivot` (`XALGORIX_ALLOW_PIVOT`, default false), mirroring
  `AllowLocalTargets`: an intrusive capability, off by default, fails closed.
  The flag gates only the live transport — attack-chain modelling/reporting and
  the scope gate are unaffected, and the flag never widens scope.
- **Agent wiring** — `(*Agent).PivotRouter()` composes the chain, the live
  registry (`PivotRegistry()`), the scope gate, and `cfg.AllowPivot`.

Tested without a live target: the Router's fail-closed matrix uses a mock
transport; the SOCKS transport is exercised against a minimal in-process
loopback SOCKS5 server; `HTTPClient` is driven end to end through the mock.

## Remaining (following slice)

1. **Session store on compromised nodes** — the sibling post-exploitation /
   credential-store session owns the real session/credential handles. When a
   foothold is established it should build the matching `pivot.Transport` (SOCKS
   tunnel over that session) and `PivotRegistry().Set(nodeID, transport)`; the
   node's `Via` should reference that store rather than duplicating it.
2. **Agent recording** — hooks that call `Chain.Compromise` / `Chain.Pivot`
   whenever a foothold or lateral move is confirmed, and that populate
   `ScanRecord.AttackChain` from `ScanState.AttackChain` at the same safe points
   as `publishAssessmentSnapshot`.
3. **Pivoted command routing beyond HTTP** — route `internal/tools/terminal`
   command traffic (not just HTTP) through a node's transport where a tool
   supports a proxy/dial override.
4. **Interactive Network Map View** — render `Chain.Mermaid()` (or the node/edge
   JSON) in the web dashboard, matching Core Impact's map.
