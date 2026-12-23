package agent

import (
	"fmt"

	"github.com/xalgord/xalgorix/v4/internal/attackchain"
	"github.com/xalgord/xalgorix/v4/internal/pivot"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
)

// PivotScopeGate returns the scope gate Chain.Pivot must pass before a pivot
// host is added to the attack chain. A pivot host MUST itself clear the same
// authorities a direct tool call clears, so lateral movement can never reach
// somewhere a direct request is refused:
//
//   - scopeguard.IsLocalOrListener — the host is not the operator's own machine,
//     loopback, unspecified, a local interface, or the dashboard's own
//     bind:port listener (the guard shouldBlockForOutOfScope applies to every
//     gated tool). This stops a pivot from being turned into a self-scan of the
//     operator's box.
//   - hostInTargetBoundary — the host lies inside the operator's engagement
//     boundary: not another port of a port-pinned target, and (in a single-host
//     scan) not a sibling subdomain of a different organization
//     (target_scope.go).
//
// Chain.Pivot calls the returned function on EVERY hop, so each hop is
// re-validated independently. The gate returns a non-nil error carrying the
// refusal reason; nil means the hop is in scope.
//
// This is the MODEL-layer gate. When live pivoting is wired, the underlying
// tool call (and the dial guard, checkDialAddr) still runs its own identical
// checks, so gating here adds defense in depth without creating a new bypass.
func (a *Agent) PivotScopeGate() attackchain.ScopeFunc {
	return func(host string) error {
		if host == "" {
			return fmt.Errorf("empty host")
		}
		if scopeguard.IsLocalOrListener(a.localGuard, host) {
			return fmt.Errorf("%q is the operator's machine, local network, or the dashboard's listener", host)
		}
		if !hostInTargetBoundary(a.state, host) {
			return fmt.Errorf("%q is outside the scan's target boundary", host)
		}
		return nil
	}
}

// PivotRegistry returns the per-agent registry of live pivot transports (SOCKS
// tunnels keyed by attack-chain node ID), creating it on first use. A
// post-exploitation executor registers a node's transport here once it has a
// session/tunnel to that host.
func (a *Agent) PivotRegistry() *pivot.Registry {
	if a.pivotReg == nil {
		a.pivotReg = pivot.NewRegistry()
	}
	return a.pivotReg
}

// PivotRouter returns a router that routes a follow-on action through a
// compromised attack-chain node. It is wired to FAIL CLOSED:
//
//   - Allowed is a.cfg.AllowPivot (XALGORIX_ALLOW_PIVOT): live routing is
//     refused unless the operator opted in — the approval gate for this
//     intrusive capability. The flag never widens scope.
//   - Scope is PivotScopeGate(), so every destination is re-validated through
//     the same local-machine + target-boundary authorities a direct tool call
//     clears, on every dial.
//   - Chain is this scan's attack chain; Reg holds the live transports.
//
// It returns nil when the scan has no attack chain to route through.
func (a *Agent) PivotRouter() *pivot.Router {
	if a == nil || a.state == nil || a.state.AttackChain == nil {
		return nil
	}
	allowed := a.cfg != nil && a.cfg.AllowPivot
	return &pivot.Router{
		Chain:   a.state.AttackChain,
		Reg:     a.PivotRegistry(),
		Scope:   a.PivotScopeGate(),
		Allowed: allowed,
	}
}
