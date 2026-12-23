package agent

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/attackchain"
	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/pivot"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
)

func TestPivotScopeGate(t *testing.T) {
	a := &Agent{
		localGuard: scopeguard.Config{},
		targets:    []string{"https://target.example.com:9000"},
		state: &ScanState{
			ScanTargets: []string{"https://target.example.com:9000"},
		},
	}
	gate := a.PivotScopeGate()

	cases := []struct {
		name        string
		host        string
		wantErr     bool
		errFragment string
	}{
		{"in-scope public host", "scanme.example.org", false, ""},
		{"loopback is the operator's machine", "127.0.0.1", true, "operator's machine"},
		{"localhost is the operator's machine", "localhost", true, "operator's machine"},
		{"unpinned port of a port-pinned target", "target.example.com:81", true, "target boundary"},
		{"the pinned port is in scope", "target.example.com:9000", false, ""},
		{"empty host", "", true, "empty host"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := gate(tc.host)
			if tc.wantErr != (err != nil) {
				t.Fatalf("gate(%q) err = %v, wantErr = %v", tc.host, err, tc.wantErr)
			}
			if err != nil && tc.errFragment != "" && !strings.Contains(err.Error(), tc.errFragment) {
				t.Fatalf("gate(%q) error %q does not contain %q", tc.host, err, tc.errFragment)
			}
		})
	}
}

// The gate wired into Chain.Pivot refuses an out-of-scope hop end to end and
// leaves the chain unchanged.
func TestPivotScopeGateWiredIntoChain(t *testing.T) {
	a := &Agent{
		localGuard: scopeguard.Config{},
		targets:    []string{"https://target.example.com"},
		state:      &ScanState{ScanTargets: []string{"https://target.example.com"}, AttackChain: attackchain.NewChain()},
	}
	chain := a.state.AttackChain
	root := chain.AddTarget("target.example.com", "web")
	chain.Compromise(root.ID, attackchain.AccessUser, "F-rce")

	// A hop to the operator's own box is refused.
	if _, _, err := chain.Pivot(root.ID, "127.0.0.1", "", "cred", "F-1", a.PivotScopeGate()); err == nil {
		t.Fatalf("expected the gate to refuse a loopback pivot")
	}
	if len(chain.Nodes) != 1 || len(chain.Edges) != 0 {
		t.Fatalf("refused pivot mutated the chain: %d nodes, %d edges", len(chain.Nodes), len(chain.Edges))
	}

	// A hop to an in-scope internal host is allowed.
	if _, _, err := chain.Pivot(root.ID, "scanme.example.org", "db", "cred", "F-2", a.PivotScopeGate()); err != nil {
		t.Fatalf("expected the gate to allow an in-scope pivot, got %v", err)
	}
	if len(chain.Nodes) != 2 || len(chain.Edges) != 1 {
		t.Fatalf("allowed pivot did not extend the chain: %d nodes, %d edges", len(chain.Nodes), len(chain.Edges))
	}
}

func TestPivotRouterWiring(t *testing.T) {
	// No chain → nil router.
	if (&Agent{state: &ScanState{}}).PivotRouter() != nil {
		t.Fatalf("router should be nil without an attack chain")
	}

	mk := func(allow bool) *Agent {
		return &Agent{
			cfg:        &config.Config{AllowPivot: allow},
			localGuard: scopeguard.Config{},
			targets:    []string{"https://target.example.com"},
			state: &ScanState{
				ScanTargets: []string{"https://target.example.com"},
				AttackChain: attackchain.NewChain(),
			},
		}
	}

	// Disabled: Allowed is false and the router fails closed.
	a := mk(false)
	r := a.PivotRouter()
	if r == nil || r.Allowed {
		t.Fatalf("expected a non-nil, not-allowed router, got %+v", r)
	}
	root := a.state.AttackChain.AddTarget("target.example.com", "")
	a.state.AttackChain.Compromise(root.ID, attackchain.AccessUser, "F-1")
	if _, err := r.DialVia(context.Background(), root.ID, "tcp", "in-scope.example.org:80"); !errors.Is(err, pivot.ErrPivotDisabled) {
		t.Fatalf("disabled router should refuse, got %v", err)
	}

	// Enabled: the scope gate from PivotScopeGate() is wired in — a loopback
	// destination is refused as out of scope, no transport needed.
	a2 := mk(true)
	r2 := a2.PivotRouter()
	if !r2.Allowed {
		t.Fatalf("expected an allowed router")
	}
	root2 := a2.state.AttackChain.AddTarget("target.example.com", "")
	a2.state.AttackChain.Compromise(root2.ID, attackchain.AccessUser, "F-1")
	if _, err := r2.DialVia(context.Background(), root2.ID, "tcp", "127.0.0.1:22"); !errors.Is(err, pivot.ErrOutOfScope) {
		t.Fatalf("enabled router should refuse a loopback destination via the scope gate, got %v", err)
	}
}
