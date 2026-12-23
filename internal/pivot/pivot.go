// Package pivot provides LIVE routing of a follow-on action through an
// already-compromised node of an attack chain (internal/attackchain), and the
// SOCKS tunnel transport that carries it.
//
// It is the slice-2 counterpart to the slice-1 model: slice 1 records that
// host B was reached THROUGH compromised host A and gates each hop at the
// model layer; this package actually opens a connection to a destination AS IF
// it originated from a compromised node, re-validating every destination
// through the same scope gate before the socket is used.
//
// SAFETY POSTURE — this package fails closed:
//   - Live routing is refused unless the operator opted in (Router.Allowed,
//     wired from config.AllowPivot / XALGORIX_ALLOW_PIVOT). Attack-chain
//     modelling/reporting never needs this; only the live transport does.
//   - A nil scope gate denies every dial (never "allow by default").
//   - The source node must exist and be Compromised — you cannot route from a
//     host you do not hold.
//   - The destination host is re-validated through the scope gate on EVERY
//     dial, after the address is known, so DNS-rebinding and per-connection
//     changes cannot slip a destination past the gate.
//
// Transports are LIVE handles (a tunnel over a node's session); they are kept
// in a Registry and are deliberately NOT part of the serialized attack chain.
package pivot

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/net/proxy"

	"github.com/xalgord/xalgorix/v4/internal/attackchain"
)

// Errors Router.DialVia returns; callers can match with errors.Is.
var (
	// ErrPivotDisabled means live pivoting is not opted in (fail closed).
	ErrPivotDisabled = errors.New("pivot: live pivoting is not enabled (set XALGORIX_ALLOW_PIVOT=true)")
	// ErrNoScopeGate means no scope gate was supplied, so every dial is denied.
	ErrNoScopeGate = errors.New("pivot: no scope gate supplied; refusing to route")
	// ErrUnknownNode means the source node ID is not in the chain.
	ErrUnknownNode = errors.New("pivot: unknown source node")
	// ErrNodeNotCompromised means the source host has no foothold to route from.
	ErrNodeNotCompromised = errors.New("pivot: source node is not compromised")
	// ErrNoTransport means no live transport is registered for the node.
	ErrNoTransport = errors.New("pivot: no transport registered for node")
	// ErrOutOfScope means the destination failed the scope gate.
	ErrOutOfScope = errors.New("pivot: destination out of scope")
)

// Transport opens a connection to addr AS IF it originated from a compromised
// node — e.g. through a SOCKS5 tunnel stood up over that node's session.
// network is "tcp"; addr is "host:port".
type Transport interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	// Describe returns a short, secret-free label for logs/reports.
	Describe() string
}

// Registry maps an attack-chain node ID to its live Transport. It is safe for
// concurrent use. Entries are live handles and are never persisted with the
// chain.
type Registry struct {
	mu         sync.RWMutex
	transports map[string]Transport
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{transports: make(map[string]Transport)}
}

// Set registers (or replaces) the transport for nodeID. A nil transport is a
// no-op so a caller cannot accidentally register "no route" as a route.
func (r *Registry) Set(nodeID string, t Transport) {
	if r == nil || nodeID == "" || t == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.transports[nodeID] = t
}

// Get returns the transport for nodeID.
func (r *Registry) Get(nodeID string) (Transport, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.transports[nodeID]
	return t, ok
}

// Remove drops the transport for nodeID (e.g. when a session dies).
func (r *Registry) Remove(nodeID string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.transports, nodeID)
}

// Router routes a follow-on action through a compromised node. It composes the
// opt-in approval gate (Allowed), the per-hop scope gate (Scope), the
// attack-chain model (Chain), and the live transports (Reg).
type Router struct {
	Chain   *attackchain.Chain
	Reg     *Registry
	Scope   attackchain.ScopeFunc // re-validated on every dial; nil denies all
	Allowed bool                  // operator opt-in; false refuses every route
}

// DialVia opens a connection to addr routed through node fromNodeID. It FAILS
// CLOSED, refusing (in order) unless: live pivoting is allowed, a scope gate is
// present, the node exists and is compromised, addr is a valid host:port, the
// scope gate passes for the destination host, and a transport is registered.
func (r *Router) DialVia(ctx context.Context, fromNodeID, network, addr string) (net.Conn, error) {
	if r == nil || !r.Allowed {
		return nil, ErrPivotDisabled
	}
	if r.Scope == nil {
		return nil, ErrNoScopeGate
	}
	node := r.Chain.Node(fromNodeID)
	if node == nil {
		return nil, fmt.Errorf("%w: %q", ErrUnknownNode, fromNodeID)
	}
	if !node.Compromised {
		return nil, fmt.Errorf("%w: %q (%s)", ErrNodeNotCompromised, fromNodeID, node.Host)
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("pivot: invalid destination %q: %w", addr, err)
	}
	if err := r.Scope(host); err != nil {
		return nil, fmt.Errorf("%w: %q via %s: %v", ErrOutOfScope, addr, node.Host, err)
	}
	t, ok := r.Reg.Get(fromNodeID)
	if !ok {
		return nil, fmt.Errorf("%w: %q (%s)", ErrNoTransport, fromNodeID, node.Host)
	}
	return t.DialContext(ctx, network, addr)
}

// DialerFor returns a DialContext-shaped function bound to fromNodeID, suitable
// for http.Transport.DialContext. The scope gate still runs per connection
// inside DialVia, so the dialer is as safe as a direct call.
func (r *Router) DialerFor(fromNodeID string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return r.DialVia(ctx, fromNodeID, network, addr)
	}
}

// SOCKS5Transport tunnels connections through a SOCKS5 proxy endpoint — the
// scanner-side end of a tunnel stood up over a compromised node's session.
type SOCKS5Transport struct {
	proxyAddr string
	dialer    proxy.ContextDialer
}

// NewSOCKS5Transport builds a transport that tunnels through the SOCKS5 proxy
// at proxyAddr ("host:port"). user/pass are optional (empty = no auth). The
// supplied forward dialer makes the connection TO the proxy endpoint; nil uses
// a default dialer with a bounded timeout.
func NewSOCKS5Transport(proxyAddr, user, pass string, forward proxy.Dialer) (*SOCKS5Transport, error) {
	if proxyAddr == "" {
		return nil, errors.New("pivot: empty SOCKS5 proxy address")
	}
	if forward == nil {
		forward = &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	}
	var auth *proxy.Auth
	if user != "" || pass != "" {
		auth = &proxy.Auth{User: user, Password: pass}
	}
	d, err := proxy.SOCKS5("tcp", proxyAddr, auth, forward)
	if err != nil {
		return nil, fmt.Errorf("pivot: build SOCKS5 dialer: %w", err)
	}
	cd, ok := d.(proxy.ContextDialer)
	if !ok {
		return nil, errors.New("pivot: SOCKS5 dialer does not support contexts")
	}
	return &SOCKS5Transport{proxyAddr: proxyAddr, dialer: cd}, nil
}

// DialContext dials addr through the SOCKS5 proxy.
func (t *SOCKS5Transport) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return t.dialer.DialContext(ctx, network, addr)
}

// Describe returns a secret-free label (proxy endpoint only, never credentials).
func (t *SOCKS5Transport) Describe() string {
	return "socks5://" + t.proxyAddr
}
