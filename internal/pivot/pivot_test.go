package pivot

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/attackchain"
)

func allowAll(string) error { return nil }

func denyHost(blocked string) attackchain.ScopeFunc {
	return func(host string) error {
		if strings.EqualFold(host, blocked) {
			return fmt.Errorf("host %q is out of scope", host)
		}
		return nil
	}
}

// mockTransport records the last addr it was asked to dial and connects to a
// fixed loopback listener instead, so a Router dial can be exercised without a
// real session or the scope-gated destination being the actual socket target.
type mockTransport struct {
	backend  string // loopback listener to actually connect to
	lastAddr atomic.Value
	calls    atomic.Int32
}

func (m *mockTransport) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	m.lastAddr.Store(addr)
	m.calls.Add(1)
	var d net.Dialer
	return d.DialContext(ctx, "tcp", m.backend)
}

func (m *mockTransport) Describe() string { return "mock" }

// bannerListener starts a loopback TCP server that writes banner to every
// connection and closes.
func bannerListener(t *testing.T, banner string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte(banner))
			c.Close()
		}
	}()
	return ln.Addr().String()
}

// compromisedChain returns a chain with one compromised target node.
func compromisedChain(t *testing.T) (*attackchain.Chain, string) {
	t.Helper()
	c := attackchain.NewChain()
	root := c.AddTarget("target.example.com", "web")
	c.Compromise(root.ID, attackchain.AccessUser, "F-rce")
	return c, root.ID
}

func TestRouterFailsClosed(t *testing.T) {
	chain, node := compromisedChain(t)
	reg := NewRegistry()
	reg.Set(node, &mockTransport{backend: bannerListener(t, "x")})

	ctx := context.Background()

	t.Run("disabled refuses", func(t *testing.T) {
		r := &Router{Chain: chain, Reg: reg, Scope: allowAll, Allowed: false}
		if _, err := r.DialVia(ctx, node, "tcp", "ok.example.com:80"); !errors.Is(err, ErrPivotDisabled) {
			t.Fatalf("want ErrPivotDisabled, got %v", err)
		}
	})

	t.Run("nil router refuses", func(t *testing.T) {
		var r *Router
		if _, err := r.DialVia(ctx, node, "tcp", "ok.example.com:80"); !errors.Is(err, ErrPivotDisabled) {
			t.Fatalf("want ErrPivotDisabled, got %v", err)
		}
	})

	t.Run("nil scope refuses", func(t *testing.T) {
		r := &Router{Chain: chain, Reg: reg, Scope: nil, Allowed: true}
		if _, err := r.DialVia(ctx, node, "tcp", "ok.example.com:80"); !errors.Is(err, ErrNoScopeGate) {
			t.Fatalf("want ErrNoScopeGate, got %v", err)
		}
	})

	t.Run("unknown node refuses", func(t *testing.T) {
		r := &Router{Chain: chain, Reg: reg, Scope: allowAll, Allowed: true}
		if _, err := r.DialVia(ctx, "ghost", "tcp", "ok.example.com:80"); !errors.Is(err, ErrUnknownNode) {
			t.Fatalf("want ErrUnknownNode, got %v", err)
		}
	})

	t.Run("uncompromised node refuses", func(t *testing.T) {
		c2 := attackchain.NewChain()
		known := c2.AddTarget("known.example.com", "") // not compromised
		r := &Router{Chain: c2, Reg: reg, Scope: allowAll, Allowed: true}
		if _, err := r.DialVia(ctx, known.ID, "tcp", "ok.example.com:80"); !errors.Is(err, ErrNodeNotCompromised) {
			t.Fatalf("want ErrNodeNotCompromised, got %v", err)
		}
	})

	t.Run("out-of-scope destination refuses", func(t *testing.T) {
		r := &Router{Chain: chain, Reg: reg, Scope: denyHost("evil.example.com"), Allowed: true}
		if _, err := r.DialVia(ctx, node, "tcp", "evil.example.com:80"); !errors.Is(err, ErrOutOfScope) {
			t.Fatalf("want ErrOutOfScope, got %v", err)
		}
	})

	t.Run("no transport refuses", func(t *testing.T) {
		r := &Router{Chain: chain, Reg: NewRegistry(), Scope: allowAll, Allowed: true}
		if _, err := r.DialVia(ctx, node, "tcp", "ok.example.com:80"); !errors.Is(err, ErrNoTransport) {
			t.Fatalf("want ErrNoTransport, got %v", err)
		}
	})

	t.Run("bad address refuses", func(t *testing.T) {
		r := &Router{Chain: chain, Reg: reg, Scope: allowAll, Allowed: true}
		if _, err := r.DialVia(ctx, node, "tcp", "no-port"); err == nil {
			t.Fatalf("want an error for a portless address")
		}
	})
}

func TestRouterDialsThroughTransportWhenAllowed(t *testing.T) {
	chain, node := compromisedChain(t)
	mt := &mockTransport{backend: bannerListener(t, "PIVOTED\n")}
	reg := NewRegistry()
	reg.Set(node, mt)
	r := &Router{Chain: chain, Reg: reg, Scope: allowAll, Allowed: true}

	conn, err := r.DialVia(context.Background(), node, "tcp", "internal-db.example.com:5432")
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer conn.Close()
	buf, _ := io.ReadAll(conn)
	if string(buf) != "PIVOTED\n" {
		t.Fatalf("unexpected banner: %q", buf)
	}
	// The scope gate saw the real destination, and the transport was asked for it.
	if got := mt.lastAddr.Load(); got != "internal-db.example.com:5432" {
		t.Fatalf("transport got addr %v", got)
	}
	if mt.calls.Load() != 1 {
		t.Fatalf("expected exactly one transport dial, got %d", mt.calls.Load())
	}
}

// A real HTTP request routed through a mock transport, using the public
// HTTPClient helper — proving a follow-on HTTP action runs "from" the node.
func TestHTTPClientRoutesThroughNode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "hello-from-pivot-target")
	}))
	defer srv.Close()
	backend := strings.TrimPrefix(srv.URL, "http://")

	chain, node := compromisedChain(t)
	reg := NewRegistry()
	reg.Set(node, &mockTransport{backend: backend})
	r := &Router{Chain: chain, Reg: reg, Scope: allowAll, Allowed: true}

	client := HTTPClient(r, node, 5*time.Second, false)
	// Any in-scope hostname: the mock transport redirects to the test backend.
	resp, err := client.Get("http://internal.example.com/status")
	if err != nil {
		t.Fatalf("pivoted GET failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "hello-from-pivot-target" {
		t.Fatalf("unexpected body: %q", body)
	}

	// When disabled, the same client refuses to connect (fail closed).
	disabled := HTTPClient(&Router{Chain: chain, Reg: reg, Scope: allowAll, Allowed: false}, node, 5*time.Second, false)
	if _, err := disabled.Get("http://internal.example.com/status"); err == nil {
		t.Fatalf("disabled pivot client should fail to connect")
	}
}

// TestSOCKS5TransportTunnels proves the SOCKS5 transport actually carries an
// HTTP request to a destination through a SOCKS5 proxy — all on loopback, no
// live target. The scope gate is intentionally not involved here (that is the
// Router's job, covered above); this checks the tunnel transport itself.
func TestSOCKS5TransportTunnels(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "through-the-tunnel")
	}))
	defer srv.Close()

	socksAddr := startSOCKS5(t)

	tr, err := NewSOCKS5Transport(socksAddr, "", "", nil)
	if err != nil {
		t.Fatalf("NewSOCKS5Transport: %v", err)
	}
	if !strings.HasPrefix(tr.Describe(), "socks5://") {
		t.Fatalf("Describe should not leak internals: %q", tr.Describe())
	}

	client := &http.Client{
		Transport: &http.Transport{DialContext: tr.DialContext},
		Timeout:   5 * time.Second,
	}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("GET through SOCKS5 failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "through-the-tunnel" {
		t.Fatalf("unexpected body through tunnel: %q", body)
	}

	if _, err := NewSOCKS5Transport("", "", "", nil); err == nil {
		t.Fatalf("empty proxy address should error")
	}
}

// startSOCKS5 starts a minimal no-auth SOCKS5 CONNECT proxy on loopback and
// returns its address. It handles the handshake golang.org/x/net/proxy
// produces (IPv4/domain/IPv6 CONNECT) and relays bytes both ways.
func startSOCKS5(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSOCKS5Conn(c)
		}
	}()
	return ln.Addr().String()
}

func serveSOCKS5Conn(c net.Conn) {
	defer c.Close()
	// Greeting: ver, nmethods, methods...
	head := make([]byte, 2)
	if _, err := io.ReadFull(c, head); err != nil || head[0] != 0x05 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	// Select "no auth".
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	// Request: ver, cmd, rsv, atyp, addr, port.
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		return
	}
	var host string
	switch req[3] {
	case 0x01: // IPv4
		b := make([]byte, 4)
		io.ReadFull(c, b)
		host = net.IP(b).String()
	case 0x03: // domain
		l := make([]byte, 1)
		io.ReadFull(c, l)
		b := make([]byte, int(l[0]))
		io.ReadFull(c, b)
		host = string(b)
	case 0x04: // IPv6
		b := make([]byte, 16)
		io.ReadFull(c, b)
		host = net.IP(b).String()
	default:
		return
	}
	portB := make([]byte, 2)
	if _, err := io.ReadFull(c, portB); err != nil {
		return
	}
	port := int(portB[0])<<8 | int(portB[1])
	dest := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	up, err := net.DialTimeout("tcp", dest, 5*time.Second)
	if err != nil {
		// Reply general failure.
		c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	// Success reply with a zero bound address.
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { io.Copy(up, c); done <- struct{}{} }()
	go func() { io.Copy(c, up); done <- struct{}{} }()
	<-done
}
