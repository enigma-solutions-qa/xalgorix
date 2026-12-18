package proxy

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// destinationLog is a GuardedOptions.Destination that refuses the listed
// "host:port" names and records everything it was asked.
type destinationLog struct {
	mu      sync.Mutex
	asked   []string
	refused map[string]bool
}

func (d *destinationLog) check(destination string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.asked = append(d.asked, destination)
	if d.refused[destination] {
		return &DestinationRefusal{Reason: "the scan's authorization does not cover " + destination + "."}
	}
	return nil
}

func (d *destinationLog) all() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.asked...)
}

// The destination check is a policy on names (an engagement scope). It is asked
// once per request with the host:port the client named, before the address
// guard, and a destination it refuses is sent nothing.
func TestGuardedLocalAsksTheDestinationCheckByName(t *testing.T) {
	outside, outsideHits := countingServer(t, false, "OUT-OF-SCOPE")
	outsideTLS, outsideTLSHits := countingServer(t, true, "OUT-OF-SCOPE-TLS")
	inside, insideHits := countingServer(t, false, "in-scope")
	insideTLS, insideTLSHits := countingServer(t, true, "in-scope-tls")

	// The client names every server "localhost", so a check that was handed a
	// resolved address instead of the name would show up as 127.0.0.1 or ::1.
	outName := "localhost:" + serverPort(t, outside)
	outTLSName := "localhost:" + serverPort(t, outsideTLS)
	dest := &destinationLog{refused: map[string]bool{outName: true, outTLSName: true}}

	var guardAsked atomic.Int32
	g, err := StartGuardedLocal(nil, refuseAddresses(&guardAsked), GuardedOptions{Destination: dest.check})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close() })
	client := guardedClient(t, g)

	resp, err := client.Get("http://" + outName + "/x")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "the scan's authorization does not cover "+outName) ||
		!strings.Contains(string(body), "Nothing was sent to it") || !strings.Contains(string(body), "not from the target") {
		t.Fatalf("refused plain request: status=%d body=%q", resp.StatusCode, body)
	}
	wantTunnelRefused(t, client, "https://"+outTLSName+"/x")
	if outsideHits.Load() != 0 || outsideTLSHits.Load() != 0 {
		t.Fatalf("a refused destination was contacted: http=%d https=%d", outsideHits.Load(), outsideTLSHits.Load())
	}
	if guardAsked.Load() != 0 {
		t.Fatalf("the destination check must refuse before the address guard runs (guard asked %d times)", guardAsked.Load())
	}

	for _, target := range []string{
		"http://localhost:" + serverPort(t, inside) + "/ok",
		"https://localhost:" + serverPort(t, insideTLS) + "/ok",
	} {
		resp, err := client.Get(target)
		if err != nil {
			t.Fatalf("%s: %v", target, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.HasPrefix(string(body), "in-scope") {
			t.Fatalf("%s: status=%d body=%q", target, resp.StatusCode, body)
		}
	}
	if insideHits.Load() != 1 || insideTLSHits.Load() != 1 {
		t.Fatalf("allowed destination hits = %d/%d, want 1/1", insideHits.Load(), insideTLSHits.Load())
	}
	if guardAsked.Load() == 0 {
		t.Fatal("an allowed destination must still pass the address guard")
	}

	asked := dest.all()
	if len(asked) != 4 {
		t.Fatalf("the destination check is asked once per request, got %v", asked)
	}
	for _, a := range asked {
		if !strings.HasPrefix(a, "localhost:") {
			t.Fatalf("the destination check was handed %q, not the name the client asked for", a)
		}
	}
}

// The address guard keeps its say: a destination the name policy accepts is
// still refused when the guard refuses it, with the guard's own wording.
func TestGuardedLocalDestinationCheckDoesNotReplaceTheGuard(t *testing.T) {
	secret, secretHits := countingServer(t, false, "SECRET")
	dest := &destinationLog{}
	var asked atomic.Int32
	g, err := StartGuardedLocal(nil, refuseAddresses(&asked, serverHostPort(secret)), GuardedOptions{Destination: dest.check})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close() })
	wantForbidden(t, guardedClient(t, g), secret.URL+"/x")
	if secretHits.Load() != 0 {
		t.Fatal("the guarded destination was contacted")
	}
	if len(dest.all()) != 1 {
		t.Fatalf("destination check asked %v", dest.all())
	}
}

// The exempt address (the browser extension's own channel) is not a destination
// a page chose, so the name policy is not asked about it.
func TestGuardedLocalDestinationCheckSkipsTheExemptTunnel(t *testing.T) {
	bridge, bridgeHits := countingServer(t, true, "bridge")
	refuseEverything := func(string) error { return errors.New("not in scope") }
	g, err := StartGuardedLocal(nil, func(string) error { return nil },
		GuardedOptions{Exempt: []string{serverHostPort(bridge)}, Destination: refuseEverything})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close() })
	resp, err := guardedClient(t, g).Get(bridge.URL + "/ext")
	if err != nil {
		t.Fatalf("exempt tunnel: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || bridgeHits.Load() != 1 {
		t.Fatalf("exempt tunnel: status=%d hits=%d", resp.StatusCode, bridgeHits.Load())
	}
}
