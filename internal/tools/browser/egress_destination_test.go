package browser

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The scan's browser sends everything through the egress guard. With a
// destination guard bound (the engagement scope of a gated scan), a destination
// the page names that the guard refuses is sent nothing, and the page is told
// why in the guard's own words. No browser is needed: a plain client stands in
// for Chromium.
func TestEgressGuardHoldsPageDestinationsToTheDestinationGuard(t *testing.T) {
	var outHits, inHits atomic.Int32
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		outHits.Add(1)
		_, _ = io.WriteString(w, "THIRD-PARTY")
	}))
	defer outside.Close()
	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		inHits.Add(1)
		_, _ = io.WriteString(w, "target page")
	}))
	defer inside.Close()

	inScope := "localhost:" + portOf(t, inside.URL)
	var asked []string
	dest := func(destination string) error {
		asked = append(asked, destination)
		if destination != inScope {
			return errors.New("the scan's authorization does not cover " + destination + ".")
		}
		return nil
	}
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("HTTPS_PROXY", "")
	g, err := startEgressGuard(nil, func(string) error { return nil }, dest, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close() })
	proxyURL, err := url.Parse(g.URL())
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 5 * time.Second}

	resp, err := client.Get("http://" + inScope + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "target page" {
		t.Fatalf("in-scope page: status=%d body=%q", resp.StatusCode, body)
	}

	third := "localhost:" + portOf(t, outside.URL)
	resp, err = client.Get("http://" + third + "/lib.js")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "the scan's authorization does not cover "+third) {
		t.Fatalf("out-of-scope subresource: status=%d body=%q", resp.StatusCode, body)
	}
	if outHits.Load() != 0 || inHits.Load() != 1 {
		t.Fatalf("hits: outside=%d inside=%d", outHits.Load(), inHits.Load())
	}
	if len(asked) != 2 || asked[0] != inScope || asked[1] != third {
		t.Fatalf("the destination guard was asked %v", asked)
	}

	// With no destination guard (a scan the request gate does not cover) the
	// egress guard behaves as before.
	g2, err := startEgressGuard(nil, func(string) error { return nil }, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g2.Close() })
	proxyURL2, _ := url.Parse(g2.URL())
	client2 := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL2)}, Timeout: 5 * time.Second}
	resp, err = client2.Get("http://" + third + "/lib.js")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || outHits.Load() != 1 {
		t.Fatalf("no destination guard: status=%d hits=%d", resp.StatusCode, outHits.Load())
	}
}
