package pivot

import (
	"crypto/tls"
	"net/http"
	"time"
)

// HTTPClient builds an *http.Client whose every connection is routed through
// the compromised node fromNodeID (via the router's transport), with the scope
// gate re-validated per connection inside Router.DialVia. This is how a
// follow-on HTTP action is "run from" a pivoted host.
//
// The client's transport has no proxy and no direct dialer other than the
// router's, so a request cannot silently fall back to a direct (non-pivoted)
// connection: if routing is refused (fail closed), the request errors.
//
// timeout bounds the whole request; tlsSkipVerify mirrors the scanner's usual
// posture for self-signed targets. router must be non-nil.
func HTTPClient(router *Router, fromNodeID string, timeout time.Duration, tlsSkipVerify bool) *http.Client {
	tr := &http.Transport{
		DialContext:       router.DialerFor(fromNodeID),
		ForceAttemptHTTP2: true,
		// No Proxy: a pivoted request must not take the scanner's own proxy
		// route, which would bypass the node entirely.
		Proxy: nil,
	}
	if tlsSkipVerify {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // self-signed targets, scanner posture
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}
