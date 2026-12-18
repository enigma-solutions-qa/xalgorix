package enforce

import (
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/engagement"
)

// Every destination is a non-resolvable ".invalid" name and nothing here sends a
// request: the request gate decides from the destinations it is given.

func httpReq(tool string, dests ...string) RequestCall {
	return RequestCall{Tool: tool, Kind: RequestHTTPID, Destinations: dests}
}

func judgeReq(enf *Enforcement, c RequestCall, summary string) RequestVerdict {
	v := enf.JudgeRequest(c)
	enf.AuditRequest(c, summary, "ctx-1", v)
	return v
}

// The acceptance pair: with no authorized engagement a request that reaches a
// target is refused with a reason and an audit entry.
func TestRequestNoEngagementIsRefusedAndAudited(t *testing.T) {
	enf, sink := shellEnf(nil)

	v := judgeReq(enf, httpReq("http_request", "https://victim.invalid/login"), "GET https://victim.invalid/login")
	if v.Allowed || !strings.Contains(v.Reason, "no authorized engagement covers this scan") ||
		!strings.Contains(v.Reason, "http_request") || !strings.Contains(v.Reason, "victim.invalid") {
		t.Fatalf("no engagement: allowed=%v reason=%q", v.Allowed, v.Reason)
	}
	recs := sink.Records()
	if len(recs) != 1 {
		t.Fatalf("audit records = %d, want 1: %+v", len(recs), recs)
	}
	r := recs[0]
	if r.Capability != RequestHTTPID || r.Tool != "http_request" || r.Discipline != "request" || r.Action != "refuse" ||
		r.Status != "refused" || r.Executed || r.Target != "https://victim.invalid/login" || r.ScanID != "scan-1" ||
		r.EngagementID != "" || r.ContextID != "ctx-1" || r.Mode != "active" || r.Effect != "unclassified" ||
		len(r.Argv) != 1 || r.Argv[0] != "GET https://victim.invalid/login" || r.Time.IsZero() {
		t.Fatalf("refusal audit record: %+v", r)
	}

	// A call that names no destination of its own (a click in the open page)
	// needs the engagement all the same.
	v = enf.JudgeRequest(RequestCall{Tool: "browser_action", Kind: RequestBrowserID})
	if v.Allowed || !strings.Contains(v.Reason, "no authorized engagement") {
		t.Fatalf("destination-less call with no engagement: %+v", v)
	}

	// A nil Enforcement denies, and auditing through it does not panic.
	var none *Enforcement
	if v := none.JudgeRequest(httpReq("http_request", "https://victim.invalid/")); v.Allowed {
		t.Fatal("a nil Enforcement allowed a request")
	}
	none.AuditRequest(httpReq("http_request"), "x", "", RequestVerdict{})
}

func TestRequestScopeExclusionsAndPortPins(t *testing.T) {
	eng := activeEngagement(t, "eng-r", []string{"lab.invalid", "*.apps.invalid", "pinned.invalid:8443"}, "admin.apps.invalid")
	enf, sink := shellEnf(eng)

	allowed := []string{
		"https://lab.invalid/",
		"http://lab.invalid:8080/a?b=c",
		"https://shop.apps.invalid/cart",
		"https://pinned.invalid:8443/",
		"lab.invalid:443", // host:port, as the browser's egress proxy names a destination
	}
	for _, d := range allowed {
		if v := judgeReq(enf, httpReq("http_request", d), "GET "+d); !v.Allowed || v.Reason != "" {
			t.Errorf("%s: want allowed, got %q", d, v.Reason)
		}
	}
	recs := sink.Records()
	if len(recs) != len(allowed) {
		t.Fatalf("audit records = %d, want %d", len(recs), len(allowed))
	}
	if r := recs[0]; r.Action != "allow" || r.Status != "allowed" || !r.Executed || r.EngagementID != "eng-r" ||
		!strings.Contains(r.Reason, "authorized by engagement eng-r") || r.Target != "https://lab.invalid/" {
		t.Fatalf("release audit record: %+v", r)
	}

	refused := map[string]string{
		"https://elsewhere.invalid/":       "outside the authorized scope of engagement eng-r",
		"https://admin.apps.invalid/":      "excluded from the engagement scope",
		"https://pinned.invalid/":          "port 443 is not one the scope allows",
		"http://pinned.invalid:9000/":      "port 9000 is not one the scope allows",
		"https://lab.invalid.evil.invalid": "outside the authorized scope",
		"elsewhere.invalid:443":            "outside the authorized scope",
		// userinfo that reads as the in-scope host: every reading must be in scope.
		"https://lab.invalid@elsewhere.invalid/": "outside the authorized scope",
	}
	for d, want := range refused {
		v := enf.JudgeRequest(httpReq("send_request", d))
		if v.Allowed || !strings.Contains(v.Reason, want) {
			t.Errorf("%s: allowed=%v reason=%q, want %q", d, v.Allowed, v.Reason, want)
		}
		if v.Target != d {
			t.Errorf("%s: verdict target = %q", d, v.Target)
		}
	}

	// Every destination of a call must be in scope: one bad one refuses it.
	v := enf.JudgeRequest(RequestCall{Tool: "browser_action", Kind: RequestBrowserID,
		Destinations: []string{"https://lab.invalid/", "http://proxy.elsewhere.invalid:8080"}})
	if v.Allowed || v.Target != "http://proxy.elsewhere.invalid:8080" {
		t.Fatalf("mixed destinations: %+v", v)
	}

	// With a valid engagement a destination-less call runs.
	if v := enf.JudgeRequest(RequestCall{Tool: "page_agent", Kind: RequestBrowserID}); !v.Allowed {
		t.Fatalf("destination-less call under a valid engagement: %q", v.Reason)
	}
}

func TestRequestUnreadableAndForbiddenAreRefusedUnderAnyEngagement(t *testing.T) {
	eng := activeEngagement(t, "eng-u", []string{"lab.invalid"})
	enf, sink := shellEnf(eng)

	c := RequestCall{Tool: "send_request", Kind: RequestHTTPID, Unreadable: "its URL is not an absolute http(s) URL"}
	v := judgeReq(enf, c, "GET lab.invalid/x")
	if v.Allowed || v.Mode != "unreadable" || !strings.Contains(v.Reason, "whatever its engagement says") {
		t.Fatalf("unreadable: %+v", v)
	}

	f := RequestCall{Tool: "str_replace_editor", Kind: RequestFileID, Destinations: []string{"/work/.curlrc"},
		Forbidden: "it writes /work/.curlrc, a client configuration file"}
	v = judgeReq(enf, f, "str_replace_editor create /work/.curlrc")
	if v.Allowed || !strings.Contains(v.Reason, ".curlrc") {
		t.Fatalf("forbidden: %+v", v)
	}

	recs := sink.Records()
	if len(recs) != 2 || recs[0].Mode != "unreadable" || recs[0].Action != "refuse" ||
		recs[1].Capability != RequestFileID || recs[1].Target != "/work/.curlrc" || recs[1].Action != "refuse" {
		t.Fatalf("audit trail: %+v", recs)
	}
}

func TestRequestOwnMachinePassiveAndInvalidEngagements(t *testing.T) {
	eng := activeEngagement(t, "eng-o", []string{"lab.invalid", "127.0.0.1"})
	enf, _ := shellEnf(eng)
	enf.LocalGuard = func(target string) bool { return strings.Contains(target, "127.0.0.1") }
	if v := enf.JudgeRequest(httpReq("http_request", "http://127.0.0.1:9137/api/scan")); v.Allowed ||
		!strings.Contains(v.Reason, "operator's own machine") {
		t.Fatalf("the operator's machine, although the scope names it: %+v", v)
	}

	// The passive floor: when the gate is asked on a passive scan it refuses.
	enf.Passive = func() bool { return true }
	if v := enf.JudgeRequest(httpReq("http_request", "https://lab.invalid/")); v.Allowed || !strings.Contains(v.Reason, "passive-only scan") {
		t.Fatalf("passive scan: %+v", v)
	}
	enf.Passive = nil

	passive := activeEngagement(t, "eng-p", []string{"lab.invalid"})
	passive.Mode = "passive"
	penf, _ := shellEnf(passive)
	if v := penf.JudgeRequest(httpReq("http_request", "https://lab.invalid/")); v.Allowed || !strings.Contains(v.Reason, "engagement eng-p is passive-only") {
		t.Fatalf("passive engagement: %+v", v)
	}

	unauth := activeEngagement(t, "eng-n", []string{"lab.invalid"})
	unauth.Authorization = nil
	uenf, _ := shellEnf(unauth)
	if v := uenf.JudgeRequest(httpReq("http_request", "https://lab.invalid/")); v.Allowed || !strings.Contains(v.Reason, "no valid authorization") {
		t.Fatalf("engagement without an authorization: %+v", v)
	}

	draft := &engagement.Engagement{ID: "eng-d", Mode: "active", Status: engagement.StatusDraft,
		Scope:         engagement.Scope{Targets: []string{"lab.invalid"}},
		Authorization: &engagement.Authorization{AuthorizedBy: "ops", Attestation: "RoE"}}
	denf, _ := shellEnf(draft)
	if v := denf.JudgeRequest(httpReq("http_request", "https://lab.invalid/")); v.Allowed || !strings.Contains(v.Reason, "not active") {
		t.Fatalf("draft engagement: %+v", v)
	}
}

// A credential in the audited text is masked like a shell command's.
func TestRequestAuditMasksCredentials(t *testing.T) {
	eng := activeEngagement(t, "eng-m", []string{"lab.invalid"})
	enf, sink := shellEnf(eng)
	d := "https://admin:hunter2secret@lab.invalid/?token=abcdef0123456789abcdef"
	judgeReq(enf, httpReq("http_request", d), "GET "+d)
	recs := sink.Records()
	if len(recs) != 1 {
		t.Fatalf("records: %+v", recs)
	}
	if strings.Contains(recs[0].Argv[0], "hunter2secret") || strings.Contains(recs[0].Target, "hunter2secret") {
		t.Fatalf("the audit line keeps a password: %+v", recs[0])
	}
}
