package engagement

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/reporting"
)

func fixedNow() time.Time { return time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC) }

// retestFixture builds a prior finding set and a retest run that exercises every
// disposition: OPEN, PARTIALLY_FIXED, REGRESSION, FIXED, UNVERIFIED, plus a NEW
// finding on the retest.
func retestFixture() RetestInput {
	const host = "http://host.docker.internal:3100"
	prior := []reporting.Vuln{
		{ID: "O1", Title: "Reflected XSS", Target: host, Endpoint: "/s", Severity: "high", Verified: true},   // -> OPEN
		{ID: "P1", Title: "SQL injection", Target: host, Endpoint: "/q", Severity: "high", Verified: true},   // -> PARTIALLY_FIXED (downgraded)
		{ID: "R1", Title: "IDOR", Target: host, Endpoint: "/o", Severity: "medium", Verified: false},         // -> REGRESSION (worse + now verified)
		{ID: "F1", Title: "Open redirect", Target: host, Endpoint: "/login", Severity: "low", Verified: false}, // -> FIXED (absent + exercised)
		{ID: "U1", Title: "Weak TLS", Target: "http://host.docker.internal:9999", Endpoint: "/admin", Severity: "medium"}, // -> UNVERIFIED (absent + not exercised)
	}
	current := reporting.Scan{
		ID:     "cur",
		Target: host,
		Vulns: []reporting.Vuln{
			{ID: "O1", Title: "Reflected XSS", Target: host, Endpoint: "/s", Severity: "high", Verified: true},
			{ID: "P1", Title: "SQL injection", Target: host, Endpoint: "/q", Severity: "medium", Verified: true},
			{ID: "R1", Title: "IDOR", Target: host, Endpoint: "/o", Severity: "high", Verified: true},
			{ID: "N1", Title: "CSRF", Target: host, Endpoint: "/x", Severity: "high"}, // NEW
		},
		Events: []reporting.Event{
			{Type: "tool", ToolName: "nuclei", ToolArgs: map[string]string{"url": host + "/login"}, Output: "done"},
		},
	}
	return RetestInput{EngagementID: "cur", PriorEngagementID: "prev", Prior: prior, CurrentScan: current, Now: fixedNow()}
}

func TestRetestStatuses(t *testing.T) {
	rr := Retest(retestFixture())

	want := map[string]RetestStatus{
		"O1": RetestOpen,
		"P1": RetestPartiallyFixed,
		"R1": RetestRegression,
		"F1": RetestFixed,
		"U1": RetestUnverified,
	}
	got := map[string]RetestStatus{}
	for _, f := range rr.Findings {
		got[f.ID] = f.Status
	}
	for id, st := range want {
		if got[id] != st {
			t.Errorf("finding %s: status = %q, want %q", id, got[id], st)
		}
	}

	for _, want := range []struct {
		k string
		n int
	}{{"OPEN", 1}, {"PARTIALLY_FIXED", 1}, {"REGRESSION", 1}, {"FIXED", 1}, {"UNVERIFIED", 1}, {"NEW", 1}} {
		if rr.Summary[want.k] != want.n {
			t.Errorf("summary[%s] = %d, want %d", want.k, rr.Summary[want.k], want.n)
		}
	}

	if len(rr.NewFindings) != 1 || rr.NewFindings[0].ID != "N1" {
		t.Errorf("new findings = %+v, want [N1]", rr.NewFindings)
	}
	if rr.Version != 1 || !strings.Contains(rr.ReportID, "-RETEST-v1") {
		t.Errorf("version/report id: v=%d id=%q", rr.Version, rr.ReportID)
	}
}

// TestRetestNeverAssumesFixed guards the §13 rule: an absent finding whose asset
// the retest did not demonstrably exercise must be UNVERIFIED, never FIXED.
func TestRetestNeverAssumesFixed(t *testing.T) {
	prior := []reporting.Vuln{
		{ID: "X", Title: "Thing", Target: "http://a.test:80", Endpoint: "/p", Severity: "high"},
		// A root ("/") endpoint on a host the retest did NOT target. "/" is a
		// substring of every URL, so a naive match would mark it exercised; it
		// must still be UNVERIFIED.
		{ID: "Y", Title: "Root issue", Target: "http://a.test:80", Endpoint: "/", Severity: "medium"},
	}
	// Current run targets a different host and records no event touching /p.
	cur := reporting.Scan{ID: "c", Target: "http://b.test:80", Vulns: nil, Events: []reporting.Event{{ToolName: "nuclei", ToolArgs: map[string]string{"url": "http://b.test:80/other"}}}}
	rr := Retest(RetestInput{EngagementID: "c", Prior: prior, CurrentScan: cur, Now: fixedNow()})
	status := map[string]RetestStatus{}
	for _, f := range rr.Findings {
		status[f.ID] = f.Status
	}
	if status["X"] != RetestUnverified {
		t.Errorf("finding X = %q, want UNVERIFIED", status["X"])
	}
	if status["Y"] != RetestUnverified {
		t.Errorf("root-endpoint finding Y = %q, want UNVERIFIED (must not match on '/')", status["Y"])
	}
}

func TestRetestEmittersAndDeterminism(t *testing.T) {
	rr := Retest(retestFixture())

	jb, err := rr.JSON()
	if err != nil || !json.Valid(jb) {
		t.Fatalf("JSON invalid: err=%v", err)
	}
	// Determinism: same input + same Now → byte-identical JSON.
	jb2, _ := Retest(retestFixture()).JSON()
	if !bytes.Equal(jb, jb2) {
		t.Error("retest JSON is not deterministic")
	}

	html, err := rr.HTML()
	if err != nil || !strings.Contains(html, "REGRESSION") || !strings.Contains(html, "FIXED") {
		t.Errorf("HTML missing statuses: err=%v", err)
	}

	pdf, err := rr.PDF()
	if err != nil || !bytes.HasPrefix(pdf, []byte("%PDF")) {
		t.Errorf("PDF invalid: err=%v len=%d", err, len(pdf))
	}

	paths, err := rr.WriteFiles(t.TempDir())
	if err != nil || len(paths) != 3 {
		t.Errorf("WriteFiles paths=%d err=%v", len(paths), err)
	}
}

func TestRetestNoPrior(t *testing.T) {
	rr := Retest(RetestInput{EngagementID: "e", Now: fixedNow()})
	if len(rr.Findings) != 0 || len(rr.NewFindings) != 0 {
		t.Errorf("empty retest should have no findings: %+v", rr)
	}
	if _, err := rr.JSON(); err != nil {
		t.Errorf("empty retest JSON: %v", err)
	}
}
