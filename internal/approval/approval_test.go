package approval

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func req(eng, cap, target string) Request {
	return Request{EngagementID: eng, CapabilityID: cap, Target: target, Effect: "intrusive", Reason: "needs approval"}
}

func TestFailClosedByDefault(t *testing.T) {
	q, _ := Open(filepath.Join(t.TempDir(), "a.json"), 0)
	// Nothing enqueued -> not approved.
	if q.IsApproved("e1", "cap.x", "host") {
		t.Fatal("absent request must not be approved")
	}
	// Pending -> still not approved.
	r, _ := q.Enqueue(req("e1", "cap.x", "host"))
	if q.IsApproved("e1", "cap.x", "host") {
		t.Fatal("pending request must not be approved")
	}
	// Approve -> approved, but only for the exact tuple.
	if err := q.Decide(r.ID, true, "op", "ok"); err != nil {
		t.Fatalf("decide: %v", err)
	}
	if !q.IsApproved("e1", "cap.x", "host") {
		t.Fatal("approved request should read approved")
	}
	if q.IsApproved("e1", "cap.x", "other-host") {
		t.Fatal("approval must be scoped to the exact target")
	}
	if q.IsApproved("e2", "cap.x", "host") {
		t.Fatal("approval must be scoped to the engagement")
	}
	if q.IsApproved("e1", "cap.y", "host") {
		t.Fatal("approval must be scoped to the capability")
	}
}

func TestDeniedStaysUnapproved(t *testing.T) {
	q, _ := Open(filepath.Join(t.TempDir(), "a.json"), 0)
	r, _ := q.Enqueue(req("e1", "cap.x", "host"))
	if err := q.Decide(r.ID, false, "op", "no"); err != nil {
		t.Fatalf("decide: %v", err)
	}
	if q.IsApproved("e1", "cap.x", "host") {
		t.Fatal("denied request must not be approved")
	}
}

func TestEnqueueDedupsPending(t *testing.T) {
	q, _ := Open(filepath.Join(t.TempDir(), "a.json"), 0)
	r1, _ := q.Enqueue(req("e1", "cap.x", "host"))
	r2, _ := q.Enqueue(req("e1", "cap.x", "host"))
	if r1.ID != r2.ID {
		t.Fatal("identical pending request should dedup to the same id")
	}
	if len(q.Pending("e1")) != 1 {
		t.Fatalf("want 1 pending, got %d", len(q.Pending("e1")))
	}
}

func TestDecideTwiceRefused(t *testing.T) {
	q, _ := Open(filepath.Join(t.TempDir(), "a.json"), 0)
	r, _ := q.Enqueue(req("e1", "cap.x", "host"))
	if err := q.Decide(r.ID, true, "op", ""); err != nil {
		t.Fatalf("first decide: %v", err)
	}
	if err := q.Decide(r.ID, false, "op2", "flip"); err == nil {
		t.Fatal("flipping an already-decided request must error")
	}
	if !q.IsApproved("e1", "cap.x", "host") {
		t.Fatal("the original approval must stand")
	}
}

func TestPendingOrderingAndScope(t *testing.T) {
	q, _ := Open(filepath.Join(t.TempDir(), "a.json"), 0)
	q.Enqueue(req("e1", "cap.a", "h1"))
	time.Sleep(2 * time.Millisecond)
	q.Enqueue(req("e1", "cap.b", "h2"))
	q.Enqueue(req("e2", "cap.c", "h3"))
	p1 := q.Pending("e1")
	if len(p1) != 2 || p1[0].CapabilityID != "cap.a" {
		t.Fatalf("e1 pending wrong: %+v", p1)
	}
	if len(q.Pending("")) != 3 {
		t.Fatalf("all-engagements pending = %d, want 3", len(q.Pending("")))
	}
}

func TestExpiry(t *testing.T) {
	q, _ := Open(filepath.Join(t.TempDir(), "a.json"), 1*time.Millisecond)
	r, _ := q.Enqueue(req("e1", "cap.x", "host"))
	time.Sleep(5 * time.Millisecond)
	// A read triggers expiry; the stale pending request must not be approvable
	// and must drop out of Pending.
	if q.IsApproved("e1", "cap.x", "host") {
		t.Fatal("expired request must not be approved")
	}
	if len(q.Pending("e1")) != 0 {
		t.Fatal("expired request must leave the pending list")
	}
	got, _ := q.Get(r.ID)
	if got.State != StateExpired {
		t.Fatalf("state = %q, want expired", got.State)
	}
}

func TestPersistenceAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.json")
	q, _ := Open(path, 0)
	r, _ := q.Enqueue(req("e1", "cap.x", "host"))
	q.Decide(r.ID, true, "op", "ok")

	q2, err := Open(path, 0)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if !q2.IsApproved("e1", "cap.x", "host") {
		t.Fatal("approval must survive a reopen")
	}
}

// Decided names the operator's decision for exactly one engagement, capability
// and target. It never stands in for IsApproved: it tells "an operator said no"
// from "nobody has answered yet".
func TestDecidedReturnsTheOperatorsDecisionForOneKey(t *testing.T) {
	q, err := Open(filepath.Join(t.TempDir(), "approvals.json"), 0)
	if err != nil {
		t.Fatal(err)
	}
	const eng, capID, target = "eng-1", "request.http", "http_request POST lab.invalid:443"
	if _, ok := q.Decided(eng, capID, target, StateDenied); ok {
		t.Fatal("a decision was found in an empty queue")
	}
	r, err := q.Enqueue(Request{EngagementID: eng, CapabilityID: capID, Target: target})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []State{StateApproved, StateDenied, StatePending, StateExpired} {
		if _, ok := q.Decided(eng, capID, target, s); ok {
			t.Fatalf("a pending request was reported as %s", s)
		}
	}
	if err := q.Decide(r.ID, false, "ops", "not here"); err != nil {
		t.Fatal(err)
	}
	d, ok := q.Decided(eng, capID, target, StateDenied)
	if !ok || d.ID != r.ID || d.Note != "not here" || d.DecidedBy != "ops" {
		t.Fatalf("denied decision: %+v ok=%v", d, ok)
	}
	if _, ok := q.Decided(eng, capID, target, StateApproved); ok {
		t.Fatal("a denial was reported as an approval")
	}
	// Only the exact key: another engagement, capability or target is not it.
	for _, k := range [][3]string{{"eng-2", capID, target}, {eng, "request.browser", target}, {eng, capID, target + " [intrusive]"}} {
		if _, ok := q.Decided(k[0], k[1], k[2], StateDenied); ok {
			t.Fatalf("the denial matched %v", k)
		}
	}
	// It reads only decisions: asking for a pending or expired state finds nothing.
	if _, ok := q.Decided(eng, capID, target, StatePending); ok {
		t.Fatal("Decided answered for a state that is not a decision")
	}
	// The copy it returns is not the queue's own record.
	d.State = StateApproved
	if q.IsApproved(eng, capID, target) {
		t.Fatal("changing the returned copy changed the queue")
	}
}

// A held request, browser action or shell command describes itself to the
// operator in fields a typed capability leaves empty, and they survive the file.
func TestHeldCallFieldsRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "approvals.json")
	q, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	held, err := q.Enqueue(Request{
		EngagementID: "eng-1", CapabilityID: "request.http", ToolName: "http_request",
		Target: "http_request POST lab.invalid:443", Effect: "mutating", Reason: "POST changes state on the target",
		Kind: "request", Method: "POST", Destination: "lab.invalid:443", Detail: "POST https://lab.invalid/api/users",
	})
	if err != nil {
		t.Fatal(err)
	}
	typed, err := q.Enqueue(Request{EngagementID: "eng-1", CapabilityID: "web.sqli_probe", Target: "http://lab.invalid/search?q=1"})
	if err != nil {
		t.Fatal(err)
	}
	again, err := Open(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := again.Get(held.ID)
	if !ok || got.Kind != "request" || got.Method != "POST" || got.Destination != "lab.invalid:443" || got.Detail != "POST https://lab.invalid/api/users" {
		t.Fatalf("held call after a reload: %+v", got)
	}
	raw, err := json.Marshal(typed)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"kind"`, `"method"`, `"destination"`, `"detail"`} {
		if strings.Contains(string(raw), field) {
			t.Errorf("a typed capability's request carries %s: %s", field, raw)
		}
	}
}
