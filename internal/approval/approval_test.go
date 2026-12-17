package approval

import (
	"path/filepath"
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
