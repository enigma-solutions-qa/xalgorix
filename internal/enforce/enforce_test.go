package enforce

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/approval"
	"github.com/xalgord/xalgorix/v4/internal/capability"
	"github.com/xalgord/xalgorix/v4/internal/engagement"
)

// Every target here is a non-resolvable ".invalid" name and every executor is a
// fake: these tests prove the gate's decisions without sending a packet.

type recExec struct {
	mu    sync.Mutex
	calls [][]string
}

func (r *recExec) run(_ string, argv []string) (capability.ExecResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, argv)
	return capability.ExecResult{Output: "Total: 0 (CRITICAL: 0, HIGH: 0)"}, nil
}

func (r *recExec) n() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

func mustCap(t *testing.T, id string) *capability.Capability {
	t.Helper()
	c, ok := capability.ByID(id)
	if !ok {
		t.Fatalf("capability %s is not in the catalog", id)
	}
	return c
}

func activeEngagement(t *testing.T, id string, targets []string, exclude ...string) *engagement.Engagement {
	t.Helper()
	e := &engagement.Engagement{
		ID: id, Name: id, Mode: "active",
		Scope:         engagement.Scope{Targets: targets, Exclude: exclude},
		Authorization: &engagement.Authorization{AuthorizedBy: "ops", Attestation: "RoE-42"},
	}
	if err := e.Activate(); err != nil {
		t.Fatal(err)
	}
	return e
}

// The acceptance pair: an active capability against a target with no
// authorization is refused at execution time with a reason and an audit entry,
// while a passive capability on the very same scan still runs.
func TestUnauthorizedActiveRefusedPassiveStillRuns(t *testing.T) {
	sink := &MemorySink{}
	enf := &Enforcement{ScanID: "scan-1", Audit: sink} // no engagement
	ec := enf.Apply(capability.EngagementCtx{ContextID: "scan-1"}, false)
	ex := &recExec{}

	rr := capability.Run(mustCap(t, "network.port_scan"), map[string]string{"host": "victim.invalid"}, ec, ex.run)
	if rr.Status != capability.StatusRefused {
		t.Fatalf("active scan, no engagement: status = %v, want refused (%+v)", rr.Status, rr)
	}
	if !strings.Contains(rr.Decision.Reason, "no authorized engagement covers this scan") {
		t.Fatalf("refusal reason is not actionable: %q", rr.Decision.Reason)
	}
	if ex.n() != 0 {
		t.Fatalf("the executor ran %d time(s) for a refused capability", ex.n())
	}

	rr = capability.Run(mustCap(t, "container.image_scan"), map[string]string{"image": "alpine:3.19"}, ec, ex.run)
	if rr.Status != capability.StatusClean || ex.n() != 1 {
		t.Fatalf("passive capability on the same scan: status=%v calls=%d, want clean/1", rr.Status, ex.n())
	}

	recs := sink.Records()
	if len(recs) != 2 {
		t.Fatalf("audit records = %d, want 2 (one refusal, one execution): %+v", len(recs), recs)
	}
	if r := recs[0]; r.Capability != "network.port_scan" || r.Action != "refuse" || r.Status != "refused" || r.Executed ||
		r.Target != "victim.invalid" || r.ScanID != "scan-1" || r.EngagementID != "" || !strings.Contains(r.Reason, "no authorized engagement") {
		t.Fatalf("refusal audit record: %+v", r)
	}
	if r := recs[1]; r.Capability != "container.image_scan" || r.Action != "allow" || !r.Executed || len(r.Argv) == 0 {
		t.Fatalf("execution audit record: %+v", r)
	}
}

func TestInScopeRunsOutOfScopeAndExcludedRefused(t *testing.T) {
	sink := &MemorySink{}
	eng := activeEngagement(t, "eng-1", []string{"lab.invalid", "*.corp.invalid"}, "vault.corp.invalid")
	enf := &Enforcement{ScanID: "scan-2", Engagement: eng, Audit: sink}
	ec := enf.Apply(capability.EngagementCtx{ContextID: "scan-2"}, false)
	ex := &recExec{}
	port := mustCap(t, "network.port_scan")

	run := func(host string) capability.RunResult {
		return capability.Run(port, map[string]string{"host": host}, ec, ex.run)
	}

	if rr := run("lab.invalid"); rr.Status != capability.StatusClean {
		t.Fatalf("in-scope host: %v (%s)", rr.Status, rr.Decision.Reason)
	}
	if rr := run("app.corp.invalid"); rr.Status != capability.StatusClean {
		t.Fatalf("wildcard subdomain: %v (%s)", rr.Status, rr.Decision.Reason)
	}
	before := ex.n()

	rr := run("other.invalid")
	if rr.Status != capability.StatusRefused || !strings.Contains(rr.Decision.Reason, "outside the authorized scope of engagement eng-1") {
		t.Fatalf("out-of-scope host: %v %q", rr.Status, rr.Decision.Reason)
	}
	rr = run("vault.corp.invalid")
	if rr.Status != capability.StatusRefused || !strings.Contains(rr.Decision.Reason, "excluded") {
		t.Fatalf("excluded host: %v %q", rr.Status, rr.Decision.Reason)
	}
	if ex.n() != before {
		t.Fatalf("a refused call reached the executor")
	}

	recs := sink.Records()
	last := recs[len(recs)-1]
	if last.EngagementID != "eng-1" || last.Status != "refused" || last.Target != "vault.corp.invalid" {
		t.Fatalf("audit must tie the refusal to the engagement: %+v", last)
	}
}

func TestEngagementThatDoesNotAuthorizeRefuses(t *testing.T) {
	auth := &engagement.Authorization{AuthorizedBy: "ops", Attestation: "RoE-1"}
	scope := engagement.Scope{Targets: []string{"lab.invalid"}}
	cases := []struct {
		name string
		e    *engagement.Engagement
		want string
	}{
		{"draft", &engagement.Engagement{ID: "e", Status: engagement.StatusDraft, Authorization: auth, Scope: scope}, "is draft, not active"},
		{"completed", &engagement.Engagement{ID: "e", Status: engagement.StatusCompleted, Authorization: auth, Scope: scope}, "is completed, not active"},
		{"aborted", &engagement.Engagement{ID: "e", Status: engagement.StatusAborted, Authorization: auth, Scope: scope}, "is aborted, not active"},
		{"no attestation", &engagement.Engagement{ID: "e", Status: engagement.StatusActive, Authorization: &engagement.Authorization{AuthorizedBy: "ops"}, Scope: scope}, "no valid authorization"},
		{"no authorization", &engagement.Engagement{ID: "e", Status: engagement.StatusActive, Scope: scope}, "no valid authorization"},
		{"no scope", &engagement.Engagement{ID: "e", Status: engagement.StatusActive, Authorization: auth}, "no in-scope target"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ex := &recExec{}
			ec := (&Enforcement{Engagement: tc.e}).Apply(capability.EngagementCtx{}, false)
			rr := capability.Run(mustCap(t, "network.port_scan"), map[string]string{"host": "lab.invalid"}, ec, ex.run)
			if rr.Status != capability.StatusRefused || ex.n() != 0 || !strings.Contains(rr.Decision.Reason, tc.want) {
				t.Fatalf("status=%v calls=%d reason=%q, want refused/0/%q", rr.Status, ex.n(), rr.Decision.Reason, tc.want)
			}
		})
	}
}

// The scanner is never pointed at the operator's own machine, even by a scope
// entry that names it.
func TestLocalGuardBeatsScope(t *testing.T) {
	eng := activeEngagement(t, "eng-1", []string{"10.9.9.9", "lab.invalid"})
	enf := &Enforcement{Engagement: eng, LocalGuard: func(t string) bool { return t == "10.9.9.9" }}
	ec := enf.Apply(capability.EngagementCtx{}, false)
	ex := &recExec{}

	rr := capability.Run(mustCap(t, "network.port_scan"), map[string]string{"host": "10.9.9.9"}, ec, ex.run)
	if rr.Status != capability.StatusRefused || !strings.Contains(rr.Decision.Reason, "operator's own machine") || ex.n() != 0 {
		t.Fatalf("self target: %v %q calls=%d", rr.Status, rr.Decision.Reason, ex.n())
	}
	if rr := capability.Run(mustCap(t, "network.port_scan"), map[string]string{"host": "lab.invalid"}, ec, ex.run); rr.Status != capability.StatusClean {
		t.Fatalf("a non-local in-scope host must still run: %v", rr.Status)
	}
}

func TestPassiveFloor(t *testing.T) {
	eng := activeEngagement(t, "eng-1", []string{"lab.invalid"})
	ex := &recExec{}

	// The operator chose a passive mode.
	ec := (&Enforcement{Engagement: eng}).Apply(capability.EngagementCtx{}, true)
	rr := capability.Run(mustCap(t, "network.port_scan"), map[string]string{"host": "lab.invalid"}, ec, ex.run)
	if rr.Status != capability.StatusRefused || !strings.Contains(rr.Decision.Reason, "passive-only") || ex.n() != 0 {
		t.Fatalf("passive scan + active capability: %v %q", rr.Status, rr.Decision.Reason)
	}
	if rr := capability.Run(mustCap(t, "container.image_scan"), map[string]string{"image": "alpine:3.19"}, ec, ex.run); rr.Status != capability.StatusClean {
		t.Fatalf("passive capability under the floor: %v", rr.Status)
	}

	// The engagement itself is passive: same floor even if the scan says active.
	passiveEng := activeEngagement(t, "eng-p", []string{"lab.invalid"})
	passiveEng.Mode = "PASSIVE"
	ec = (&Enforcement{Engagement: passiveEng}).Apply(capability.EngagementCtx{}, false)
	rr = capability.Run(mustCap(t, "network.port_scan"), map[string]string{"host": "lab.invalid"}, ec, ex.run)
	if rr.Status != capability.StatusRefused || !strings.Contains(rr.Decision.Reason, "passive-only") {
		t.Fatalf("passive engagement: %v %q", rr.Status, rr.Decision.Reason)
	}
}

func TestNilEnforcementIsDenyAll(t *testing.T) {
	var enf *Enforcement
	ec := enf.Apply(capability.EngagementCtx{}, false)
	ex := &recExec{}
	rr := capability.Run(mustCap(t, "network.port_scan"), map[string]string{"host": "lab.invalid"}, ec, ex.run)
	if rr.Status != capability.StatusRefused || ex.n() != 0 {
		t.Fatalf("nil enforcement must deny: %v calls=%d", rr.Status, ex.n())
	}
}

// Approval end to end: held → queued (once) → operator approves out of band →
// the same call runs. A denial, another target or another engagement never
// inherits it.
func TestApprovalFlow(t *testing.T) {
	q, err := approval.Open(filepath.Join(t.TempDir(), "approvals.json"), 0)
	if err != nil {
		t.Fatal(err)
	}
	sink := &MemorySink{}
	eng := activeEngagement(t, "eng-1", []string{"lab.invalid", "*.corp.invalid"})
	enf := &Enforcement{ScanID: "scan-3", Engagement: eng, Approvals: q, Audit: sink}
	ec := enf.Apply(capability.EngagementCtx{ContextID: "scan-3"}, false)
	ex := &recExec{}
	sqli := mustCap(t, "web.sqli_probe")
	args := map[string]string{"url": "http://lab.invalid/rest?q=1"}

	rr := capability.Run(sqli, args, ec, ex.run)
	if rr.Status != capability.StatusRefused || rr.Decision.Action != capability.ActRequireApproval || ex.n() != 0 {
		t.Fatalf("held call: %v %v calls=%d", rr.Status, rr.Decision.Action, ex.n())
	}
	pending := q.Pending("eng-1")
	if len(pending) != 1 {
		t.Fatalf("pending requests = %d, want 1", len(pending))
	}
	p := pending[0]
	if p.CapabilityID != "web.sqli_probe" || p.Target != "http://lab.invalid/rest?q=1" || p.EngagementID != "eng-1" || p.Effect != "mutating" {
		t.Fatalf("queued request: %+v", p)
	}
	if !strings.Contains(rr.Decision.Reason, p.ID) || !strings.Contains(rr.Decision.Reason, "waiting for an operator") {
		t.Fatalf("the refusal must name the request so the operator can find it: %q", rr.Decision.Reason)
	}

	// A model retry must not spam the operator.
	capability.Run(sqli, args, ec, ex.run)
	if n := len(q.Pending("eng-1")); n != 1 {
		t.Fatalf("a retry queued %d requests, want still 1", n)
	}

	// Pending is not approval.
	if rr := capability.Run(sqli, args, ec, ex.run); rr.Status != capability.StatusRefused || ex.n() != 0 {
		t.Fatalf("pending request must not run: %v", rr.Status)
	}

	// Denied is not approval.
	if err := q.Decide(p.ID, false, "ops", "not now"); err != nil {
		t.Fatal(err)
	}
	if rr := capability.Run(sqli, args, ec, ex.run); rr.Status != capability.StatusRefused || ex.n() != 0 {
		t.Fatalf("denied request must not run: %v", rr.Status)
	}

	// A fresh request, approved out of band, unlocks exactly that call.
	pending = q.Pending("eng-1")
	if len(pending) != 1 {
		t.Fatalf("expected a fresh pending request after the denial, got %d", len(pending))
	}
	if err := q.Decide(pending[0].ID, true, "ops", "ok, lab"); err != nil {
		t.Fatal(err)
	}
	rr = capability.Run(sqli, args, ec, ex.run)
	if rr.Status != capability.StatusClean && rr.Status != capability.StatusFound {
		t.Fatalf("approved call: %v (%s)", rr.Status, rr.Decision.Reason)
	}
	if ex.n() != 1 {
		t.Fatalf("approved call executions = %d, want 1", ex.n())
	}

	// ...but only that call: another URL on another in-scope host is held again.
	other := map[string]string{"url": "http://app.corp.invalid/"}
	if rr := capability.Run(sqli, other, ec, ex.run); rr.Status != capability.StatusRefused || rr.Decision.Action != capability.ActRequireApproval || ex.n() != 1 {
		t.Fatalf("an approval must not widen to another target: %v %v", rr.Status, rr.Decision.Action)
	}
	// ...and not to another engagement.
	if q.IsApproved("eng-2", "web.sqli_probe", "http://lab.invalid/rest?q=1") {
		t.Fatal("an approval leaked across engagements")
	}
	// Out-of-scope is refused for scope, before any approval request is queued.
	nq := len(q.Pending(""))
	rr = capability.Run(sqli, map[string]string{"url": "http://evil.invalid/"}, ec, ex.run)
	if rr.Status != capability.StatusRefused || !strings.Contains(rr.Decision.Reason, "outside the authorized scope") || len(q.Pending("")) != nq {
		t.Fatalf("out-of-scope must be refused for scope and must not queue an approval: %v %q", rr.Status, rr.Decision.Reason)
	}

	// The audit trail shows the hold and the run.
	var actions []string
	for _, r := range sink.Records() {
		if r.Capability == "web.sqli_probe" && r.Target == "http://lab.invalid/rest?q=1" {
			actions = append(actions, r.Action)
		}
	}
	if got := strings.Join(actions, ","); got != "require_approval,require_approval,require_approval,require_approval,allow" {
		t.Fatalf("audit actions for the approved call = %s", got)
	}
}

func TestApprovalNeverGrantedWithoutAnOperationalEngagement(t *testing.T) {
	q, _ := approval.Open(filepath.Join(t.TempDir(), "approvals.json"), 0)
	req, err := q.Enqueue(approval.Request{EngagementID: "eng-1", CapabilityID: "web.sqli_probe", Target: "http://lab.invalid/"})
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Decide(req.ID, true, "ops", ""); err != nil {
		t.Fatal(err)
	}

	completed := activeEngagement(t, "eng-1", []string{"lab.invalid"})
	if !(&Enforcement{Engagement: completed, Approvals: q}).ApprovalGranted("web.sqli_probe", "http://lab.invalid/") {
		t.Fatal("control: the approved request should be honoured for an active engagement")
	}
	completed.Status = engagement.StatusCompleted
	if (&Enforcement{Engagement: completed, Approvals: q}).ApprovalGranted("web.sqli_probe", "http://lab.invalid/") {
		t.Fatal("a completed engagement must stop honouring approvals")
	}
	if (&Enforcement{Approvals: q}).ApprovalGranted("web.sqli_probe", "http://lab.invalid/") {
		t.Fatal("no engagement, no approval")
	}
	if (&Enforcement{Engagement: activeEngagement(t, "eng-1", []string{"lab.invalid"})}).ApprovalGranted("web.sqli_probe", "http://lab.invalid/") {
		t.Fatal("no queue, no approval")
	}
}

// Without a queue an approval-held capability is simply refused (still fail-closed).
func TestNoQueueMeansNoApproval(t *testing.T) {
	enf := &Enforcement{Engagement: activeEngagement(t, "eng-1", []string{"lab.invalid"})}
	ec := enf.Apply(capability.EngagementCtx{}, false)
	ex := &recExec{}
	rr := capability.Run(mustCap(t, "web.sqli_probe"), map[string]string{"url": "http://lab.invalid/"}, ec, ex.run)
	if rr.Status != capability.StatusRefused || ex.n() != 0 || !strings.Contains(rr.Decision.Reason, "no approval queue") {
		t.Fatalf("status=%v calls=%d reason=%q", rr.Status, ex.n(), rr.Decision.Reason)
	}
}

func TestFileSinkAppendsOneJSONLinePerRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit", "capability-audit.jsonl")
	sink := NewFileSink(path)
	eng := activeEngagement(t, "eng-1", []string{"lab.invalid"})
	enf := &Enforcement{ScanID: "scan-9", Engagement: eng, Audit: sink}
	ec := enf.Apply(capability.EngagementCtx{ContextID: "scan-9"}, false)

	var wg sync.WaitGroup
	for i := 0; i < 25; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			host := "lab.invalid"
			if i%2 == 1 {
				host = "nope.invalid"
			}
			capability.Run(mustCap(t, "network.port_scan"), map[string]string{"host": host}, ec, (&recExec{}).run)
		}(i)
	}
	wg.Wait()

	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("audit log mode = %v, want 0600", st.Mode().Perm())
	}
	f, _ := os.Open(path)
	defer f.Close()
	sc := bufio.NewScanner(f)
	lines, refused := 0, 0
	for sc.Scan() {
		var r Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("line %d is not valid JSON: %v: %q", lines+1, err, sc.Text())
		}
		if r.ScanID != "scan-9" || r.EngagementID != "eng-1" || r.Capability != "network.port_scan" || r.Time.IsZero() {
			t.Fatalf("record missing identity fields: %+v", r)
		}
		if r.Status == "refused" {
			refused++
		}
		lines++
	}
	if lines != 25 || refused != 12 {
		t.Fatalf("lines=%d refused=%d, want 25/12", lines, refused)
	}
	if AuditPath("/data") != "/data/audit/capability-audit.jsonl" {
		t.Errorf("AuditPath = %q", AuditPath("/data"))
	}
}

func TestTeeAndNilSinks(t *testing.T) {
	a, b := &MemorySink{}, &MemorySink{}
	Tee{a, nil, b}.Record(Record{ScanID: "x"})
	if len(a.Records()) != 1 || len(b.Records()) != 1 {
		t.Fatal("Tee must fan out to every non-nil sink")
	}
	(&Enforcement{}).record(capability.AuditRecord{}) // nil sink: must not panic
}

// A typed capability under the floor that "Recon phase: Passive only" sets: it is
// refused like under a passive scan, in words that do not call the scan passive.
func TestPassiveFloorWordsAReconOnlyFloorForCapabilities(t *testing.T) {
	eng := activeEngagement(t, "eng-rcap", []string{"lab.invalid"})
	ex := &recExec{}
	passive := true
	enf := &Enforcement{Engagement: eng, Passive: func() bool { return passive }, PassiveRecon: func() bool { return passive }}
	ec := enf.Apply(capability.EngagementCtx{}, false)

	rr := capability.Run(mustCap(t, "network.port_scan"), map[string]string{"host": "lab.invalid"}, ec, ex.run)
	if rr.Status != capability.StatusRefused || !strings.HasPrefix(rr.Decision.Reason, PassiveReconLead) ||
		strings.Contains(rr.Decision.Reason, "launch the scan") || ex.n() != 0 {
		t.Fatalf("active capability while reconnaissance is passive-only: %v %q", rr.Status, rr.Decision.Reason)
	}
	if rr := capability.Run(mustCap(t, "container.image_scan"), map[string]string{"image": "alpine:3.19"}, ec, ex.run); rr.Status != capability.StatusClean {
		t.Fatalf("passive capability under the floor: %v", rr.Status)
	}

	// The floor is read at call time: once reconnaissance is over, the
	// authorized capability runs.
	passive = false
	before := ex.n()
	if rr := capability.Run(mustCap(t, "network.port_scan"), map[string]string{"host": "lab.invalid"}, ec, ex.run); rr.Status == capability.StatusRefused || ex.n() != before+1 {
		t.Fatalf("after the passive reconnaissance: %v %q calls=%d, want %d", rr.Status, rr.Decision.Reason, ex.n(), before+1)
	}
}
