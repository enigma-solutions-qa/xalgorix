package capability

import (
	"strings"
	"testing"
)

// runnable returns a synthetic capability the whole Run path can execute (the
// catalog's own capabilities need real tools). target is its TargetInput.
func runnable(id string, effect Effect, mode Mode, withTarget bool) *Capability {
	c := &Capability{
		ID: id, ToolName: strings.ReplaceAll(id, ".", "_"), Discipline: "network", Category: "B",
		Title: id, Effect: effect, Mode: mode,
		Adapter: func(in map[string]string) ([]string, error) {
			argv := []string{"faketool"}
			if h := in["host"]; h != "" {
				argv = append(argv, h)
			}
			return argv, nil
		},
		Normalize: func(raw ExecResult, in map[string]string) ([]Finding, error) { return nil, nil },
	}
	if withTarget {
		c.TargetInput = "host"
		c.Inputs = []Input{{Name: "host", Required: true}}
	}
	return c
}

type authExec struct {
	calls int
	argv  [][]string
}

func (f *authExec) run(_ string, argv []string) (ExecResult, error) {
	f.calls++
	f.argv = append(f.argv, argv)
	return ExecResult{Output: "ok"}, nil
}

type fakeAuthority struct {
	allow  bool
	reason string
	seen   []string // targets Authorize was asked about
}

func (a *fakeAuthority) Authorize(_ *Capability, target string) (bool, string) {
	a.seen = append(a.seen, target)
	return a.allow, a.reason
}

func collect() (*[]AuditRecord, func(AuditRecord)) {
	var recs []AuditRecord
	return &recs, func(r AuditRecord) { recs = append(recs, r) }
}

// The core guarantee: an active capability against an unauthorized target is
// refused at execution, the executor never sees it, and the refusal is audited.
func TestRunRefusesUnauthorizedActiveAndAuditsIt(t *testing.T) {
	c := runnable("network.port_scan", ReadOnly, Active, true)
	auth := &fakeAuthority{allow: false, reason: "no authorized engagement covers this scan"}
	recs, sink := collect()
	ex := &authExec{}

	rr := Run(c, map[string]string{"host": "victim.invalid"}, EngagementCtx{ContextID: "scan-1", Authority: auth, Audit: sink}, ex.run)

	if rr.Status != StatusRefused {
		t.Fatalf("status = %v, want refused (%+v)", rr.Status, rr)
	}
	if rr.Decision.Action != ActRefuse || !strings.Contains(rr.Decision.Reason, "no authorized engagement") {
		t.Fatalf("decision = %+v, want a refusal carrying the authority's reason", rr.Decision)
	}
	if ex.calls != 0 {
		t.Fatalf("executor ran %d time(s) for a refused capability", ex.calls)
	}
	if len(*recs) != 1 {
		t.Fatalf("audit records = %d, want exactly 1", len(*recs))
	}
	r := (*recs)[0]
	if r.Capability != "network.port_scan" || r.Target != "victim.invalid" || r.ContextID != "scan-1" ||
		r.Action != "refuse" || r.Status != "refused" || r.Executed || len(r.Argv) != 0 ||
		!strings.Contains(r.Reason, "no authorized engagement") || r.Effect != "read-only" || r.Mode != "active" || r.Time.IsZero() {
		t.Fatalf("audit record does not describe the refusal: %+v", r)
	}
}

func TestRunExecutesWhenAuthorizedAndAuditsArgv(t *testing.T) {
	c := runnable("network.port_scan", ReadOnly, Active, true)
	auth := &fakeAuthority{allow: true}
	recs, sink := collect()
	ex := &authExec{}

	rr := Run(c, map[string]string{"host": "lab.invalid"}, EngagementCtx{Authority: auth, Audit: sink}, ex.run)

	if rr.Status != StatusClean || ex.calls != 1 {
		t.Fatalf("authorized run: status=%v calls=%d, want clean/1 (%+v)", rr.Status, ex.calls, rr)
	}
	if len(auth.seen) != 1 || auth.seen[0] != "lab.invalid" {
		t.Fatalf("authority asked about %v, want [lab.invalid]", auth.seen)
	}
	r := (*recs)[0]
	if !r.Executed || r.Action != "allow" || r.Status != "clean" || len(r.Argv) != 2 || r.Argv[0] != "faketool" {
		t.Fatalf("audit record for an executed call: %+v", r)
	}
}

// Passive recon stays open: a purely passive, read-only capability needs no
// engagement and no authority, even when fail-closed is on, and still audits.
func TestPassiveCapabilityRunsWithNoEngagement(t *testing.T) {
	c := runnable("osint.passive_lookup", ReadOnly, Passive, true)
	recs, sink := collect()
	ex := &authExec{}
	// Fail-closed, nothing authorizes anything.
	ec := EngagementCtx{RequireAuthority: true, Authority: &fakeAuthority{allow: false, reason: "deny all"}, Audit: sink}

	rr := Run(c, map[string]string{"host": "victim.invalid"}, ec, ex.run)

	if rr.Status != StatusClean || ex.calls != 1 {
		t.Fatalf("passive capability: status=%v calls=%d, want clean/1 (%+v)", rr.Status, ex.calls, rr)
	}
	if ec.Authority.(*fakeAuthority).seen != nil {
		t.Fatalf("a passive capability must not even consult the authority: %v", ec.Authority.(*fakeAuthority).seen)
	}
	if len(*recs) != 1 || (*recs)[0].Status != "clean" || !(*recs)[0].Executed {
		t.Fatalf("passive call must still be audited: %+v", *recs)
	}
}

// The same target, same context: passive runs, active is refused — the pair the
// task's acceptance test asks for.
func TestSameTargetPassiveRunsActiveRefused(t *testing.T) {
	passive := runnable("osint.passive_lookup", ReadOnly, Passive, true)
	active := runnable("network.port_scan", ReadOnly, Active, true)
	ec := EngagementCtx{RequireAuthority: true, Authority: &fakeAuthority{allow: false, reason: "not authorized"}}
	args := map[string]string{"host": "victim.invalid"}

	exP, exA := &authExec{}, &authExec{}
	if rr := Run(passive, args, ec, exP.run); rr.Status != StatusClean || exP.calls != 1 {
		t.Fatalf("passive: %v calls=%d", rr.Status, exP.calls)
	}
	if rr := Run(active, args, ec, exA.run); rr.Status != StatusRefused || exA.calls != 0 {
		t.Fatalf("active: %v calls=%d", rr.Status, exA.calls)
	}
}

// RequireAuthority is the fail-closed switch: with no Authority wired, anything
// that needs authorization is refused rather than run unchecked.
func TestRequireAuthorityWithoutAuthorityFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name string
		c    *Capability
	}{
		{"active", runnable("a.active", ReadOnly, Active, true)},
		{"attended", runnable("a.attended", ReadOnly, Attended, true)},
		{"approval", runnable("a.approval", ReadOnly, Approval, true)},
		{"mutating", runnable("a.mutating", Mutating, Active, true)},
		{"intrusive no target", runnable("a.intrusive", Intrusive, Approval, false)},
		{"active no target", runnable("a.cloud", ReadOnly, Active, false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ex := &authExec{}
			args := map[string]string{}
			if tc.c.TargetInput != "" {
				args["host"] = "x.invalid"
			}
			rr := Run(tc.c, args, EngagementCtx{RequireAuthority: true, HumanPresent: true, ApprovalGranted: func(string, string) bool { return true }}, ex.run)
			if rr.Status != StatusRefused || ex.calls != 0 || !strings.Contains(rr.Decision.Reason, "fail-closed") {
				t.Fatalf("status=%v calls=%d reason=%q, want refused/0/fail-closed", rr.Status, ex.calls, rr.Decision.Reason)
			}
		})
	}
	// ...and the zero value keeps the historical behaviour (no fail-closed switch).
	ex := &authExec{}
	c := runnable("a.active", ReadOnly, Active, true)
	if rr := Run(c, map[string]string{"host": "x.invalid"}, EngagementCtx{}, ex.run); rr.Status != StatusClean {
		t.Fatalf("zero-value ctx must keep its old behaviour, got %v", rr.Status)
	}
}

// Capabilities with no target input still need an authorized engagement — the
// authority is consulted with an empty target (nothing to scope-check).
func TestNoTargetCapabilitiesStillNeedAuthorization(t *testing.T) {
	c := runnable("redteam.c2_like", Intrusive, Approval, false)
	auth := &fakeAuthority{allow: false, reason: "no engagement"}
	ex := &authExec{}
	rr := Run(c, nil, EngagementCtx{Authority: auth, HumanPresent: true, ApprovalGranted: func(string, string) bool { return true }}, ex.run)
	if rr.Status != StatusRefused || ex.calls != 0 {
		t.Fatalf("status=%v calls=%d", rr.Status, ex.calls)
	}
	if len(auth.seen) != 1 || auth.seen[0] != "" {
		t.Fatalf("authority should be asked with an empty target, got %v", auth.seen)
	}
}

func TestPassiveOnlyFloorRefusesEverythingNonPassive(t *testing.T) {
	auth := &fakeAuthority{allow: true} // even a fully authorized engagement
	for _, c := range []*Capability{
		runnable("a.active", ReadOnly, Active, true),
		runnable("a.attended", ReadOnly, Attended, true),
		runnable("a.mutating", Mutating, Active, true),
	} {
		ex := &authExec{}
		rr := Run(c, map[string]string{"host": "lab.invalid"}, EngagementCtx{Authority: auth, PassiveOnly: true, HumanPresent: true}, ex.run)
		if rr.Status != StatusRefused || ex.calls != 0 || !strings.Contains(rr.Decision.Reason, "passive-only") {
			t.Fatalf("%s under the passive floor: status=%v calls=%d reason=%q", c.ID, rr.Status, ex.calls, rr.Decision.Reason)
		}
	}
	if len(auth.seen) != 0 {
		t.Fatalf("the passive floor refuses before the authority is consulted, got %v", auth.seen)
	}
	// ...while a passive capability still runs under the floor.
	ex := &authExec{}
	if rr := Run(runnable("a.passive", ReadOnly, Passive, true), map[string]string{"host": "lab.invalid"}, EngagementCtx{Authority: auth, PassiveOnly: true}, ex.run); rr.Status != StatusClean || ex.calls != 1 {
		t.Fatalf("passive under the floor: %v calls=%d", rr.Status, ex.calls)
	}
}

// A policy refusal must never be masked as a coverage gap: with an unmet prereq
// AND no authorization, the verdict is refused, not not_assessable.
func TestAuthorizationIsCheckedBeforePrereqs(t *testing.T) {
	c := runnable("a.hw", ReadOnly, Active, true)
	c.Prereqs = []Prereq{{Kind: PrereqHardware, Detail: "radio", Check: func(EngagementCtx) (bool, string) { return false, "no radio" }}}
	rr := Run(c, map[string]string{"host": "x.invalid"}, EngagementCtx{Authority: &fakeAuthority{allow: false, reason: "unauthorized"}}, (&authExec{}).run)
	if rr.Status != StatusRefused {
		t.Fatalf("status = %v, want refused (unauthorized wins over a missing prereq)", rr.Status)
	}
	// Once authorized, the prereq is what stops it.
	rr = Run(c, map[string]string{"host": "x.invalid"}, EngagementCtx{Authority: &fakeAuthority{allow: true}}, (&authExec{}).run)
	if rr.Status != StatusNotAssessable {
		t.Fatalf("authorized + unmet prereq: status = %v, want not_assessable", rr.Status)
	}
}

// The authority sees the target AS REQUESTED, not the lab substitute a redirect
// would swap in afterwards.
func TestAuthorityIsAskedAboutTheRequestedTargetNotTheRedirect(t *testing.T) {
	c := runnable("web.probe", Mutating, Active, true)
	auth := &fakeAuthority{allow: true}
	recs, sink := collect()
	ex := &authExec{}
	ec := EngagementCtx{Authority: auth, Policy: testPolicy(), Audit: sink}

	rr := Run(c, map[string]string{"host": "host.docker.internal:3010"}, ec, ex.run)

	if rr.Decision.Action != ActRedirect || ex.calls != 1 {
		t.Fatalf("expected the live→lab redirect to run: %+v calls=%d", rr.Decision, ex.calls)
	}
	if len(auth.seen) != 1 || auth.seen[0] != "host.docker.internal:3010" {
		t.Fatalf("authority was asked about %v, want the requested live target", auth.seen)
	}
	r := (*recs)[0]
	if r.Target != "host.docker.internal:3010" || r.EffectiveTarget != "host.docker.internal:3100" || r.Action != "redirect" {
		t.Fatalf("audit must record both the requested and the effective target: %+v", r)
	}
	if len(ex.argv[0]) != 2 || ex.argv[0][1] != "host.docker.internal:3100" {
		t.Fatalf("the redirected argv must target the lab: %v", ex.argv)
	}
}

// Approval: a mutating action on a non-live host is held; the request hook queues
// it and its note rides on the refusal; once approved the same call runs.
func TestApprovalRequestIsQueuedAndGrantedOutOfBand(t *testing.T) {
	c := runnable("web.sqli_like", Mutating, Active, true)
	granted := false
	var asked []string
	ec := EngagementCtx{
		Authority:       &fakeAuthority{allow: true},
		ApprovalGranted: func(capID, target string) bool { return granted },
		RequestApproval: func(c *Capability, target, reason string) string {
			asked = append(asked, c.ID+"|"+target)
			return "approval request appr-1 queued for an operator"
		},
	}
	ex := &authExec{}
	args := map[string]string{"host": "lab.invalid"}

	rr := Run(c, args, ec, ex.run)
	if rr.Status != StatusRefused || rr.Decision.Action != ActRequireApproval || ex.calls != 0 {
		t.Fatalf("held call: status=%v action=%v calls=%d", rr.Status, rr.Decision.Action, ex.calls)
	}
	if !strings.Contains(rr.Decision.Reason, "requires explicit approval") || !strings.Contains(rr.Decision.Reason, "appr-1") {
		t.Fatalf("the refusal must say approval is needed and carry the queue note, got %q", rr.Decision.Reason)
	}
	if len(asked) != 1 || asked[0] != "web.sqli_like|lab.invalid" {
		t.Fatalf("RequestApproval calls = %v", asked)
	}

	granted = true // the operator approves out of band
	rr = Run(c, args, ec, ex.run)
	if rr.Status != StatusClean || ex.calls != 1 {
		t.Fatalf("approved call: status=%v calls=%d", rr.Status, ex.calls)
	}
	if len(asked) != 1 {
		t.Fatalf("an approved call must not queue another request: %v", asked)
	}
}

// Intrusive capabilities keep their attended/approval rules on top of
// authorization: authorized but no operator present is still not_assessable.
func TestAuthorizedIntrusiveStillNeedsAttendanceAndApproval(t *testing.T) {
	c := runnable("exploit.like", Intrusive, Approval, true)
	ex := &authExec{}
	auth := &fakeAuthority{allow: true}

	rr := Run(c, map[string]string{"host": "lab.invalid"}, EngagementCtx{Authority: auth}, ex.run)
	if rr.Status != StatusNotAssessable || ex.calls != 0 {
		t.Fatalf("no operator present: status=%v calls=%d", rr.Status, ex.calls)
	}
	rr = Run(c, map[string]string{"host": "lab.invalid"}, EngagementCtx{Authority: auth, HumanPresent: true}, ex.run)
	if rr.Status != StatusRefused || rr.Decision.Action != ActRequireApproval || ex.calls != 0 {
		t.Fatalf("operator present, no approval: status=%v action=%v calls=%d", rr.Status, rr.Decision.Action, ex.calls)
	}
	rr = Run(c, map[string]string{"host": "lab.invalid"}, EngagementCtx{Authority: auth, HumanPresent: true, ApprovalGranted: func(string, string) bool { return true }}, ex.run)
	if rr.Status != StatusClean || ex.calls != 1 {
		t.Fatalf("operator present + approved: status=%v calls=%d", rr.Status, ex.calls)
	}
}

func TestAuditCoversInvalidInputAndBlockedCommands(t *testing.T) {
	recs, sink := collect()
	c := runnable("network.port_scan", ReadOnly, Active, true)
	// Missing required input.
	rr := Run(c, map[string]string{}, EngagementCtx{Audit: sink}, (&authExec{}).run)
	if rr.Status != StatusError || len(*recs) != 1 || (*recs)[0].Status != "error" || !strings.Contains((*recs)[0].Reason, "host") {
		t.Fatalf("invalid input must be audited: %+v %+v", rr.Status, *recs)
	}
	// A command the terminal guard blocked: refused and NOT executed.
	blocked := func(string, []string) (ExecResult, error) {
		return ExecResult{Blocked: true, BlockReason: "guard said no"}, nil
	}
	rr = Run(c, map[string]string{"host": "x.invalid"}, EngagementCtx{Audit: sink}, blocked)
	last := (*recs)[len(*recs)-1]
	if rr.Status != StatusRefused || last.Executed || last.Status != "refused" || last.Reason != "guard said no" || len(last.Argv) == 0 {
		t.Fatalf("blocked command audit: %+v", last)
	}
}

func TestEveryCallIsAudited(t *testing.T) {
	recs, sink := collect()
	ec := EngagementCtx{Authority: &fakeAuthority{allow: true}, Audit: sink}
	for i := 0; i < 3; i++ {
		Run(runnable("network.port_scan", ReadOnly, Active, true), map[string]string{"host": "lab.invalid"}, ec, (&authExec{}).run)
	}
	if len(*recs) != 3 {
		t.Fatalf("audit records = %d, want 3", len(*recs))
	}
}

func TestRequiresAuthority(t *testing.T) {
	cases := []struct {
		effect Effect
		mode   Mode
		want   bool
	}{
		{ReadOnly, Passive, false},
		{ReadOnly, Active, true},
		{ReadOnly, Attended, true},
		{ReadOnly, Approval, true},
		{Mutating, Passive, true},
		{Mutating, Active, true},
		{Intrusive, Approval, true},
	}
	for _, tc := range cases {
		if got := requiresAuthority(&Capability{Effect: tc.effect, Mode: tc.mode}); got != tc.want {
			t.Errorf("requiresAuthority(%v,%v) = %v, want %v", tc.effect, tc.mode, got, tc.want)
		}
	}
}

// Every capability in the shipped catalog is classified one way or the other —
// pins the claim that passive recon stays open and everything else is gated, and
// that nothing slips through because of a mislabelled mode/effect.
func TestCatalogAuthorizationClassification(t *testing.T) {
	var open, gated int
	for _, c := range All() {
		if requiresAuthority(c) {
			gated++
			if c.Mode == Passive && c.Effect == ReadOnly {
				t.Errorf("%s is passive read-only but classified as gated", c.ID)
			}
			continue
		}
		open++
		if c.Mode != Passive || c.Effect != ReadOnly {
			t.Errorf("%s (%v/%v) is open but is not passive read-only", c.ID, c.Effect, c.Mode)
		}
	}
	if open == 0 || gated == 0 {
		t.Fatalf("catalog classification looks wrong: open=%d gated=%d", open, gated)
	}
	t.Logf("catalog: %d passive read-only (open), %d gated", open, gated)
}
