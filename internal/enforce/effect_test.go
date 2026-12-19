package enforce

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/approval"
	"github.com/xalgord/xalgorix/v4/internal/capability"
	"github.com/xalgord/xalgorix/v4/internal/effect"
)

// Nothing here sends a request: a hold is decided from the call it is given.

func holdQueue(t *testing.T) *approval.Queue {
	t.Helper()
	q, err := approval.Open(filepath.Join(t.TempDir(), "approvals.json"), 0)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func postCall(host string) HeldCall {
	return HeldCall{
		Kind: HoldRequest, CapID: RequestHTTPID, Tool: "http_request", Method: "POST",
		Destination: host, Class: effect.Mutating, Why: "POST changes state on the target",
		Detail: "POST https://" + host + "/api/users",
	}
}

func deleteCall(host string) HeldCall {
	h := postCall(host)
	h.Method, h.Class, h.Why, h.Detail = "DELETE", effect.Intrusive, "DELETE removes data on the target", "DELETE https://"+host+"/api/users/1"
	return h
}

var noPolicy = capability.EngagementPolicy{}

// A read-only call is never held, whatever else is true; a state-changing one is
// never released without an authorized engagement.
func TestJudgeHoldReadOnlyRunsAndNothingElseDoesWithoutAnEngagement(t *testing.T) {
	get := HeldCall{Kind: HoldRequest, CapID: RequestHTTPID, Tool: "http_request", Method: "GET", Destination: "lab.invalid:443", Class: effect.ReadOnly}
	for _, enf := range []*Enforcement{nil, {}, {Engagement: activeEngagement(t, "eng-1", []string{"lab.invalid"})}} {
		if v := enf.JudgeHold(get, noPolicy); v.Held() || v.Action != HoldAllow || v.Reason != "" {
			t.Fatalf("a read-only call was held: %+v", v)
		}
	}
	for _, enf := range []*Enforcement{nil, {}, {Approvals: holdQueue(t)}} {
		v := enf.JudgeHold(postCall("lab.invalid:443"), noPolicy)
		if v.Action != HoldRefuse || !strings.Contains(v.Reason, "no authorized, active engagement covers this scan") {
			t.Fatalf("a POST with no engagement: %+v", v)
		}
		// Nothing is asked of an operator for a scan nobody authorized.
		if q := enf.QueueHold(postCall("lab.invalid:443"), v); q.ApprovalID != "" || q.Action != HoldRefuse {
			t.Fatalf("QueueHold on a refusal: %+v", q)
		}
	}
}

// The life of one hold: held and queued, the pending request reused, released by
// the operator's approval for exactly that reach.
func TestJudgeHoldIsReleasedByTheOperatorForOneReachOnly(t *testing.T) {
	q := holdQueue(t)
	sink := &MemorySink{}
	enf := &Enforcement{ScanID: "scan-1", Engagement: activeEngagement(t, "eng-1", []string{"lab.invalid", "other.invalid"}), Approvals: q, Audit: sink}
	post := postCall("lab.invalid:443")

	v := enf.JudgeHold(post, noPolicy)
	if v.Action != HoldRequireApproval || !v.Held() || v.ApprovalID != "" ||
		!strings.Contains(v.Reason, "http_request POST lab.invalid:443 is mutating (POST changes state on the target)") ||
		!strings.Contains(v.Reason, "held for an operator's approval and was not run") {
		t.Fatalf("first call: %+v", v)
	}
	// Judging alone asks nothing: the queue is written by QueueHold.
	if len(q.Pending("eng-1")) != 0 {
		t.Fatal("JudgeHold queued a request")
	}
	v = enf.QueueHold(post, v)
	enf.AuditHold(post, "ctx-1", v)
	if v.ApprovalID == "" || !strings.Contains(v.Reason, "Approval request "+v.ApprovalID+" is waiting for an operator") ||
		!strings.Contains(v.Reason, "repeat the same call") {
		t.Fatalf("queued verdict: %+v", v)
	}
	pending := q.Pending("eng-1")
	if len(pending) != 1 {
		t.Fatalf("pending = %+v", pending)
	}
	p := pending[0]
	if p.ID != v.ApprovalID || p.CapabilityID != RequestHTTPID || p.ToolName != "http_request" || p.Target != "http_request POST lab.invalid:443" ||
		p.Effect != "mutating" || p.Kind != HoldRequest || p.Method != "POST" || p.Destination != "lab.invalid:443" ||
		p.Detail != "POST https://lab.invalid:443/api/users" || p.Reason != "POST changes state on the target" {
		t.Fatalf("the approval request does not describe the call: %+v", p)
	}

	// The model repeats the call before anyone answered: still held, same request.
	again := enf.QueueHold(post, enf.JudgeHold(post, noPolicy))
	if again.Action != HoldRequireApproval || again.ApprovalID != v.ApprovalID || len(q.Pending("eng-1")) != 1 {
		t.Fatalf("repeat before the decision: %+v, pending %d", again, len(q.Pending("eng-1")))
	}

	if err := q.Decide(v.ApprovalID, true, "ops", "lab only"); err != nil {
		t.Fatal(err)
	}
	released := enf.JudgeHold(post, noPolicy)
	if released.Held() || released.ApprovalID != v.ApprovalID {
		t.Fatalf("after the approval: %+v", released)
	}
	// Releasing writes nothing here: the reach gate records the call where it runs.
	enf.AuditHold(post, "ctx-1", released)

	// The approval covers that tool, method and destination, nothing wider.
	others := []HeldCall{postCall("other.invalid:443"), postCall("lab.invalid:8443"), deleteCall("lab.invalid:443")}
	put := postCall("lab.invalid:443")
	put.Method = "PUT"
	viaProxy := postCall("lab.invalid:443")
	viaProxy.Tool = "send_request"
	shell := HeldCall{Kind: HoldShell, CapID: ShellExecID, Tool: "terminal_execute", Method: "curl POST", Destination: "lab.invalid:443", Class: effect.Mutating}
	named := postCall("lab.invalid:443")
	named.Qualifier = "delete"
	for _, h := range append(others, put, viaProxy, shell, named) {
		if v := enf.JudgeHold(h, noPolicy); !v.Held() {
			t.Errorf("the approval of %q released %q", post.Reach(), h.Reach())
		}
	}
	// Another engagement's scan is not covered either.
	other := &Enforcement{Engagement: activeEngagement(t, "eng-2", []string{"lab.invalid"}), Approvals: q}
	if v := other.JudgeHold(post, noPolicy); !v.Held() {
		t.Error("an approval crossed engagements")
	}

	recs := sink.Records()
	if len(recs) != 1 {
		t.Fatalf("audit records = %d, want the one hold: %+v", len(recs), recs)
	}
	r := recs[0]
	if r.Action != "require_approval" || r.Status != "refused" || r.Executed || r.Capability != RequestHTTPID || r.Tool != "http_request" ||
		r.Discipline != "request" || r.Effect != "mutating" || r.Mode != "approval" || r.Target != "lab.invalid:443" ||
		r.ApprovalID != v.ApprovalID || r.ScanID != "scan-1" || r.EngagementID != "eng-1" || r.ContextID != "ctx-1" ||
		len(r.Argv) != 1 || r.Argv[0] != "POST https://lab.invalid:443/api/users" || r.Time.IsZero() ||
		!strings.Contains(r.Reason, v.ApprovalID) {
		t.Fatalf("hold audit record: %+v", r)
	}
}

// A denial is kept: the reach stays refused and nobody is asked again.
func TestJudgeHoldDenialStands(t *testing.T) {
	q := holdQueue(t)
	enf := &Enforcement{Engagement: activeEngagement(t, "eng-1", []string{"lab.invalid"}), Approvals: q}
	post := postCall("lab.invalid:443")
	v := enf.QueueHold(post, enf.JudgeHold(post, noPolicy))
	if err := q.Decide(v.ApprovalID, false, "ops", "not on this target"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		d := enf.QueueHold(post, enf.JudgeHold(post, noPolicy))
		if d.Action != HoldRefuse || d.ApprovalID != v.ApprovalID || !strings.Contains(d.Reason, "An operator denied it") ||
			!strings.Contains(d.Reason, "not on this target") || !strings.Contains(d.Reason, "do not repeat the call") {
			t.Fatalf("after the denial: %+v", d)
		}
	}
	if n := len(q.Pending("")); n != 0 {
		t.Fatalf("a denied reach was asked for again: %d pending", n)
	}
	// The denial covers that reach only.
	if v := enf.JudgeHold(postCall("lab.invalid:8443"), noPolicy); v.Action != HoldRequireApproval {
		t.Fatalf("another destination after the denial: %+v", v)
	}
}

// With no queue attached nothing can be approved, and the refusal says so.
func TestJudgeHoldWithoutAQueueStaysHeld(t *testing.T) {
	enf := &Enforcement{Engagement: activeEngagement(t, "eng-1", []string{"lab.invalid"})}
	post := postCall("lab.invalid:443")
	v := enf.QueueHold(post, enf.JudgeHold(post, noPolicy))
	if v.Action != HoldRequireApproval || v.ApprovalID != "" || !strings.Contains(v.Reason, "No approval queue is available") {
		t.Fatalf("no queue: %+v", v)
	}
}

// An intrusive call needs an operator present as well as the approval, and an
// approval given for a mutating call never releases it.
func TestJudgeHoldIntrusiveNeedsAnOperatorPresentAndAnApproval(t *testing.T) {
	q := holdQueue(t)
	sink := &MemorySink{}
	eng := activeEngagement(t, "eng-1", []string{"lab.invalid"})
	del := deleteCall("lab.invalid:443")
	if got := del.Reach(); got != "http_request DELETE lab.invalid:443 [intrusive]" {
		t.Fatalf("reach = %q", got)
	}

	// Nobody present: an unattended scan, or one a machine API token started.
	for _, present := range []func() bool{nil, func() bool { return false }} {
		enf := &Enforcement{Engagement: eng, Approvals: q, Audit: sink, HumanPresent: present}
		v := enf.JudgeHold(del, noPolicy)
		if v.Action != HoldNotAssessable || !strings.Contains(v.Reason, "No operator is present") ||
			!strings.Contains(v.Reason, "never one a machine API token started") {
			t.Fatalf("nobody present: %+v", v)
		}
		if v = enf.QueueHold(del, v); v.ApprovalID != "" {
			t.Fatalf("an approval was asked for a call nobody can attend: %+v", v)
		}
		enf.AuditHold(del, "ctx-1", v)
	}
	if n := len(q.Pending("")); n != 0 {
		t.Fatalf("pending = %d", n)
	}
	// Even an approval on file does not make it run unattended.
	if _, err := q.Enqueue(approval.Request{ID: "appr-pre", EngagementID: "eng-1", CapabilityID: RequestHTTPID, Target: del.Reach()}); err != nil {
		t.Fatal(err)
	}
	if err := q.Decide("appr-pre", true, "ops", ""); err != nil {
		t.Fatal(err)
	}
	unattended := &Enforcement{Engagement: eng, Approvals: q}
	if v := unattended.JudgeHold(del, noPolicy); v.Action != HoldNotAssessable {
		t.Fatalf("an approval released an intrusive call with nobody present: %+v", v)
	}
	attended := &Enforcement{Engagement: eng, Approvals: q, HumanPresent: func() bool { return true }}
	if v := attended.JudgeHold(del, noPolicy); v.Held() || v.ApprovalID != "appr-pre" {
		t.Fatalf("attended and approved: %+v", v)
	}

	// Attended, not yet approved: held for that operator.
	del2 := deleteCall("lab.invalid:8443")
	v := attended.JudgeHold(del2, noPolicy)
	if v.Action != HoldRequireApproval || !strings.Contains(v.Reason, "held for the approval of the operator attending this scan") {
		t.Fatalf("attended, not approved: %+v", v)
	}
	// A mutating approval for the same tool, method and destination is not it.
	same := del2
	same.Class = effect.Mutating
	sv := attended.QueueHold(same, attended.JudgeHold(same, noPolicy))
	if err := q.Decide(sv.ApprovalID, true, "ops", ""); err != nil {
		t.Fatal(err)
	}
	if v := attended.JudgeHold(same, noPolicy); v.Held() {
		t.Fatalf("the mutating call after its approval: %+v", v)
	}
	if v := attended.JudgeHold(del2, noPolicy); v.Action != HoldRequireApproval {
		t.Fatalf("a mutating approval released an intrusive call: %+v", v)
	}

	recs := sink.Records()
	if len(recs) != 2 {
		t.Fatalf("audit records = %d: %+v", len(recs), recs)
	}
	for _, r := range recs {
		if r.Action != "not_assessable" || r.Status != "not_assessable" || r.Executed || r.Effect != "intrusive" || r.Mode != "attended" || r.ApprovalID != "" {
			t.Fatalf("not-assessable audit record: %+v", r)
		}
	}
}

// The live-versus-lab rule of the typed gate: a target the engagement policy
// marks read-only-only takes no state-changing call, approved or not.
func TestJudgeHoldRefusesALiveTargetOutright(t *testing.T) {
	pol := capability.NewEngagementPolicy([]string{"live.invalid:3010", "shop.invalid"}, map[string]string{"live.invalid:3010": "live.invalid:3100"})
	q := holdQueue(t)
	eng := activeEngagement(t, "eng-1", []string{"live.invalid:3010", "live.invalid:3100", "shop.invalid"})
	enf := &Enforcement{Engagement: eng, Approvals: q, HumanPresent: func() bool { return true }}

	live := postCall("live.invalid:3010")
	// An approval on file must not matter.
	if _, err := q.Enqueue(approval.Request{ID: "appr-live", EngagementID: "eng-1", CapabilityID: RequestHTTPID, Target: live.Reach()}); err != nil {
		t.Fatal(err)
	}
	if err := q.Decide("appr-live", true, "ops", ""); err != nil {
		t.Fatal(err)
	}
	v := enf.JudgeHold(live, pol)
	if v.Action != HoldRefuse || !strings.Contains(v.Reason, "live.invalid:3010 is a live target that only takes read-only requests") ||
		!strings.Contains(v.Reason, "no approval can release it") || !strings.Contains(v.Reason, "lab copy is live.invalid:3100") {
		t.Fatalf("a POST to a live target: %+v", v)
	}
	if v = enf.QueueHold(live, v); v.ApprovalID != "" || len(q.Pending("")) != 0 {
		t.Fatalf("an approval was asked for a call that can never run: %+v", v)
	}
	// Intrusive too, and before attendance is even considered.
	if v := (&Enforcement{Engagement: eng}).JudgeHold(deleteCall("shop.invalid:443"), pol); v.Action != HoldRefuse ||
		!strings.Contains(v.Reason, "shop.invalid:443 is a live target") || strings.Contains(v.Reason, "lab copy") {
		t.Fatalf("a DELETE to a live target with no lab copy: %+v", v)
	}
	// The lab copy on another port of the same host is not the live target.
	if v := enf.JudgeHold(postCall("live.invalid:3100"), pol); v.Action != HoldRequireApproval {
		t.Fatalf("a POST to the lab copy: %+v", v)
	}
	// Reading the live target is what the rule leaves open.
	get := HeldCall{Kind: HoldRequest, CapID: RequestHTTPID, Tool: "http_request", Method: "GET", Destination: "live.invalid:3010", Class: effect.ReadOnly}
	if v := enf.JudgeHold(get, pol); v.Held() {
		t.Fatalf("a GET to a live target: %+v", v)
	}

	// A click acts on the page that is open and names no destination: with a
	// live target in the engagement it could land there, so it is refused.
	click := HeldCall{Kind: HoldBrowser, CapID: RequestBrowserID, Tool: "browser_action", Method: effect.BrowserInteract, Class: effect.Mutating, Detail: "browser_action click selector=#buy"}
	if v := enf.JudgeHold(click, pol); v.Action != HoldRefuse || !strings.Contains(v.Reason, "acts on the page the browser has open") {
		t.Fatalf("a click in an engagement that covers a live target: %+v", v)
	}
	labOnly := &Enforcement{Engagement: activeEngagement(t, "eng-lab", []string{"http://live.invalid:3100/"}), Approvals: q}
	if v := labOnly.JudgeHold(click, pol); v.Action != HoldRequireApproval {
		t.Fatalf("a click in an engagement that covers only the lab: %+v", v)
	}
}

func TestHeldCallLabelAndReach(t *testing.T) {
	cases := []struct {
		h            HeldCall
		label, reach string
	}{
		{postCall("lab.invalid:443"), "http_request POST lab.invalid:443", "http_request POST lab.invalid:443"},
		{deleteCall("lab.invalid:443"), "http_request DELETE lab.invalid:443", "http_request DELETE lab.invalid:443 [intrusive]"},
		{HeldCall{Tool: "browser_action", Method: effect.BrowserInteract, Class: effect.Mutating}, "browser_action interact", "browser_action interact"},
		{HeldCall{Tool: "http_request", Method: "GET", Destination: "lab.invalid:443", Qualifier: "delete", Class: effect.Mutating},
			"http_request GET lab.invalid:443", "http_request GET lab.invalid:443 action=delete"},
		{HeldCall{Tool: "send_request", Method: "POST", Destination: "lab.invalid:80", Qualifier: "purge", Class: effect.Intrusive},
			"send_request POST lab.invalid:80", "send_request POST lab.invalid:80 action=purge [intrusive]"},
		{HeldCall{Tool: "terminal_execute", Method: "curl POST", Destination: "lab.invalid:80", Class: effect.Mutating},
			"terminal_execute curl POST lab.invalid:80", "terminal_execute curl POST lab.invalid:80"},
		{HeldCall{Tool: "terminal_execute", Method: "responder", Class: effect.Intrusive}, "terminal_execute responder", "terminal_execute responder [intrusive]"},
	}
	for _, c := range cases {
		if got := c.h.Label(); got != c.label {
			t.Errorf("label = %q, want %q", got, c.label)
		}
		if got := c.h.Reach(); got != c.reach {
			t.Errorf("reach = %q, want %q", got, c.reach)
		}
	}
}

func TestHoldDestination(t *testing.T) {
	cases := map[string]string{
		"https://Lab.Invalid/api/users?id=1":   "lab.invalid:443",
		"http://lab.invalid":                   "lab.invalid:80",
		"http://lab.invalid:8080/x":            "lab.invalid:8080",
		"https://user:secret@lab.invalid/path": "lab.invalid:443",
		"https://lab.invalid.:443/":            "lab.invalid:443",
		"ws://lab.invalid/socket":              "lab.invalid:80",
		"wss://lab.invalid/socket":             "lab.invalid:443",
		"lab.invalid":                          "lab.invalid",
		"LAB.invalid:3000":                     "lab.invalid:3000",
		"10.9.8.7":                             "10.9.8.7",
		"10.9.8.0/24":                          "10.9.8.0/24",
		"http://[2001:db8::1]:8080/x":          "[2001:db8::1]:8080",
		"https://[2001:db8::1]/x":              "[2001:db8::1]:443",
		"[2001:db8::1]":                        "[2001:db8::1]",
		"root@lab.invalid":                     "lab.invalid",
		"  ":                                   "",
		"":                                     "",
	}
	for in, want := range cases {
		if got := HoldDestination(in); got != want {
			t.Errorf("HoldDestination(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAuditEffectLabels(t *testing.T) {
	cases := []struct {
		label, mode string
		held        bool
		effect, out string
	}{
		{"", "active", true, "unclassified", "active"},
		{"", "none", false, "unclassified", "none"},
		{"read-only", "active", true, "read-only", "active"},
		{"mutating", "active", true, "mutating", "approval"},
		{"intrusive", "active", true, "intrusive", "attended"},
		// A refusal by the reach gate keeps the reach gate's own mode.
		{"mutating", "none", false, "mutating", "none"},
	}
	for _, c := range cases {
		if e, m := AuditEffect(c.label, c.mode, c.held); e != c.effect || m != c.out {
			t.Errorf("AuditEffect(%q, %q, %v) = %q, %q; want %q, %q", c.label, c.mode, c.held, e, m, c.effect, c.out)
		}
	}
}

// What the operator and the audit trail are shown has its secrets masked, and a
// long command is cut.
func TestQueueHoldMasksAndBoundsTheDetail(t *testing.T) {
	q := holdQueue(t)
	sink := &MemorySink{}
	enf := &Enforcement{Engagement: activeEngagement(t, "eng-1", []string{"lab.invalid"}), Approvals: q, Audit: sink}
	h := HeldCall{
		Kind: HoldShell, CapID: ShellExecID, Tool: "terminal_execute", Method: "curl POST", Destination: "lab.invalid:80", Class: effect.Mutating,
		Detail: "curl -X POST -H 'Authorization: Bearer abcdef0123456789' -d 'a=1' http://lab.invalid/api " + strings.Repeat("x", 900),
	}
	v := enf.QueueHold(h, enf.JudgeHold(h, noPolicy))
	enf.AuditHold(h, "", v)
	p, ok := q.Get(v.ApprovalID)
	if !ok {
		t.Fatal("no approval request")
	}
	if strings.Contains(p.Detail, "abcdef0123456789") || !strings.HasSuffix(p.Detail, "…") || len(p.Detail) > maxHoldDetail+len("…") {
		t.Fatalf("approval detail: %d bytes, %q", len(p.Detail), p.Detail)
	}
	if recs := sink.Records(); len(recs) != 1 || strings.Contains(recs[0].Argv[0], "abcdef0123456789") || recs[0].Argv[0] != RedactCommand(h.Detail) ||
		recs[0].Discipline != "shell" {
		t.Fatalf("audit record: %+v", recs)
	}
}

// The passive floor refuses first: under it nothing that changes a target runs,
// and nothing is held for approval, with an authorization or without one, with
// an operator present or not, and whatever is already on file in the queue.
func TestJudgeHoldRefusesUnderThePassiveFloorAndNeverHolds(t *testing.T) {
	on := func() bool { return true }
	q := holdQueue(t)
	eng := activeEngagement(t, "eng-1", []string{"lab.invalid"})
	post, del := postCall("lab.invalid:443"), deleteCall("lab.invalid:443")

	// An approval for exactly this call, decided before the floor applied.
	open := &Enforcement{Engagement: eng, Approvals: q}
	pending := open.QueueHold(post, open.JudgeHold(post, noPolicy))
	if err := q.Decide(pending.ApprovalID, true, "ops", ""); err != nil {
		t.Fatal(err)
	}
	if v := open.JudgeHold(post, noPolicy); v.Held() {
		t.Fatalf("the approved call without the floor: %+v", v)
	}

	for name, enf := range map[string]*Enforcement{
		"an authorized engagement, operator present": {Engagement: eng, Approvals: q, Passive: on, HumanPresent: on},
		"no engagement":               {Approvals: q, Passive: on},
		"passive-only reconnaissance": {Engagement: eng, Approvals: q, Passive: on, PassiveRecon: on},
	} {
		for _, h := range []HeldCall{post, del} {
			v := enf.JudgeHold(h, noPolicy)
			if v.Action != HoldRefuse || v.ApprovalID != "" || !strings.Contains(v.Reason, "is not run and is not held for approval") {
				t.Errorf("%s, %s: %+v", name, h.Method, v)
			}
			lead := "passive-only scan: "
			if enf.PassiveRecon != nil {
				lead = PassiveReconLead
			}
			if !strings.HasPrefix(v.Reason, lead) {
				t.Errorf("%s, %s: the refusal does not name the floor: %q", name, h.Method, v.Reason)
			}
			// A refusal is not a wait: nothing is asked of an operator.
			if qv := enf.QueueHold(h, v); qv.ApprovalID != "" || qv.Action != HoldRefuse {
				t.Errorf("%s, %s: QueueHold on a floor refusal: %+v", name, h.Method, qv)
			}
		}
		// Reading is not the hold's business, under the floor or not.
		get := HeldCall{Kind: HoldRequest, CapID: RequestHTTPID, Tool: "http_request", Method: "GET", Destination: "crt.sh:443", Class: effect.ReadOnly}
		if v := enf.JudgeHold(get, noPolicy); v.Held() {
			t.Errorf("%s: a read-only call was refused: %+v", name, v)
		}
	}
	if n := len(q.Pending("")); n != 0 {
		t.Fatalf("the floor queued an approval: %+v", q.Pending(""))
	}
}
