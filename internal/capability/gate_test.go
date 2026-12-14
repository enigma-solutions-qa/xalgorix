package capability

import "testing"

func tcap(effect Effect, mode Mode) *Capability {
	return &Capability{ID: "X.t", ToolName: "x_t", Category: "X", TargetInput: "host", Effect: effect, Mode: mode,
		Inputs: []Input{{Name: "host", Required: true}}}
}

func allowAll(string) bool { return true }

func testPolicy() EngagementPolicy {
	return NewEngagementPolicy(
		[]string{"demo-store", "host.docker.internal:3010"},
		map[string]string{"host.docker.internal:3010": "host.docker.internal:3100"},
	)
}

func TestGate(t *testing.T) {
	grant := func(string, string) bool { return true }

	tests := []struct {
		name   string
		c      *Capability
		target string
		ec     EngagementCtx
		want   GateAction
		wantT  string // expected effective target when it matters
	}{
		{"read-only on live is allowed", tcap(ReadOnly, Active), "host.docker.internal:3010",
			EngagementCtx{Policy: testPolicy(), InScope: allowAll}, ActAllow, ""},
		{"mutating on live redirects to lab", tcap(Mutating, Active), "host.docker.internal:3010",
			EngagementCtx{Policy: testPolicy(), InScope: allowAll}, ActRedirect, "host.docker.internal:3100"},
		{"mutating on live without substitute refuses", tcap(Mutating, Active), "demo-store",
			EngagementCtx{Policy: testPolicy(), InScope: allowAll}, ActRefuse, ""},
		{"mutating on non-live needs approval", tcap(Mutating, Active), "example.com:80",
			EngagementCtx{Policy: testPolicy(), InScope: allowAll}, ActRequireApproval, ""},
		{"mutating on non-live with approval allowed", tcap(Mutating, Active), "example.com:80",
			EngagementCtx{Policy: testPolicy(), InScope: allowAll, ApprovalGranted: grant}, ActAllow, ""},
		{"attended without operator is not assessable", tcap(ReadOnly, Attended), "h:1",
			EngagementCtx{InScope: allowAll, HumanPresent: false}, ActNotAssessable, ""},
		{"attended with operator allowed", tcap(ReadOnly, Attended), "h:1",
			EngagementCtx{InScope: allowAll, HumanPresent: true}, ActAllow, ""},
		{"approval mode needs approval", tcap(ReadOnly, Approval), "h:1",
			EngagementCtx{InScope: allowAll}, ActRequireApproval, ""},
		{"out of scope refused", tcap(ReadOnly, Active), "h:1",
			EngagementCtx{InScope: func(string) bool { return false }}, ActRefuse, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Decide(tt.c, tt.target, tt.ec)
			if got.Action != tt.want {
				t.Fatalf("action = %v, want %v (reason %q)", got.Action, tt.want, got.Reason)
			}
			if tt.wantT != "" && got.Target != tt.wantT {
				t.Fatalf("target = %q, want %q", got.Target, tt.wantT)
			}
		})
	}
}

func TestPrereqNotAssessable(t *testing.T) {
	c := tcap(ReadOnly, Active)
	c.Prereqs = []Prereq{{Kind: PrereqHardware, Detail: "radio", Check: func(EngagementCtx) (bool, string) {
		return false, "no radio adapter present"
	}}}
	got := Decide(c, "h:1", EngagementCtx{InScope: allowAll})
	if got.Action != ActNotAssessable || got.Reason != "no radio adapter present" {
		t.Fatalf("got %v %q", got.Action, got.Reason)
	}
}

func TestAuthorityHostOf(t *testing.T) {
	cases := map[string][2]string{ // target -> {authority, host}
		"host.docker.internal:3010": {"host.docker.internal:3010", "host.docker.internal"},
		"https://demo-store:3010/x": {"demo-store:3010", "demo-store"},
		"example.com":               {"example.com", "example.com"},
	}
	for in, want := range cases {
		if a := AuthorityOf(in); a != want[0] {
			t.Errorf("AuthorityOf(%q)=%q want %q", in, a, want[0])
		}
		if h := HostOf(in); h != want[1] {
			t.Errorf("HostOf(%q)=%q want %q", in, h, want[1])
		}
	}
}

// TestIntrusiveIsAttendedByDefault pins the exploitation rule (DESIGN_SPEC §9):
// an intrusive capability invoked outside attended/approval mode, or with no
// operator present, is not_assessable — never allowed, never a pass — and only
// runs when an operator is present AND the run is approved.
func TestIntrusiveIsAttendedByDefault(t *testing.T) {
	grant := func(string, string) bool { return true }
	icap := func(m Mode, discipline string) *Capability {
		c := tcap(Intrusive, m)
		c.Discipline = discipline
		return c
	}
	pol := testPolicy().WithExploitation(map[string]string{
		"exploitation": "attended",
		"credentials":  "approval",
	})
	tests := []struct {
		name string
		c    *Capability
		ec   EngagementCtx
		want GateAction
	}{
		{"declared active: not assessable even with operator and approval", icap(Active, "exploitation"),
			EngagementCtx{Policy: pol, InScope: allowAll, HumanPresent: true, ApprovalGranted: grant}, ActNotAssessable},
		{"declared passive: not assessable", icap(Passive, "exploitation"),
			EngagementCtx{Policy: pol, InScope: allowAll, HumanPresent: true, ApprovalGranted: grant}, ActNotAssessable},
		{"approval mode, attended discipline, no operator: not assessable", icap(Approval, "exploitation"),
			EngagementCtx{Policy: pol, InScope: allowAll, ApprovalGranted: grant}, ActNotAssessable},
		{"attended mode, no operator: not assessable", icap(Attended, "exploitation"),
			EngagementCtx{Policy: pol, InScope: allowAll, ApprovalGranted: grant}, ActNotAssessable},
		{"discipline with no rule defaults to attended", icap(Approval, "unlisted"),
			EngagementCtx{Policy: pol, InScope: allowAll, ApprovalGranted: grant}, ActNotAssessable},
		{"no policy at all still defaults to attended", icap(Approval, "exploitation"),
			EngagementCtx{InScope: allowAll, ApprovalGranted: grant}, ActNotAssessable},
		{"operator present but not approved: held for approval", icap(Approval, "exploitation"),
			EngagementCtx{Policy: pol, InScope: allowAll, HumanPresent: true}, ActRequireApproval},
		{"operator present and approved: allowed", icap(Approval, "exploitation"),
			EngagementCtx{Policy: pol, InScope: allowAll, HumanPresent: true, ApprovalGranted: grant}, ActAllow},
		{"approval-only discipline, approved, no operator: allowed", icap(Approval, "credentials"),
			EngagementCtx{Policy: pol, InScope: allowAll, ApprovalGranted: grant}, ActAllow},
		{"approval-only discipline, not approved: held", icap(Approval, "credentials"),
			EngagementCtx{Policy: pol, InScope: allowAll}, ActRequireApproval},
		{"intrusive on a live read-only host is still redirected to the lab", icap(Approval, "exploitation"),
			EngagementCtx{Policy: pol, InScope: allowAll, HumanPresent: true, ApprovalGranted: grant}, ActRedirect},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := "example.com:80"
			if i == len(tests)-1 {
				target = "host.docker.internal:3010"
			}
			got := Decide(tt.c, target, tt.ec)
			if got.Action != tt.want {
				t.Fatalf("action = %v, want %v (reason %q)", got.Action, tt.want, got.Reason)
			}
			if got.Action == ActNotAssessable && got.Reason == "" {
				t.Fatal("not_assessable must carry a reason")
			}
		})
	}
}

// TestIntrusiveNeverExecutesUnattended checks the full Run path: the executor is
// not called and the result is not_assessable, not found/clean.
func TestIntrusiveNeverExecutesUnattended(t *testing.T) {
	called := false
	fake := func(string, []string) (ExecResult, error) { called = true; return ExecResult{}, nil }
	c := tcap(Intrusive, Active)
	c.Discipline = "exploitation"
	c.Adapter = func(map[string]string) ([]string, error) { return []string{"msfconsole", "-q"}, nil }
	c.Normalize = func(ExecResult, map[string]string) ([]Finding, error) {
		return []Finding{{Status: StatusClean}}, nil
	}
	rr := Run(c, map[string]string{"host": "10.0.0.5"}, EngagementCtx{InScope: allowAll}, fake)
	if called {
		t.Fatal("executor ran for an intrusive capability outside attended/approval mode")
	}
	if rr.Status != StatusNotAssessable {
		t.Fatalf("status = %q, want %q", rr.Status, StatusNotAssessable)
	}
}
