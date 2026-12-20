package capability

import (
	"strings"
	"testing"
)

func TestWebReplayPoCCapabilityDeclaresIntrusiveApproval(t *testing.T) {
	caps := WebExecCapabilities()
	if len(caps) != 1 {
		t.Fatalf("want exactly one Phase 2 capability, got %d", len(caps))
	}
	c := caps[0]
	if c.ID != "web.replay_poc" {
		t.Errorf("unexpected ID %q", c.ID)
	}
	if c.Effect != Intrusive {
		t.Errorf("want Effect=Intrusive, got %v", c.Effect)
	}
	if c.Mode != Approval {
		t.Errorf("want Mode=Approval, got %v", c.Mode)
	}
	if c.TargetInput != "target" {
		t.Errorf("want TargetInput=\"target\" (this one DOES take a live target), got %q", c.TargetInput)
	}
	// Must not be reachable from a scan's own specialist profile.
	if _, ok := ByID(c.ID); ok {
		t.Errorf("web.replay_poc must not be registered in the scan-selectable catalog (ByID)")
	}
}

func TestDecideRefusesReplayPoCWithoutApprovalOrAuthority(t *testing.T) {
	c := WebExecCapabilities()[0]
	dec := Decide(c, "https://example.com/x", EngagementCtx{})
	if dec.Action == ActAllow {
		t.Fatalf("an unauthorized/unapproved call must never be allowed, got %+v", dec)
	}
}

func TestDecideAllowsReplayPoCWhenAuthorizedAttendedAndApproved(t *testing.T) {
	c := WebExecCapabilities()[0]
	ec := EngagementCtx{
		HumanPresent:    true,
		Authority:       AuthorityFunc(func(*Capability, string) (bool, string) { return true, "" }),
		InScope:         func(string) bool { return true },
		ApprovalGranted: func(capID, _ string) bool { return capID == c.ID },
	}
	dec := Decide(c, "https://example.com/x", ec)
	if dec.Action != ActAllow {
		t.Fatalf("expected ActAllow once authorized+attended+approved, got %+v", dec)
	}
}

func TestDecideHoldsReplayPoCForApprovalWhenUnapproved(t *testing.T) {
	c := WebExecCapabilities()[0]
	ec := EngagementCtx{
		HumanPresent: true,
		Authority:    AuthorityFunc(func(*Capability, string) (bool, string) { return true, "" }),
		InScope:      func(string) bool { return true },
		// ApprovalGranted left nil: no approval on file yet.
	}
	dec := Decide(c, "https://example.com/x", ec)
	if dec.Action != ActRequireApproval {
		t.Fatalf("expected ActRequireApproval (held, not refused outright) when unapproved, got %+v", dec)
	}
}

func TestDecideRefusesReplayPoCWhenAuthorityDenies(t *testing.T) {
	c := WebExecCapabilities()[0]
	ec := EngagementCtx{
		HumanPresent:    true,
		Authority:       AuthorityFunc(func(*Capability, string) (bool, string) { return false, "out of scope" }),
		ApprovalGranted: func(capID, _ string) bool { return capID == c.ID },
	}
	dec := Decide(c, "https://example.com/x", ec)
	if dec.Action != ActRefuse {
		t.Fatalf("expected ActRefuse when Authority denies, got %+v", dec)
	}
}

func TestReplayPoCArgvCarriesOnlyMethodAndURL(t *testing.T) {
	argv, err := replayPoCArgv(map[string]string{"target": "https://example.com/x?y=1", "method": "POST"})
	if err != nil {
		t.Fatalf("replayPoCArgv: %v", err)
	}
	if len(argv) != 2 || argv[0] != "http-replay" {
		t.Fatalf("expected [\"http-replay\", spec], got %+v", argv)
	}
	spec := argv[1]
	for _, want := range []string{`"method":"POST"`, `"url":"https://example.com/x?y=1"`} {
		if !strings.Contains(spec, want) {
			t.Errorf("spec missing %q, got %s", want, spec)
		}
	}
}

func TestReplayPoCArgvDefaultsMethodToGET(t *testing.T) {
	argv, err := replayPoCArgv(map[string]string{"target": "https://example.com/x"})
	if err != nil {
		t.Fatalf("replayPoCArgv: %v", err)
	}
	if !strings.Contains(argv[1], `"method":"GET"`) {
		t.Errorf("expected default method GET, got %s", argv[1])
	}
}

func TestReplayPoCArgvRejectsEmptyTarget(t *testing.T) {
	if _, err := replayPoCArgv(map[string]string{}); err == nil {
		t.Error("expected an error for an empty target")
	}
}

func TestNormalizeReplayPoCOutcomes(t *testing.T) {
	found, _ := normalizeReplayPoC(ExecResult{Output: "HTTP 200 OK\n\nXALGORIX-MARKER-abc123 reflected"}, map[string]string{"marker": "XALGORIX-MARKER-abc123"})
	if len(found) != 1 || found[0].Status != StatusFound || found[0].Severity != "critical" {
		t.Fatalf("marker reappearing verbatim should be StatusFound/critical, got %+v", found)
	}

	noMatch, _ := normalizeReplayPoC(ExecResult{Output: "HTTP 404 Not Found\n\nnothing here"}, map[string]string{"marker": "XALGORIX-MARKER-abc123"})
	if len(noMatch) != 1 || noMatch[0].Status != StatusNotAssessable || noMatch[0].Confidence != "needs-review" {
		t.Fatalf("marker absent should be not_assessable/needs-review, never a silent clean, got %+v", noMatch)
	}

	noMarker, _ := normalizeReplayPoC(ExecResult{Output: "HTTP 200 OK\n\nsomething"}, map[string]string{})
	if len(noMarker) != 1 || noMarker[0].Status != StatusNotAssessable {
		t.Fatalf("no marker supplied should also be not_assessable (never auto-confirmed), got %+v", noMarker)
	}
}

func TestClassifyDestructive(t *testing.T) {
	cases := []struct {
		verif, desc string
		want        bool
	}{
		{"DROP TABLE users;", "", true},
		{"", "this PoC will delete the admin account", true},
		{"reflected XSS in search box", "alert(1) fires in the browser", false},
		{"", "resets the victim's password via the unauthenticated endpoint", true},
		{"confirms SQLi via boolean-based blind extraction", "", false},
	}
	for _, c := range cases {
		if got := ClassifyDestructive(c.verif, c.desc); got != c.want {
			t.Errorf("ClassifyDestructive(%q, %q) = %v, want %v", c.verif, c.desc, got, c.want)
		}
	}
}
