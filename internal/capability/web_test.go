package capability

import (
	"strings"
	"testing"
)

func TestWebCapsRegistered(t *testing.T) {
	for _, id := range []string{"web.tech_fingerprint", "web.content_discovery", "web.nuclei_scan", "web.sqli_probe", "web.xss_probe"} {
		if _, ok := ByID(id); !ok {
			t.Errorf("%s not registered", id)
		}
	}
}

func TestValidateURL(t *testing.T) {
	ok := []string{"http://host.docker.internal:3100/rest/products?q=1", "https://app.example"}
	for _, u := range ok {
		if _, err := validateURL(u); err != nil {
			t.Errorf("validateURL(%q) rejected: %v", u, err)
		}
	}
	bad := []string{"http://h/;rm -rf", "ftp://h/x", "notaurl", "http://h/`id`"}
	for _, u := range bad {
		if _, err := validateURL(u); err == nil {
			t.Errorf("validateURL(%q) should have been rejected", u)
		}
	}
}

func TestWhatwebNormalize(t *testing.T) {
	out := ExecResult{Output: "http://t:3100 [200 OK] Apache[2.4], JQuery, PHP[7.4], Country[RESERVED]\n"}
	fs, _ := normalizeWhatweb(out, nil)
	if len(fs) != 1 || !strings.Contains(fs[0].Detail, "Apache[2.4]") {
		t.Fatalf("whatweb = %+v", fs)
	}
}

func TestNucleiSeverityParse(t *testing.T) {
	out := ExecResult{Output: "[tech-detect] [http] [info] http://t\n[CVE-2021-1234] [http] [high] http://t/x\n"}
	fs, _ := normalizeNuclei(out, nil)
	if len(fs) != 2 {
		t.Fatalf("nuclei findings = %d", len(fs))
	}
	if fs[1].Severity != "high" {
		t.Errorf("sev = %q, want high", fs[1].Severity)
	}
}

func TestFeroxNormalize(t *testing.T) {
	out := ExecResult{Output: "200      GET       10l       20w     http://t:3100/admin\n301      GET        0l        0w     http://t:3100/img\nquiet line\n"}
	fs, _ := normalizeFerox(out, nil)
	if len(fs) != 2 {
		t.Fatalf("ferox findings = %d: %+v", len(fs), fs)
	}
}

func TestSQLiFindingOffersPivot(t *testing.T) {
	fs, _ := normalizeSQLi(ExecResult{Output: "sqlmap: parameter 'id' is injectable"}, nil)
	if len(fs) != 1 || fs[0].Severity != "high" {
		t.Fatalf("sqli = %+v", fs)
	}
	if len(fs[0].Pivots) != 1 || fs[0].Pivots[0].CapabilityID != "exploitation.exploit_lookup" {
		t.Fatalf("expected an exploitation pivot OFFER, got %+v", fs[0].Pivots)
	}
}

// labPolicy mirrors profiles.yaml: Demo Store :3010 is read-only-only and
// substitutes to juice-shop :3100.
func labPolicy() EngagementPolicy {
	return NewEngagementPolicy(
		[]string{"host.docker.internal:3010"},
		map[string]string{"host.docker.internal:3010": "host.docker.internal:3100"},
	)
}

func TestWebMutatingRedirectsLiveToLab(t *testing.T) {
	c, _ := ByID("web.sqli_probe")
	ec := EngagementCtx{Policy: labPolicy(), InScope: allowAll, HumanPresent: true}
	dec := Decide(c, "http://host.docker.internal:3010/rest/products?id=1", ec)
	if dec.Action != ActRedirect {
		t.Fatalf("live mutating gate = %v, want redirect; reason=%s", gateActionName(dec.Action), dec.Reason)
	}
	if !strings.Contains(dec.Target, "3100") {
		t.Errorf("redirect target = %q, want the :3100 lab substitute", dec.Target)
	}
}

func TestWebMutatingApprovalOnLab(t *testing.T) {
	c, _ := ByID("web.sqli_probe")
	fake := func(string, []string) (ExecResult, error) {
		return ExecResult{Output: "sqlmap: parameter 'id' is injectable"}, nil
	}
	args := map[string]string{"url": "http://host.docker.internal:3100/rest?id=1"}

	// in-scope lab, mutating, NOT approved -> require_approval, does not execute
	rr := Run(c, args, EngagementCtx{Policy: labPolicy(), InScope: allowAll, HumanPresent: true}, fake)
	if rr.Status != StatusRefused || rr.Decision.Action != ActRequireApproval {
		t.Fatalf("unapproved mutating = %v / %v, want refused/require_approval", rr.Status, gateActionName(rr.Decision.Action))
	}
	// approved -> runs, confirms SQLi, offers a pivot
	approved := EngagementCtx{Policy: labPolicy(), InScope: allowAll, HumanPresent: true,
		ApprovalGranted: func(string, string) bool { return true }}
	rr = Run(c, args, approved, fake)
	if rr.Status != StatusFound || len(rr.Findings) == 0 || len(rr.Findings[0].Pivots) != 1 {
		t.Fatalf("approved mutating = %v; findings=%+v", rr.Status, rr.Findings)
	}
}

func TestWebReconOutOfScopeRefused(t *testing.T) {
	c, _ := ByID("web.tech_fingerprint")
	denyAll := func(string) bool { return false }
	rr := Run(c, map[string]string{"url": "http://evil.example"},
		EngagementCtx{InScope: denyAll}, func(string, []string) (ExecResult, error) { return ExecResult{}, nil })
	if rr.Status != StatusRefused {
		t.Fatalf("out-of-scope status = %v, want refused", rr.Status)
	}
}

func TestWebReconRunsInScope(t *testing.T) {
	c, _ := ByID("web.tech_fingerprint")
	fake := func(string, []string) (ExecResult, error) {
		return ExecResult{Output: "http://t:3100 [200 OK] Apache, PHP[7.4]"}, nil
	}
	rr := Run(c, map[string]string{"url": "http://host.docker.internal:3100"}, EngagementCtx{InScope: allowAll}, fake)
	if rr.Status != StatusFound {
		t.Fatalf("recon in-scope = %v, want found; %+v", rr.Status, rr.Findings)
	}
}

// A target that does not answer leaves whatweb silent with exit 0 (it runs with
// --no-errors). That must come back not assessable, never clean.
func TestNormalizeWhatwebNoResponseIsNotAssessable(t *testing.T) {
	for _, out := range []string{"", "  \n"} {
		fs, err := normalizeWhatweb(ExecResult{Output: out}, map[string]string{"url": "http://lab.test:3999/"})
		if err != nil || len(fs) != 1 {
			t.Fatalf("output %q: findings = %v, err = %v; want one finding", out, fs, err)
		}
		if fs[0].Status != StatusNotAssessable {
			t.Errorf("output %q: status = %q, want %q", out, fs[0].Status, StatusNotAssessable)
		}
		if fs[0].Target != "http://lab.test:3999/" {
			t.Errorf("output %q: target = %q", out, fs[0].Target)
		}
	}
}
