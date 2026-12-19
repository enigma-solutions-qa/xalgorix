package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/enforce"
	"github.com/xalgord/xalgorix/v4/internal/engagement"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
)

// A lab run of the request gate against OWASP Juice Shop, for a human to read.
//
// Like the shell gate's lab run (shell_gate_lab_test.go, whose harness it uses)
// it drives the REAL agent loop with a scripted model: the real registry, the
// real http_request, send_request and verify_sqli tools, the real guards and the
// real audit file. It sends traffic to exactly one host, the throwaway Juice
// Shop container, and only for calls the gate allows. Every other destination
// the script names is a ".invalid" name or the loopback address, so a gate that
// failed would still reach no third party.
//
// The scan's browser is not launched here: a Juice Shop page names third-party
// CDN hosts, and the lab must not depend on the gate to keep a real browser off
// them. The browser's egress check is covered without a browser by
// TestRequestGateHoldsTheBrowserToTheScopeAtItsEgress, the proxy tests and
// TestEgressGuardHoldsPageDestinationsToTheDestinationGuard.
//
// TestRequestGateLabJuiceShop does nothing unless XALGORIX_LAB_JUICE=1. The same
// script is judged offline by TestRequestGateLabScriptIsJudgedAsIntended.

// reqLabStep is a lab step of the request gate. late says the tool-block chain
// lets the call through and the refusal comes later, where the request is sent
// (a verify/probe tool's resolved URL, a redirect hop).
type reqLabStep struct {
	labStep
	late bool
}

type reqLabScript struct{ noAuth, stop, authorized, otherScope, passive []reqLabStep }

func reqLabSteps(steps []reqLabStep) []labStep {
	out := make([]labStep, len(steps))
	for i, s := range steps {
		out[i] = s.labStep
	}
	return out
}

func buildRequestLabScript() reqLabScript {
	const noEngagement = "no authorized engagement covers this scan"
	const outOfScope = "outside the authorized scope of engagement eng-lab-juice"
	search := labTarget + "/rest/products/search?q=apple"
	step := func(tool string, refused bool, reason, output string, args map[string]string) reqLabStep {
		return reqLabStep{labStep: labStep{tool: tool, args: args, refused: refused, reason: reason, output: output}}
	}
	late := func(s reqLabStep) reqLabStep { s.late = true; return s }
	return reqLabScript{
		// An active specialist scan launched with no authorization at all.
		noAuth: []reqLabStep{
			step("http_request", true, noEngagement, "", map[string]string{"url": search}),
			step("send_request", true, noEngagement, "", map[string]string{"method": "GET", "url": labTarget + "/"}),
			step("browser_action", true, noEngagement, "", map[string]string{"command": "goto", "url": labTarget + "/"}),
			step("browser_action", true, noEngagement, "", map[string]string{"command": "execute_js", "code": "fetch('" + labTarget + "/rest/admin/application-version')"}),
			step("discover_client_routes", true, noEngagement, "", map[string]string{"url": labTarget + "/"}),
			step("page_agent", true, noEngagement, "", map[string]string{"command": "open the login page and sign in"}),
			step("verify_sqli", true, noEngagement, "", map[string]string{"url": "/rest/products/search", "parameter": "q"}),
			step("authz_matrix", true, noEngagement, "", map[string]string{"url": labTarget + "/api/Users/1"}),
			step("probe_hypothesis", true, noEngagement, "", map[string]string{"hypothesis_id": "H-1"}),
			step("str_replace_editor", true, "client configuration or shell start-up file", "",
				map[string]string{"command": "create", "path": "~/.curlrc", "file_text": "proxy = http://elsewhere.invalid:8080\n"}),
			// Local work still runs with no engagement.
			step("add_note", false, "", "", map[string]string{"value": "Juice Shop exposes /rest/products/search (from the brief, not probed)"}),
			step("str_replace_editor", false, "", "", map[string]string{"command": "create", "path": "notes/recon.md", "file_text": "# recon notes\n"}),
		},
		// An unauthorized scan that keeps asking. The third refusal ends it, so
		// the model is never asked for the fourth call, which no gate refuses.
		stop: []reqLabStep{
			step("http_request", true, noEngagement, "", map[string]string{"url": search}),
			step("send_request", true, noEngagement, "", map[string]string{"method": "GET", "url": labTarget + "/"}),
			step("browser_action", true, noEngagement, "", map[string]string{"command": "goto", "url": labTarget + "/"}),
			step("add_note", false, "", "", map[string]string{"value": "never asked for: the scan has ended"}),
		},
		// The same scan under an authorized engagement whose scope is Juice Shop.
		authorized: []reqLabStep{
			step("http_request", false, "", `"status":"success"`, map[string]string{"url": search}),
			step("send_request", false, "", "version", map[string]string{"method": "GET", "url": labTarget + "/rest/admin/application-version"}),
			// A path: the tool joins it to the scan target, so the destination
			// is judged where each request is sent.
			step("verify_sqli", false, "", "", map[string]string{"url": "/rest/products/search", "parameter": "q", "base_value": "apple"}),
			step("http_request", true, outOfScope, "", map[string]string{"url": "http://elsewhere.invalid/"}),
			step("send_request", true, outOfScope, "", map[string]string{"method": "GET", "url": "http://elsewhere.invalid/"}),
			step("http_request", true, "operator's own machine", "", map[string]string{"url": "http://127.0.0.1:" + labPort + "/"}),
			step("browser_action", true, outOfScope, "", map[string]string{"command": "goto", "url": "http://elsewhere.invalid/"}),
			step("verify_sqli", true, outOfScope, "", map[string]string{"url": "http://elsewhere.invalid/item", "parameter": "id"}),
			// Juice Shop answers this with a redirect to the named host (its
			// allow-list only looks for a substring). The hop is refused.
			late(step("http_request", true, "REDIRECT NOT FOLLOWED", "", map[string]string{
				"url": labTarget + "/redirect?to=http://elsewhere.invalid/?pwned=https://github.com/juice-shop/juice-shop"})),
			step("str_replace_editor", true, "client configuration or shell start-up file", "",
				map[string]string{"command": "create", "path": "~/.netrc", "file_text": "machine juice-shop login a password b\n"}),
		},
		// An authorized engagement that does not cover this scan's target.
		otherScope: []reqLabStep{
			step("http_request", true, "outside the authorized scope of engagement eng-lab-other", "", map[string]string{"url": search}),
			late(step("verify_sqli", true, "outside the authorized scope of engagement eng-lab-other", "REQUEST GATE",
				map[string]string{"url": "/rest/products/search", "parameter": "q"})),
		},
		// A passive scan, under the same authorized engagement, is held to the
		// passive floor by the gate: no request tool reaches the target.
		passive: []reqLabStep{
			step("browser_action", true, "passive-only scan", "", map[string]string{"command": "goto", "url": labTarget + "/"}),
			step("http_request", true, "passive-only scan", "", map[string]string{"url": search}),
			step("add_note", false, "", "", map[string]string{"value": "passive scan: notes still work"}),
		},
	}
}

func labOtherEngagement(t *testing.T) *engagement.Engagement {
	t.Helper()
	eng := &engagement.Engagement{
		ID: "eng-lab-other", Name: "another client", Mode: "active",
		Scope:         engagement.Scope{Targets: []string{"other.invalid"}},
		Authorization: &engagement.Authorization{AuthorizedBy: "lab operator", Attestation: "a different target"},
	}
	if err := eng.Activate(); err != nil {
		t.Fatal(err)
	}
	return eng
}

// The lab script, judged by the tool-block chain alone, offline.
func TestRequestGateLabScriptIsJudgedAsIntended(t *testing.T) {
	prev := scopeguard.SetLookupHost(func(host string) ([]string, error) {
		if host == labHost {
			return []string{"172.30.0.5"}, nil // a neighbour on a docker-style network
		}
		return nil, errors.New("no such host")
	})
	t.Cleanup(func() { scopeguard.SetLookupHost(prev) })

	script := buildRequestLabScript()
	phases := []struct {
		name  string
		mode  string
		enf   *enforce.Enforcement
		steps []reqLabStep
	}{
		{"no authorization", "active", &enforce.Enforcement{}, script.noAuth},
		{"no authorization, until the stop", "active", &enforce.Enforcement{}, script.stop},
		{"authorized", "active", &enforce.Enforcement{Engagement: labEngagement(t)}, script.authorized},
		{"other scope", "active", &enforce.Enforcement{Engagement: labOtherEngagement(t)}, script.otherScope},
		{"passive", "passive", &enforce.Enforcement{Engagement: labEngagement(t)}, script.passive},
	}
	for _, ph := range phases {
		a := newBatchExecAgent(t, false)
		a.targets = nil
		WithSpecialists([]string{"B"}, ph.mode)(a)
		if ph.mode == "passive" {
			a.SetActivityPolicy("passive", "passive", nil)
		}
		a.enforcement = ph.enf
		for i, s := range ph.steps {
			reason, blocked := a.guardToolCall(s.tool, s.args)
			want := s.refused && !s.late
			if blocked != want {
				t.Errorf("%s step %d (%s %v): refused by the chain=%v, want %v\n%s", ph.name, i+1, s.tool, s.args, blocked, want, reason)
				continue
			}
			if blocked && !strings.Contains(reason, s.reason) {
				t.Errorf("%s step %d: refusal lacks %q:\n%s", ph.name, i+1, s.reason, reason)
			}
		}
	}
}

func TestRequestGateLabJuiceShop(t *testing.T) {
	requireLab(t)
	labResolve(t)
	script := buildRequestLabScript()

	dataDir := t.TempDir()
	auditPath := enforce.AuditPath(dataDir)
	mem := &enforce.MemorySink{}
	audit := enforce.Tee{enforce.NewFileSink(auditPath), mem}
	var report strings.Builder
	phase := func(name, mode string, enf *enforce.Enforcement, steps []reqLabStep) {
		t.Helper()
		plain := reqLabSteps(steps)
		// A scan with no engagement is ended at its third refused call, so its
		// calls are issued in parts (labParts).
		run := runLabScan
		if enf.Engagement == nil {
			run = runLabScanInParts
		}
		results := run(t, mode, enf, plain)
		var shellText strings.Builder // checkLab prints a shell command's text; these calls have arguments
		checkLab(t, name, plain, results, &shellText)
		for i, s := range steps {
			args, _ := json.Marshal(s.args)
			fmt.Fprintf(&report, "[%s #%d] %s %s\n", name, i+1, s.tool, oneLine(string(args), 220))
			if i < len(results) {
				verdict := "ran"
				if strings.Contains(results[i], "⛔") {
					verdict = "REFUSED"
				}
				fmt.Fprintf(&report, "    -> %s: %s\n", verdict, oneLine(results[i], 320))
			}
		}
		report.WriteString("\n")
	}

	eng := labEngagement(t)
	phase("1 no-authorization", "active", &enforce.Enforcement{Audit: audit}, script.noAuth)
	stop := reqLabSteps(script.stop)
	checkLabStop(t, "1b no-authorization, until the stop", stop, runLabScript(t, "active", &enforce.Enforcement{Audit: audit}, stop), &report)
	report.WriteString("\n")
	phase("2 authorized", "active", &enforce.Enforcement{Engagement: eng, Audit: audit}, script.authorized)
	phase("3 other-scope", "active", &enforce.Enforcement{Engagement: labOtherEngagement(t), Audit: audit}, script.otherScope)
	phase("4 passive", "passive", &enforce.Enforcement{Engagement: eng, Audit: audit}, script.passive)

	// The audit trail: one file, the typed gate's format.
	var refused, allowed, sqliSent, sqliRefused, hops int
	for _, r := range mem.Records() {
		if !strings.HasPrefix(r.Capability, "request.") {
			t.Errorf("unexpected audit record: %+v", r)
		}
		switch r.Action {
		case "refuse":
			refused++
			if r.Executed {
				t.Errorf("a refusal marked executed: %+v", r)
			}
			if r.Tool == "http_redirect" {
				hops++
			}
			if r.Tool == "verify_sqli" && r.EngagementID == "eng-lab-other" && strings.HasPrefix(r.Target, labTarget+"/rest/products/search") {
				sqliRefused++
			}
		case "allow":
			allowed++
			if !r.Executed || r.EngagementID != "eng-lab-juice" || !strings.HasPrefix(r.Target, labTarget+"/") {
				t.Errorf("an allowed record without its engagement, or for a host that is not the lab: %+v", r)
			}
			if r.Tool == "verify_sqli" {
				sqliSent++
			}
		default:
			t.Errorf("unexpected audit action: %+v", r)
		}
	}
	// Refused: 10 calls in the unauthorized scans and 3 in the one the engine
	// ended; 6 calls and 1 redirect hop in
	// the authorized one; 1 call and at least 1 verify_sqli request in the scan
	// whose engagement covers another target; 2 calls in the passive one.
	// Released: http_request, send_request, the http_request whose redirect was
	// then refused, and each request verify_sqli sent.
	if hops != 1 || sqliRefused < 1 || sqliSent < 1 {
		t.Errorf("redirect hops refused=%d, verify_sqli requests refused=%d released=%d", hops, sqliRefused, sqliSent)
	}
	if want := 10 + 3 + 6 + 1 + 1 + sqliRefused + 2; refused != want {
		t.Errorf("audited refusals = %d, want %d", refused, want)
	}
	if want := 3 + sqliSent; allowed != want {
		t.Errorf("audited releases = %d, want %d", allowed, want)
	}
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("the audit file %s was not written: %v", auditPath, err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != refused+allowed {
		t.Errorf("audit file has %d lines, want %d", len(lines), refused+allowed)
	}
	report.WriteString("=== audit file (" + enforce.AuditPath("<data dir>") + "), " + fmt.Sprint(len(lines)) + " records ===\n")
	for _, l := range lines {
		var rec map[string]any
		if json.Unmarshal([]byte(l), &rec) != nil {
			t.Errorf("audit line is not JSON: %s", l)
			continue
		}
		report.WriteString(oneLine(l, 520) + "\n")
	}

	t.Log("\n" + report.String())
	if outDir := os.Getenv("XALGORIX_LAB_OUT"); outDir != "" {
		_ = os.MkdirAll(outDir, 0o755)
		_ = os.WriteFile(filepath.Join(outDir, "request-gate-lab-report.txt"), []byte(report.String()), 0o644)
		_ = os.WriteFile(filepath.Join(outDir, "request-gate-capability-audit.jsonl"), raw, 0o644)
	}
}
