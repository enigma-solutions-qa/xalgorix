package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func instWith(targets string, vulns ...VulnSummary) *ScanInstance {
	return &ScanInstance{
		ID:      "inst-test",
		Targets: targets,
		Status:  "finished",
		Vulns:   vulns,
	}
}

func TestTargetInScope_FailsClosed(t *testing.T) {
	hosts, raw := authorizedScopeTokens("https://app.example.com", "")
	cases := []struct {
		target string
		want   bool
	}{
		{"https://app.example.com/login", true}, // same host, path ignored
		{"api.app.example.com", true},           // subdomain of authorized host
		{"app.example.com", true},
		{"evil.com", false},        // unrelated host
		{"example.com", false},     // parent of authorized host, not in scope
		{"", false},                // empty fails closed
		{"HOTEL PINOCCHIO", false}, // free-text identifier, not authorized
	}
	for _, c := range cases {
		if got := targetInScope(c.target, hosts, raw); got != c.want {
			t.Errorf("targetInScope(%q) = %v, want %v", c.target, got, c.want)
		}
	}
}

func TestTargetInScope_WirelessSSIDExactLine(t *testing.T) {
	// An SSID with spaces is one whole-line token; only an exact match is in scope.
	hosts, raw := authorizedScopeTokens("HOTEL PINOCCHIO\nTercer Nivel Hotel", "")
	if !targetInScope("hotel pinocchio", hosts, raw) {
		t.Error("exact (case-insensitive) SSID should be in scope")
	}
	if targetInScope("HOTEL", hosts, raw) {
		t.Error("a single word from a multi-word SSID must NOT be in scope")
	}
}

func TestDeriveCandidates_ScopeFiltersOutOfScopeFindings(t *testing.T) {
	inst := instWith(
		"https://app.example.com",
		VulnSummary{Title: "SQL injection in login", Target: "https://app.example.com/login", Tags: []string{"sqli"}},
		VulnSummary{Title: "SQLi on third party", Target: "https://evil.com/x", Tags: []string{"sqli"}},
	)
	got := deriveCandidates(inst)
	for _, c := range got {
		if strings.Contains(c.Target, "evil.com") {
			t.Fatalf("out-of-scope target leaked into candidates: %+v", c)
		}
	}
	var sawSQLi bool
	for _, c := range got {
		if c.CapabilityID == "web.sqli_confirm" && strings.Contains(c.Target, "app.example.com") {
			sawSQLi = true
			if len(c.ArgvPreview) == 0 || c.ArgvPreview[0] != "sqlmap" {
				t.Errorf("sqli candidate argv not server-derived: %v", c.ArgvPreview)
			}
		}
	}
	if !sawSQLi {
		t.Error("expected an in-scope sqli candidate")
	}
}

func TestDeriveCandidates_WPSOnlyWhenAPInScope(t *testing.T) {
	// Hotel AP not listed as an authorized target -> no WPS candidate offered.
	out := instWith(
		"corp-lab-ap",
		VulnSummary{Title: "WPS enabled, no lock", Target: "HOTEL PINOCCHIO", Description: "Wi-Fi Protected Setup PIN recoverable"},
	)
	if c := deriveCandidates(out); len(c) != 0 {
		t.Fatalf("WPS candidate for out-of-scope hotel AP must not be offered, got %+v", c)
	}
	// Same finding, AP explicitly in scope -> offered.
	in := instWith(
		"HOTEL PINOCCHIO",
		VulnSummary{Title: "WPS enabled, no lock", Target: "HOTEL PINOCCHIO", Description: "Wi-Fi Protected Setup PIN recoverable"},
	)
	c := deriveCandidates(in)
	if len(c) != 1 || c[0].CapabilityID != "wifi.wps_pin_bruteforce" || c[0].Mode != "attended" {
		t.Fatalf("expected one attended WPS candidate, got %+v", c)
	}
}

func newCandidateServer(inst *ScanInstance) *Server {
	s := &Server{instances: map[string]*ScanInstance{inst.ID: inst}}
	return s
}

func postCandidate(t *testing.T, s *Server, inst *ScanInstance, action, body string) *httptest.ResponseRecorder {
	t.Helper()
	// Exercise the exported routing boundary so the scope/approval checks that
	// run before the gate are covered end to end.
	req := httptest.NewRequest(http.MethodPost, "/api/instances/"+inst.ID+"/candidates/"+action, strings.NewReader(body))
	rr := httptest.NewRecorder()
	switch action {
	case "prepare":
		s.handleCandidatePrepare(rr, req, inst)
	case "execute":
		s.handleCandidateExecute(rr, req, inst)
	}
	return rr
}

func TestCandidatePrepare_OutOfScopeIs403(t *testing.T) {
	inst := instWith("https://app.example.com")
	s := newCandidateServer(inst)
	rr := postCandidate(t, s, inst, "prepare", `{"capability_id":"web.verify_endpoint","target":"https://evil.com"}`)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("out-of-scope prepare = %d, want 403; body=%s", rr.Code, rr.Body.String())
	}
}

func TestCandidatePrepare_UnknownCapabilityIs400(t *testing.T) {
	inst := instWith("https://app.example.com")
	s := newCandidateServer(inst)
	rr := postCandidate(t, s, inst, "prepare", `{"capability_id":"web.nope","target":"https://app.example.com"}`)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("unknown capability = %d, want 400", rr.Code)
	}
}

func TestCandidateExecute_GateUnavailableIs501(t *testing.T) {
	inst := instWith("https://app.example.com")
	s := newCandidateServer(inst) // no gate wired
	rr := postCandidate(t, s, inst, "execute",
		`{"capability_id":"web.verify_endpoint","target":"https://app.example.com","approved":true}`)
	if rr.Code != http.StatusNotImplemented {
		t.Fatalf("approved in-scope execute without a gate = %d, want 501; body=%s", rr.Code, rr.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("bad json: %v", err)
	}
	if resp["code"] != "capability_gate_unavailable" {
		t.Errorf("missing gate-unavailable code, got %v", resp)
	}
}

func TestCandidateExecute_RequiresApproval(t *testing.T) {
	inst := instWith("https://app.example.com")
	s := newCandidateServer(inst)
	rr := postCandidate(t, s, inst, "execute",
		`{"capability_id":"web.verify_endpoint","target":"https://app.example.com","approved":false}`)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("unapproved execute = %d, want 400 (never reaches the gate)", rr.Code)
	}
}

func TestCandidateExecute_OutOfScopeIs403BeforeGate(t *testing.T) {
	inst := instWith("https://app.example.com")
	s := newCandidateServer(inst)
	rr := postCandidate(t, s, inst, "execute",
		`{"capability_id":"web.verify_endpoint","target":"https://evil.com","approved":true}`)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("out-of-scope execute = %d, want 403", rr.Code)
	}
}
