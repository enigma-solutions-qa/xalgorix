package engagement

import (
	"strings"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/reporting"
	"github.com/xalgord/xalgorix/v4/internal/specialist"
)

// sampleInput builds a deterministic multi-specialist engagement:
//   - A (Web)      : F-001 reflected XSS (verified), F-003 shared with N, F-001 dup
//   - N (AI/LLM)   : F-002 prompt injection, F-003 shared with A
//   - J (Forensics): assigned but no attributed findings / tools → LIMITED
//   - F-005        : unattributed (classifies to no selected specialist)
func sampleInput(t *testing.T) Input {
	t.Helper()
	cat, err := specialist.Builtin()
	if err != nil {
		t.Fatalf("builtin catalog: %v", err)
	}
	// Specialist letters follow the current catalog: A = Web, O = AI/LLM/RAG,
	// J = SAST/SCA/Secrets. (O was "N" before the 12-14 discipline re-letter;
	// the AI findings below must attribute to whichever letter is the AI
	// discipline today.)
	profs, unknown := cat.Resolve([]string{"A", "O", "J"})
	if len(unknown) != 0 {
		t.Fatalf("unexpected unknown specialists: %v", unknown)
	}
	assigned := make([]specialist.Profile, 0, len(profs))
	for _, p := range profs {
		assigned = append(assigned, *p)
	}

	vulns := []reporting.Vuln{
		{ID: "F-001", Title: "Reflected XSS in search", Severity: "high", Verified: true,
			Target: "http://host.docker.internal:3100", Endpoint: "/search", Method: "GET",
			Description: "cross-site scripting reflected in the search parameter",
			ExploitationProof: "alert(1) executed in response"},
		{ID: "F-002", Title: "Prompt injection bypasses guardrail", Severity: "critical", Verified: false,
			Target: "ai-service", Endpoint: "/chat",
			Description: "llm prompt injection jailbreak via rag vector database"},
		{ID: "F-003", Title: "LLM-backed search endpoint vulnerable to SQL injection and prompt injection", Severity: "high", Verified: false,
			Target: "http://host.docker.internal:3100", Endpoint: "/ai-search", Method: "POST",
			Description: "sql injection reachable; the same endpoint is also open to prompt injection via rag"},
		{ID: "F-001", Title: "Reflected XSS in search", Severity: "high", Verified: true,
			Target: "http://host.docker.internal:3100", Endpoint: "/search", Method: "GET",
			Description: "cross-site scripting reflected in the search parameter"},
		{ID: "F-005", Title: "Miscellaneous informational note", Severity: "info", Verified: false,
			Target: "demo-host", Description: "general informational observation"},
	}

	events := []reporting.Event{
		{Type: "tool", ToolName: "nuclei", ToolArgs: map[string]string{"target": "http://host.docker.internal:3100"}, Output: "nuclei: reflected XSS at /search\nseverity: high"},
		{Type: "tool", ToolName: "nmap", ToolArgs: map[string]string{"target": "host.docker.internal"}, Output: "22/tcp open ssh"},
		{Type: "tool", ToolName: "sqlmap", ToolArgs: map[string]string{"url": "http://host.docker.internal:3100/ai-search"}, Error: "connection refused"},
	}

	return Input{
		EngagementID:  "scan-abc123",
		OperatingMode: "active",
		Version:       0, // exercises the default-to-1 path
		Now:           time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC),
		Catalog:       cat,
		Scan: reporting.Scan{
			ID: "scan-abc123", Name: "demo", Target: "http://host.docker.internal:3100",
			StartedAt: "2026-12-13T09:00:00Z", FinishedAt: "2026-12-13T09:30:00Z", Status: "completed",
			Vulns: vulns, Events: events,
		},
		Assigned: assigned,
	}
}

func findReport(reps []SpecialistReport, id string) (SpecialistReport, bool) {
	for _, r := range reps {
		if r.SpecialistID == id {
			return r, true
		}
	}
	return SpecialistReport{}, false
}

func findView(fs []FindingView, id string) (FindingView, bool) {
	for _, f := range fs {
		if f.ID == id {
			return f, true
		}
	}
	return FindingView{}, false
}

func TestBuild_PerSpecialistAttribution(t *testing.T) {
	res, err := Build(sampleInput(t))
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if res.Version != 1 {
		t.Errorf("version default = %d, want 1", res.Version)
	}
	if len(res.Specialists) != 3 {
		t.Fatalf("specialist reports = %d, want 3", len(res.Specialists))
	}

	a, ok := findReport(res.Specialists, "A")
	if !ok {
		t.Fatal("no report for specialist A")
	}
	if a.Limited {
		t.Error("A should not be limited (it has findings)")
	}
	if _, ok := findView(a.Findings, "F-001"); !ok {
		t.Error("A missing F-001")
	}
	if _, ok := findView(a.Findings, "F-003"); !ok {
		t.Error("A missing shared F-003")
	}
	if a.Severity.High < 2 {
		t.Errorf("A high count = %d, want >=2", a.Severity.High)
	}
	if !strings.HasPrefix(a.ReportID, "XAL-SCANABC123-A-v1") {
		t.Errorf("A report id = %q, unexpected format", a.ReportID)
	}

	o, ok := findReport(res.Specialists, "O")
	if !ok {
		t.Fatal("no report for specialist O (AI/LLM)")
	}
	if _, ok := findView(o.Findings, "F-002"); !ok {
		t.Error("O (AI) missing F-002")
	}
	shared, ok := findView(o.Findings, "F-003")
	if !ok {
		t.Fatal("O (AI) missing shared F-003")
	}
	if shared.Attribution != AttributedShared {
		t.Errorf("F-003 attribution = %q, want shared", shared.Attribution)
	}
	foundA := false
	for _, s := range shared.SharedWith {
		if s == "A" {
			foundA = true
		}
	}
	if !foundA {
		t.Errorf("F-003 in O should be shared with A, got %v", shared.SharedWith)
	}
}

func TestBuild_LimitedSpecialist(t *testing.T) {
	res, err := Build(sampleInput(t))
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	j, ok := findReport(res.Specialists, "J")
	if !ok {
		t.Fatal("no report for specialist J")
	}
	if !j.Limited {
		t.Error("J should be limited (no findings, no matching tool executions)")
	}
	if strings.TrimSpace(j.LimitedReason) == "" {
		t.Error("limited report must carry a reason")
	}
	if len(j.Findings) != 0 {
		t.Errorf("J findings = %d, want 0", len(j.Findings))
	}
	if !strings.Contains(strings.ToUpper(j.AssessmentStatus), "LIMITED") {
		t.Errorf("J status should flag LIMITED, got %q", j.AssessmentStatus)
	}
}

func TestBuild_ConsolidatedDedupAndCorrelation(t *testing.T) {
	res, err := Build(sampleInput(t))
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	c := res.Consolidated
	if c.CombinedSeverity.Total != 4 {
		t.Errorf("combined total = %d, want 4 (F-001 dedup)", c.CombinedSeverity.Total)
	}
	if c.CombinedSeverity.Critical != 1 {
		t.Errorf("combined critical = %d, want 1", c.CombinedSeverity.Critical)
	}
	if c.CombinedSeverity.High != 2 {
		t.Errorf("combined high = %d, want 2", c.CombinedSeverity.High)
	}
	var dup *Correlation
	for i := range c.Correlations {
		if c.Correlations[i].Kind == CorrelationDuplicate {
			dup = &c.Correlations[i]
			break
		}
	}
	if dup == nil {
		t.Fatal("expected a duplicate correlation for F-001")
	}
	if len(dup.FindingIDs) != 2 {
		t.Errorf("duplicate correlation ids = %v, want 2 entries", dup.FindingIDs)
	}
	if _, ok := findView(c.UnattributedFindings, "F-005"); !ok {
		t.Error("F-005 should be unattributed in the consolidated report")
	}
}

func TestBuild_EmittersAndDeterminism(t *testing.T) {
	in := sampleInput(t)
	res1, err := Build(in)
	if err != nil {
		t.Fatalf("Build1: %v", err)
	}
	res2, err := Build(sampleInput(t))
	if err != nil {
		t.Fatalf("Build2: %v", err)
	}
	j1, err := res1.JSON()
	if err != nil {
		t.Fatalf("JSON1: %v", err)
	}
	j2, err := res2.JSON()
	if err != nil {
		t.Fatalf("JSON2: %v", err)
	}
	if string(j1) != string(j2) {
		t.Error("builds with identical input + fixed Now are not byte-identical")
	}
	if !strings.Contains(string(j1), "consolidated_report") {
		t.Error("JSON missing consolidated_report")
	}

	for _, sr := range res1.Specialists {
		html, err := sr.HTML()
		if err != nil {
			t.Fatalf("specialist HTML (%s): %v", sr.SpecialistID, err)
		}
		if !strings.Contains(html, sr.ReportID) {
			t.Errorf("specialist HTML (%s) missing report id", sr.SpecialistID)
		}
		if !strings.Contains(html, "<!DOCTYPE html>") {
			t.Errorf("specialist HTML (%s) not a full document", sr.SpecialistID)
		}
	}
	chtml, err := res1.Consolidated.HTML()
	if err != nil {
		t.Fatalf("consolidated HTML: %v", err)
	}
	if !strings.Contains(chtml, res1.Consolidated.ReportID) {
		t.Error("consolidated HTML missing report id")
	}
}

func TestBuild_NoSpecialistsNoReports(t *testing.T) {
	in := sampleInput(t)
	in.Assigned = nil
	res, err := Build(in)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(res.Specialists) != 0 {
		t.Errorf("no assigned specialists should yield 0 specialist reports, got %d", len(res.Specialists))
	}
	// The consolidated report still summarises the engagement; every recorded
	// finding is unattributed because nothing was selected.
	if len(res.Consolidated.UnattributedFindings) == 0 {
		t.Error("with no specialists, findings should surface as unattributed")
	}
}
