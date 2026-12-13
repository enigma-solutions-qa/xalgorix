package web

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/reporting"
	"github.com/xalgord/xalgorix/v4/internal/reporting/engagement"
	"github.com/xalgord/xalgorix/v4/internal/specialist"
)

func TestScanRecordToReportingScan(t *testing.T) {
	rec := &ScanRecord{
		ID: "s1", Name: "demo", Target: "http://host.docker.internal:3100",
		StartedAt: "t0", FinishedAt: "t1", Status: "finished",
		Phases: []int{1, 2}, PhasesWorked: []int{1},
		PhaseStatus: map[string]string{"1": "completed"},
		Iterations:  3, ToolCalls: 4, TotalTokens: 5,
		Vulns: []VulnSummary{{ID: "F1", Title: "XSS", Severity: "high", Target: "http://host.docker.internal:3100", Endpoint: "/s", Verified: true, CWE: "CWE-79"}},
		Events: []WSEvent{{Type: "tool", ToolName: "nuclei", ToolArgs: map[string]string{"target": "x"}, Output: "ok"}},
	}
	sc := scanRecordToReportingScan(rec)
	if sc.ID != "s1" || sc.Target != rec.Target || sc.Status != "finished" {
		t.Errorf("header fields not mapped: %+v", sc)
	}
	if len(sc.Vulns) != 1 || sc.Vulns[0].ID != "F1" || !sc.Vulns[0].Verified || sc.Vulns[0].CWE != "CWE-79" {
		t.Errorf("vuln not mapped: %+v", sc.Vulns)
	}
	if len(sc.Events) != 1 || sc.Events[0].ToolName != "nuclei" || sc.Events[0].Output != "ok" {
		t.Errorf("event not mapped: %+v", sc.Events)
	}
	if sc.ToolCalls != 4 || sc.TotalTokens != 5 {
		t.Errorf("counters not mapped: %+v", sc)
	}
}

func TestResolveRecordSpecialists(t *testing.T) {
	if got := resolveRecordSpecialists(&ScanRecord{}); got != nil {
		t.Errorf("empty selection should yield nil, got %v", got)
	}
	got := resolveRecordSpecialists(&ScanRecord{Specialists: []string{"Q", "A", "bogus"}})
	if len(got) != 2 || got[0].ID != "A" || got[1].ID != "Q" {
		t.Fatalf("expected [A Q] in order, got %+v", idsOf(got))
	}
}

func TestOperatingModeForRecord(t *testing.T) {
	if m := operatingModeForRecord(&ScanRecord{SpecialistMode: "passive", ScanIntensity: "active"}); m != "passive" {
		t.Errorf("specialist mode should win, got %q", m)
	}
	if m := operatingModeForRecord(&ScanRecord{ScanIntensity: "active"}); m != "active" {
		t.Errorf("scan intensity fallback, got %q", m)
	}
	if m := operatingModeForRecord(&ScanRecord{}); m != "unspecified" {
		t.Errorf("default should be unspecified, got %q", m)
	}
}

func sampleResult(t *testing.T) engagement.Result {
	t.Helper()
	cat, err := specialist.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	profs, _ := cat.Resolve([]string{"A"})
	assigned := []specialist.Profile{*profs[0]}
	res, err := engagement.Build(engagement.Input{
		EngagementID:  "e1",
		OperatingMode: "active",
		Assigned:      assigned,
		Scan: reporting.Scan{
			ID: "e1", Target: "http://host.docker.internal:3100", Status: "finished",
			Vulns: []reporting.Vuln{{ID: "F1", Title: "Reflected XSS", Severity: "high", Description: "cross-site scripting xss", Target: "http://host.docker.internal:3100", Endpoint: "/s", Verified: true}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestEngagementSelectionHelpers(t *testing.T) {
	res := sampleResult(t)

	if h, ok, err := engagementHTMLForSelection(res, ""); err != nil || !ok || h == "" {
		t.Errorf("consolidated HTML: ok=%v err=%v empty=%v", ok, err, h == "")
	}
	if h, ok, err := engagementHTMLForSelection(res, "A"); err != nil || !ok || h == "" {
		t.Errorf("A HTML: ok=%v err=%v empty=%v", ok, err, h == "")
	}
	if _, ok, _ := engagementHTMLForSelection(res, "Z"); ok {
		t.Error("unassigned specialist Z should not resolve")
	}

	if b, name, ok, err := engagementPDFForSelection(res, "", "e1"); err != nil || !ok || len(b) < 800 || name == "" {
		t.Errorf("consolidated PDF: ok=%v err=%v len=%d name=%q", ok, err, len(b), name)
	}
	if _, _, ok, _ := engagementPDFForSelection(res, "Z", "e1"); ok {
		t.Error("unassigned specialist Z PDF should not resolve")
	}
}

func TestHandleEngagementReport_BadPath(t *testing.T) {
	// A malformed path is rejected before any server state is touched, so a bare
	// &Server{} is safe here.
	s := &Server{}
	req := httptest.NewRequest(http.MethodGet, "/api/engagement/abc", nil) // missing /report
	rr := httptest.NewRecorder()
	s.handleEngagementReport(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Errorf("bad path status = %d, want 404", rr.Code)
	}
}

func idsOf(ps []specialist.Profile) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.ID
	}
	return out
}
