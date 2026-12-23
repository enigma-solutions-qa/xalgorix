package web

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func sampleExportRecord() *ScanRecord {
	return &ScanRecord{
		ID:          "scan-abc",
		Name:        "Demo Scan",
		Target:      "https://demo.example.com",
		Status:      "completed",
		CompanyName: "Acme",
		StartedAt:   "2026-12-23T10:00:00Z",
		FinishedAt:  "2026-12-23T10:20:00Z",
		Vulns: []VulnSummary{
			{ID: "V1", Title: "SQL Injection", Severity: "critical", Target: "https://demo.example.com", Endpoint: "/login", Method: "POST", CVSS: 9.1, CWE: "CWE-89", Verified: true},
			{ID: "V2", Title: "Reflected XSS", Severity: "medium", Target: "https://demo.example.com", Endpoint: "/search", Method: "GET", CVSS: 5.4},
		},
	}
}

func TestReportingScanFromRecord(t *testing.T) {
	rec := sampleExportRecord()
	rs := reportingScanFromRecord(rec)
	if rs.ID != "scan-abc" || rs.Name != "Demo Scan" || rs.Target != rec.Target ||
		rs.Status != "completed" || rs.CompanyName != "Acme" ||
		rs.StartedAt != rec.StartedAt || rs.FinishedAt != rec.FinishedAt {
		t.Fatalf("scan metadata not carried: %+v", rs)
	}
	if len(rs.Vulns) != 2 {
		t.Fatalf("want 2 vulns, got %d", len(rs.Vulns))
	}
	v := rs.Vulns[0]
	if v.ID != "V1" || v.Title != "SQL Injection" || v.Severity != "critical" ||
		v.CVSS != 9.1 || v.CWE != "CWE-89" || !v.Verified ||
		v.Endpoint != "/login" || v.Method != "POST" {
		t.Fatalf("vuln fields not mapped: %+v", v)
	}
}

func TestReportExportFormat(t *testing.T) {
	cases := map[string]string{
		"cef": "cef", "CEF": "cef", " json ": "json", "JSON": "json",
		"": "", "pdf": "", "xml": "", "foo": "",
	}
	for in, want := range cases {
		if got := reportExportFormat(in); got != want {
			t.Errorf("reportExportFormat(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWriteReportExportCEF(t *testing.T) {
	rec := sampleExportRecord()
	w := httptest.NewRecorder()
	if !writeReportExport(w, "cef", rec.ID, rec) {
		t.Fatal("writeReportExport(cef) returned false, want handled")
	}
	res := w.Result()
	if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("Content-Type = %q, want text/plain", ct)
	}
	if cd := res.Header.Get("Content-Disposition"); !strings.Contains(cd, "xalgorix_findings_scan-abc.cef") {
		t.Errorf("Content-Disposition = %q, want the .cef attachment", cd)
	}
	body := w.Body.String()
	if !strings.Contains(body, "CEF:") || !strings.Contains(body, "SQL Injection") {
		t.Errorf("CEF body missing header or finding: %q", body)
	}
	if got := strings.Count(body, "CEF:"); got != 2 {
		t.Errorf("want one CEF line per finding (2), got %d", got)
	}
}

func TestWriteReportExportJSON(t *testing.T) {
	rec := sampleExportRecord()
	w := httptest.NewRecorder()
	if !writeReportExport(w, "json", rec.ID, rec) {
		t.Fatal("writeReportExport(json) returned false, want handled")
	}
	res := w.Result()
	if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if cd := res.Header.Get("Content-Disposition"); !strings.Contains(cd, "xalgorix_findings_scan-abc.json") {
		t.Errorf("Content-Disposition = %q, want the .json attachment", cd)
	}
	var doc struct {
		Schema       string `json:"schema"`
		ScanID       string `json:"scan_id"`
		Company      string `json:"company"`
		FindingCount int    `json:"finding_count"`
		Findings     []struct {
			ID    string `json:"id"`
			Title string `json:"title"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatalf("export is not valid JSON: %v", err)
	}
	if doc.Schema != "xalgorix.scan-export.v1" {
		t.Errorf("schema = %q, want xalgorix.scan-export.v1", doc.Schema)
	}
	if doc.ScanID != "scan-abc" || doc.Company != "Acme" || doc.FindingCount != 2 || len(doc.Findings) != 2 {
		t.Errorf("unexpected export doc: %+v", doc)
	}
	if doc.Findings[0].ID != "V1" || doc.Findings[0].Title != "SQL Injection" {
		t.Errorf("finding not mapped into export: %+v", doc.Findings[0])
	}
}

func TestWriteReportExportFallthrough(t *testing.T) {
	rec := sampleExportRecord()
	for _, f := range []string{"", "pdf", "xml"} {
		w := httptest.NewRecorder()
		if writeReportExport(w, f, rec.ID, rec) {
			t.Errorf("writeReportExport(%q) returned true, want fall-through (false)", f)
		}
		if w.Body.Len() != 0 {
			t.Errorf("writeReportExport(%q) wrote a body on fall-through: %q", f, w.Body.String())
		}
	}
}
