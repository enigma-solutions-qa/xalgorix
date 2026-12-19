package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/reporting/engagement"
)

func writeScanRecordJSON(t *testing.T, dataDir string, rec ScanRecord) {
	t.Helper()
	dir := filepath.Join(dataDir, rec.ID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "scan.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestHandleEngagementRetest_EndToEnd(t *testing.T) {
	const host = "http://host.docker.internal:3100"
	tmp := t.TempDir()
	s := &Server{dataDir: tmp}

	writeScanRecordJSON(t, tmp, ScanRecord{
		ID: "prev1", Target: host,
		Vulns: []VulnSummary{{ID: "V1", Title: "Reflected XSS", Severity: "high", Target: host, Endpoint: "/s", Verified: true}},
	})
	writeScanRecordJSON(t, tmp, ScanRecord{
		ID: "cur1", Target: host,
		Vulns: []VulnSummary{
			{ID: "V1", Title: "Reflected XSS", Severity: "high", Target: host, Endpoint: "/s", Verified: true}, // OPEN
			{ID: "V2", Title: "CSRF", Severity: "medium", Target: host, Endpoint: "/x"},                        // NEW
		},
		Events: []WSEvent{{Type: "tool", ToolName: "nuclei", ToolArgs: map[string]string{"url": host + "/s"}, Output: "done"}},
	})

	// JSON comparison
	rr := httptest.NewRecorder()
	s.handleEngagementReport(rr, httptest.NewRequest(http.MethodGet, "/api/report/engagement/cur1/retest?against=prev1&format=json", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
	}
	var out engagement.RetestResult
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.EngagementID != "cur1" || out.PriorEngagementID != "prev1" {
		t.Errorf("ids: eng=%q prior=%q", out.EngagementID, out.PriorEngagementID)
	}
	if out.Summary["OPEN"] != 1 || out.Summary["NEW"] != 1 {
		t.Errorf("summary = %v, want OPEN=1 NEW=1", out.Summary)
	}

	// Missing ?against → 400 (and the record WAS found, so this is the retest branch).
	rr2 := httptest.NewRecorder()
	s.handleEngagementReport(rr2, httptest.NewRequest(http.MethodGet, "/api/report/engagement/cur1/retest", nil))
	if rr2.Code != http.StatusBadRequest {
		t.Errorf("missing ?against status = %d, want 400", rr2.Code)
	}

	// Unknown prior → 404.
	rr3 := httptest.NewRecorder()
	s.handleEngagementReport(rr3, httptest.NewRequest(http.MethodGet, "/api/report/engagement/cur1/retest?against=nope", nil))
	if rr3.Code != http.StatusNotFound {
		t.Errorf("unknown prior status = %d, want 404", rr3.Code)
	}

	// PDF smoke.
	rr4 := httptest.NewRecorder()
	s.handleEngagementReport(rr4, httptest.NewRequest(http.MethodGet, "/api/report/engagement/cur1/retest?against=prev1&format=pdf", nil))
	if rr4.Code != http.StatusOK || !bytes.HasPrefix(rr4.Body.Bytes(), []byte("%PDF")) {
		t.Errorf("pdf status = %d, %%PDF prefix = %v", rr4.Code, bytes.HasPrefix(rr4.Body.Bytes(), []byte("%PDF")))
	}
}
