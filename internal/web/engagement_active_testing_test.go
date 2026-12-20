package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandleEngagementActiveTesting_SetsAndPersistsFlag(t *testing.T) {
	dataDir := t.TempDir()
	s := &Server{dataDir: dataDir}
	eng := activateEngagementForScan(t, dataDir, "scanAT1", []string{"https://example.com"}, false)

	rr := httptest.NewRecorder()
	s.handleEngagementActiveTesting(rr, httptest.NewRequest(http.MethodPost, "/api/scans/scanAT1/active-testing",
		strings.NewReader(`{"active_testing_ok":true}`)))
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d body %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `"active_testing_ok":true`) {
		t.Fatalf("expected active_testing_ok:true in response, got %s", rr.Body.String())
	}

	// Persisted: a fresh read from the store reflects it.
	reloaded, err := s.engagementStore().Get(eng.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !reloaded.Authorization.ActiveTestingOK {
		t.Fatal("expected ActiveTestingOK to persist to true")
	}

	// And it can be withdrawn.
	rr2 := httptest.NewRecorder()
	s.handleEngagementActiveTesting(rr2, httptest.NewRequest(http.MethodPost, "/api/scans/scanAT1/active-testing",
		strings.NewReader(`{"active_testing_ok":false}`)))
	reloaded2, _ := s.engagementStore().Get(eng.ID)
	if reloaded2.Authorization.ActiveTestingOK {
		t.Fatal("expected ActiveTestingOK to be withdrawable back to false")
	}
}

func TestHandleEngagementActiveTesting_UnknownScanNotFound(t *testing.T) {
	dataDir := t.TempDir()
	s := &Server{dataDir: dataDir}
	rr := httptest.NewRecorder()
	s.handleEngagementActiveTesting(rr, httptest.NewRequest(http.MethodPost, "/api/scans/nope/active-testing",
		strings.NewReader(`{"active_testing_ok":true}`)))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for an unknown scan, got %d body %s", rr.Code, rr.Body.String())
	}
}

func TestHandleEngagementActiveTesting_RejectsNonPost(t *testing.T) {
	dataDir := t.TempDir()
	s := &Server{dataDir: dataDir}
	rr := httptest.NewRecorder()
	s.handleEngagementActiveTesting(rr, httptest.NewRequest(http.MethodGet, "/api/scans/scanAT1/active-testing", nil))
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET, got %d", rr.Code)
	}
}
