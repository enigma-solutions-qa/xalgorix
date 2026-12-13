package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// End-to-end runtime proof that the specialist selection travels through the
// REAL scan-create HTTP handler, is persisted to disk, and is reconstructed on
// the save->start path — no LLM, target, or network required (save_only skips
// the agent run entirely). This is the runtime counterpart to the unit tests.
func TestSpecialistSelectionEndToEndSaveOnly(t *testing.T) {
	s := newTestServer(t, nil)

	wantIDs := []string{"A", "Q"}
	const wantMode = "passive"

	body, _ := json.Marshal(ScanRequest{
		Targets:        []string{"https://example.test"},
		ScanMode:       "single",
		SaveOnly:       true,
		Specialists:    wantIDs,
		SpecialistMode: wantMode,
	})
	rr := httptest.NewRecorder()
	s.handleScan(rr, httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(string(body))))
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /api/scans save_only = %d, body %s", rr.Code, rr.Body.String())
	}
	var created struct {
		Status     string `json:"status"`
		InstanceID string `json:"instance_id"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create response: %v (%s)", err, rr.Body.String())
	}
	if created.Status != "saved" || created.InstanceID == "" {
		t.Fatalf("unexpected create response: %+v", created)
	}

	// 1. The live in-memory instance carries the selection (ScanRequest -> inst).
	s.instancesMu.Lock()
	inst := s.instances[created.InstanceID]
	s.instancesMu.Unlock()
	if inst == nil {
		t.Fatal("saved instance not registered in memory")
	}
	if !reflect.DeepEqual(inst.Specialists, wantIDs) || inst.SpecialistMode != wantMode {
		t.Fatalf("in-memory instance: specialists=%v mode=%q", inst.Specialists, inst.SpecialistMode)
	}

	// 2. It is persisted to disk so it survives a restart (inst -> scan.json).
	scanJSON := filepath.Join(s.dataDir, "_saved", created.InstanceID, "scan.json")
	raw, err := os.ReadFile(scanJSON)
	if err != nil {
		t.Fatalf("read persisted record %s: %v", scanJSON, err)
	}
	var rec ScanRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatalf("decode persisted record: %v", err)
	}
	if !reflect.DeepEqual(rec.Specialists, wantIDs) || rec.SpecialistMode != wantMode {
		t.Fatalf("persisted record: specialists=%v mode=%q", rec.Specialists, rec.SpecialistMode)
	}

	// 3. The save->start path rebuilds a request that still carries the selection
	//    (inst -> ScanRequest), so starting the saved scan reaches the agent with
	//    the right specialists and the passive-mode backend floor.
	req := rerunRequestFromInstance(inst, false)
	if !reflect.DeepEqual(req.Specialists, wantIDs) || req.SpecialistMode != wantMode {
		t.Fatalf("rerun request: specialists=%v mode=%q", req.Specialists, req.SpecialistMode)
	}
}
