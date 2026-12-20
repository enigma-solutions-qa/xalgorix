// engagement_active_testing.go implements the one dashboard control
// EXPLOIT_EXECUTION_DESIGN.md §2.5/§3.2 calls for: recording that a client
// explicitly accepted active/destructive exploitation for one engagement.
// It is deliberately POST-hoc (settable any time during the engagement, not
// only at scan launch) because the operator typically does not know whether
// the client will sign off on destructive testing until a destructive PoC
// is actually found. Default false; this endpoint is the only way it is
// ever set — never inferred from scope, mode, approval, or anything else.
package web

import (
	"encoding/json"
	"net/http"
	"strings"
)

type activeTestingRequest struct {
	ActiveTestingOK bool `json:"active_testing_ok"`
}

type activeTestingResponse struct {
	ScanID          string `json:"scan_id"`
	EngagementID    string `json:"engagement_id,omitempty"`
	ActiveTestingOK bool   `json:"active_testing_ok"`
}

// handleEngagementActiveTesting implements
// POST /api/scans/{scanID}/active-testing. Keyed by scan id (what the
// dashboard already has in context) rather than a raw engagement id, since
// there is no engagement-browsing UI; it resolves to that scan's engagement
// via engagementIDForScan, exactly as s.scanEnforcement does.
func (s *Server) handleEngagementActiveTesting(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	scanID, ok := parseScanSubPath(r.URL.Path, "active-testing")
	if !ok {
		http.NotFound(w, r)
		return
	}
	var req activeTestingRequest
	if r.Body == nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request_body")
		return
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request_body")
		return
	}

	store := s.engagementStore()
	eng, err := store.Get(engagementIDForScan(scanID))
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "engagement_not_found")
		return
	}
	listed := false
	for _, id := range eng.ScanIDs {
		if id == scanID {
			listed = true
			break
		}
	}
	if !listed {
		writeJSONError(w, http.StatusNotFound, "engagement_not_found")
		return
	}
	if eng.Authorization == nil {
		writeJSONError(w, http.StatusConflict, "engagement_not_authorized")
		return
	}
	eng.Authorization.ActiveTestingOK = req.ActiveTestingOK
	if err := store.Save(eng); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "save_failed")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	_ = json.NewEncoder(w).Encode(activeTestingResponse{
		ScanID:          scanID,
		EngagementID:    eng.ID,
		ActiveTestingOK: eng.Authorization.ActiveTestingOK,
	})
}

// parseScanSubPath extracts the scan id from /api/scans/{id}/<suffix> for an
// exact suffix, mirroring parseFindingSubPath.
func parseScanSubPath(p, suffix string) (id string, ok bool) {
	rest := strings.TrimPrefix(p, "/api/scans/")
	if rest == p {
		return "", false
	}
	sid, got, cut := strings.Cut(rest, "/")
	if !cut || got != suffix {
		return "", false
	}
	sid = strings.TrimSpace(sid)
	if sid == "" {
		return "", false
	}
	return sid, true
}
