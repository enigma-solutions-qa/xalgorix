package web

import (
	"encoding/json"
	"net/http"
	"strings"
)

// The operator side of the approval queue. A capability the gate holds for
// approval (a mutating or approval-mode action) queues a request; only an
// interactive dashboard operator can answer it. A machine API token can neither
// list nor decide: an API caller is not the human whose approval the gate exists
// to require (the routes are also in machineTokenRouteDenylist).
//
//	GET  /api/approvals           pending requests (optional ?engagement=<id>)
//	POST /api/approvals/decide    {"id": "...", "approve": true|false, "note": "..."}

const maxApprovalNoteLen = 500

func (s *Server) handleApprovals(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}
	if isMachineCaller(r.Context()) {
		http.Error(w, "approvals are operator-only", http.StatusForbidden)
		return
	}
	q := s.approvalQueue()
	if q == nil {
		http.Error(w, "the approval queue is unavailable", http.StatusServiceUnavailable)
		return
	}
	pending := q.Pending(strings.TrimSpace(r.URL.Query().Get("engagement")))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"pending": pending})
}

func (s *Server) handleApprovalDecide(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if isMachineCaller(r.Context()) {
		http.Error(w, "approvals are operator-only", http.StatusForbidden)
		return
	}
	var body struct {
		ID      string `json:"id"`
		Approve *bool  `json:"approve"`
		Note    string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	id := strings.TrimSpace(body.ID)
	if id == "" || body.Approve == nil {
		http.Error(w, "id and approve (true or false) are required", http.StatusBadRequest)
		return
	}
	note := cleanAuditText(body.Note, maxApprovalNoteLen)
	q := s.approvalQueue()
	if q == nil {
		http.Error(w, "the approval queue is unavailable", http.StatusServiceUnavailable)
		return
	}
	if _, ok := q.Get(id); !ok {
		http.Error(w, "no such approval request", http.StatusNotFound)
		return
	}
	if err := q.Decide(id, *body.Approve, "dashboard-operator", note); err != nil {
		// Already decided or expired: you cannot flip a decision silently.
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	state := "denied"
	if *body.Approve {
		state = "approved"
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": state, "id": id})
}
