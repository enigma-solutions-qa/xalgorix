package web

import (
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/reporting"
	"github.com/xalgord/xalgorix/v4/internal/reporting/engagement"
	"github.com/xalgord/xalgorix/v4/internal/specialist"
)

// handleEngagementReport serves the Phase-7 engagement deliverables for a scan:
// the consolidated report, or one specialist's report, as JSON / HTML / PDF.
//
//	GET /api/report/engagement/{id}
//	    ?format=json|html|pdf   (default json)
//	    &specialist=A..R        (omit → consolidated report)
//	    &version=N              (report version stamp; default 1)
//
//	GET /api/report/engagement/{id}/retest
//	    ?against={priorId}      (prior engagement to compare against; required)
//	    &format=json|html|pdf   (default json)
//	    &version=N              (retest report version; default 1)
//
// It is nested under the existing /api/report/ subtree — it extends the
// single-scan report — which keeps the /api/engagement* path space free for
// other uses (e.g. a future engagements list). It is READ-ONLY and derives
// everything from the persisted scan record (its findings, events, phase
// dispositions, and the specialists selected for the scan). Auth is applied by
// the dashboard's authMiddleware wrapping the mux, and the global CSRF wrapper
// treats a GET as safe. No scan state is modified.
func (s *Server) handleEngagementReport(w http.ResponseWriter, r *http.Request) {
	// Normalise the id so a crafted path can never escape the scan dir. The path
	// is {id} or {id}/retest (both under the /api/report/engagement/ subtree).
	rest := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/report/engagement/"), "/")
	if rest == "" {
		http.Error(w, "scan ID required", http.StatusBadRequest)
		return
	}
	parts := strings.Split(rest, "/")
	scanID := filepath.Base(parts[0])
	if scanID == "" || scanID == "." || scanID == "/" {
		http.Error(w, "scan ID required", http.StatusBadRequest)
		return
	}

	rec := s.lookupScanRecord(scanID)
	if rec == nil {
		http.Error(w, "scan not found", http.StatusNotFound)
		return
	}

	// {id}/retest → retest & regression comparison against a prior engagement.
	if len(parts) >= 2 && parts[1] == "retest" {
		s.handleEngagementRetest(w, r, rec, scanID)
		return
	}

	in := engagement.Input{
		EngagementID:  rec.ID,
		Scan:          scanRecordToReportingScan(rec),
		Assigned:      resolveRecordSpecialists(rec),
		OperatingMode: operatingModeForRecord(rec),
	}
	if vs := r.URL.Query().Get("version"); vs != "" {
		if n, err := strconv.Atoi(vs); err == nil && n > 0 {
			in.Version = n
		}
	}

	res, err := engagement.Build(in)
	if err != nil {
		http.Error(w, "report build failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	specialistID := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("specialist")))

	switch format {
	case "json":
		w.Header().Set("Content-Type", "application/json")
		b, err := res.JSON()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(b)

	case "html":
		html, ok, err := engagementHTMLForSelection(res, specialistID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !ok {
			http.Error(w, "specialist not assigned to this engagement", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, html)

	case "pdf":
		pdf, name, ok, err := engagementPDFForSelection(res, specialistID, scanID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !ok {
			http.Error(w, "specialist not assigned to this engagement", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", fmt.Sprintf("inline; filename=%q", name))
		_, _ = w.Write(pdf)

	default:
		http.Error(w, "unknown format (use json|html|pdf)", http.StatusBadRequest)
	}
}

// handleEngagementRetest serves the §13 retest & regression comparison of a
// prior engagement's findings against the current (retest) run. READ-ONLY: it
// classifies recorded results and never probes a target. The live re-testing is
// performed upstream by the agent; this endpoint only reports the comparison.
func (s *Server) handleEngagementRetest(w http.ResponseWriter, r *http.Request, rec *ScanRecord, scanID string) {
	priorID := filepath.Base(strings.TrimSpace(r.URL.Query().Get("against")))
	if priorID == "" || priorID == "." || priorID == "/" {
		http.Error(w, "retest requires ?against={prior engagement id}", http.StatusBadRequest)
		return
	}
	priorRec := s.lookupScanRecord(priorID)
	if priorRec == nil {
		http.Error(w, "prior engagement not found", http.StatusNotFound)
		return
	}

	in := engagement.RetestInput{
		EngagementID:      rec.ID,
		PriorEngagementID: priorRec.ID,
		Prior:             scanRecordToReportingScan(priorRec).Vulns,
		CurrentScan:       scanRecordToReportingScan(rec),
	}
	if vs := r.URL.Query().Get("version"); vs != "" {
		if n, err := strconv.Atoi(vs); err == nil && n > 0 {
			in.Version = n
		}
	}
	rr := engagement.Retest(in)

	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	switch format {
	case "json":
		w.Header().Set("Content-Type", "application/json")
		b, err := rr.JSON()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(b)
	case "html":
		html, err := rr.HTML()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, html)
	case "pdf":
		pdf, err := rr.PDF()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", fmt.Sprintf("inline; filename=%q", fmt.Sprintf("xalgorix_retest_%s.pdf", scanID)))
		_, _ = w.Write(pdf)
	default:
		http.Error(w, "unknown format (use json|html|pdf)", http.StatusBadRequest)
	}
}

// lookupScanRecord resolves a scan id to its persisted record, falling back to a
// live instance snapshot. It mirrors the single-scan download handler's lookup
// and is read-only.
func (s *Server) lookupScanRecord(id string) *ScanRecord {
	if _, rec := s.findScanByID(id); rec != nil {
		return rec
	}
	s.instancesMu.RLock()
	inst := s.instances[id]
	s.instancesMu.RUnlock()
	if inst != nil {
		return s.scanRecordFromInstance(inst)
	}
	return nil
}

func engagementHTMLForSelection(res engagement.Result, specialistID string) (html string, ok bool, err error) {
	if specialistID == "" {
		h, e := res.Consolidated.HTML()
		return h, true, e
	}
	for _, sr := range res.Specialists {
		if sr.SpecialistID == specialistID {
			h, e := sr.HTML()
			return h, true, e
		}
	}
	return "", false, nil
}

func engagementPDFForSelection(res engagement.Result, specialistID, scanID string) (pdf []byte, filename string, ok bool, err error) {
	if specialistID == "" {
		b, e := res.Consolidated.PDF()
		return b, fmt.Sprintf("xalgorix_engagement_%s_consolidated.pdf", scanID), true, e
	}
	for _, sr := range res.Specialists {
		if sr.SpecialistID == specialistID {
			b, e := sr.PDF()
			return b, fmt.Sprintf("xalgorix_engagement_%s_%s.pdf", scanID, strings.ToLower(specialistID)), true, e
		}
	}
	return nil, "", false, nil
}

// scanRecordToReportingScan projects a persisted ScanRecord into the
// reporting.Scan transport type the engagement builder consumes. Field shapes
// are 1:1 with VulnSummary / WSEvent; the event projection intentionally drops
// wire-only fields (timestamps, agent/instance ids) the report never reads.
func scanRecordToReportingScan(rec *ScanRecord) reporting.Scan {
	vulns := make([]reporting.Vuln, 0, len(rec.Vulns))
	for _, v := range rec.Vulns {
		vulns = append(vulns, reporting.Vuln{
			ID:                 v.ID,
			Title:              v.Title,
			Severity:           v.Severity,
			Target:             v.Target,
			Endpoint:           v.Endpoint,
			CVSS:               v.CVSS,
			CVSSVector:         v.CVSSVector,
			Description:        v.Description,
			Impact:             v.Impact,
			Method:             v.Method,
			CVE:                v.CVE,
			CWE:                v.CWE,
			OWASP:              v.OWASP,
			TechnicalAnalysis:  v.TechnicalAnalysis,
			PoCDescription:     v.PoCDescription,
			PoCScript:          v.PoCScript,
			Remediation:        v.Remediation,
			Fix:                v.Fix,
			ExploitationProof:  v.ExploitationProof,
			VerificationMethod: v.VerificationMethod,
			Verified:           v.Verified,
		})
	}
	events := make([]reporting.Event, 0, len(rec.Events))
	for _, e := range rec.Events {
		events = append(events, reporting.Event{
			Type:     e.Type,
			Content:  e.Content,
			ToolName: e.ToolName,
			ToolArgs: e.ToolArgs,
			Output:   e.Output,
			Error:    e.Error,
		})
	}
	return reporting.Scan{
		ID:           rec.ID,
		Name:         rec.Name,
		Target:       rec.Target,
		StartedAt:    rec.StartedAt,
		FinishedAt:   rec.FinishedAt,
		Status:       rec.Status,
		CompanyName:  rec.CompanyName,
		LogoPath:     rec.LogoPath,
		Phases:       rec.Phases,
		PhasesWorked: rec.PhasesWorked,
		PhaseStatus:  rec.PhaseStatus,
		PhaseReasons: rec.PhaseReasons,
		Iterations:   rec.Iterations,
		ToolCalls:    rec.ToolCalls,
		TotalTokens:  rec.TotalTokens,
		Vulns:        vulns,
		Events:       events,
	}
}

// resolveRecordSpecialists maps the scan's persisted specialist selection to the
// built-in A–R profiles, in canonical order. Unknown ids are dropped (the UI
// validated them on selection); an empty selection yields no specialist reports.
func resolveRecordSpecialists(rec *ScanRecord) []specialist.Profile {
	if len(rec.Specialists) == 0 {
		return nil
	}
	cat, err := specialist.Builtin()
	if err != nil {
		return nil
	}
	profs, _ := cat.Resolve(rec.Specialists)
	out := make([]specialist.Profile, 0, len(profs))
	for _, p := range profs {
		out = append(out, *p)
	}
	return out
}

// operatingModeForRecord reports the effective engagement execution mode,
// preferring the specialist mode, then the scan intensity, then the recon mode.
func operatingModeForRecord(rec *ScanRecord) string {
	for _, v := range []string{rec.SpecialistMode, rec.ScanIntensity, rec.ReconMode} {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return "unspecified"
}
