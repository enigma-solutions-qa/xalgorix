package web

import (
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/reporting"
)

// reportingScanFromRecord projects a persisted ScanRecord onto the
// reporting.Scan model that the framework-mapped exporters (CEF / JSON)
// consume. It carries the scan identity and metadata and maps every stored
// VulnSummary onto a reporting.Vuln — the finding type ExportCEF, ExportJSON
// and InferMappings read. The web-only accumulation fields (Replaces, Tags,
// SourceScanID) are intentionally dropped: the export projection models the
// findings themselves, not the live-scan supersedence bookkeeping.
func reportingScanFromRecord(rec *ScanRecord) reporting.Scan {
	rs := reporting.Scan{
		ID:          rec.ID,
		Name:        rec.Name,
		Target:      rec.Target,
		StartedAt:   rec.StartedAt,
		FinishedAt:  rec.FinishedAt,
		Status:      rec.Status,
		CompanyName: rec.CompanyName,
		Vulns:       make([]reporting.Vuln, 0, len(rec.Vulns)),
	}
	for _, vs := range rec.Vulns {
		rs.Vulns = append(rs.Vulns, reporting.Vuln{
			ID:                 vs.ID,
			Title:              vs.Title,
			Severity:           vs.Severity,
			Target:             vs.Target,
			Endpoint:           vs.Endpoint,
			CVSS:               vs.CVSS,
			CVSSVector:         vs.CVSSVector,
			Description:        vs.Description,
			Impact:             vs.Impact,
			Method:             vs.Method,
			CVE:                vs.CVE,
			CWE:                vs.CWE,
			OWASP:              vs.OWASP,
			TechnicalAnalysis:  vs.TechnicalAnalysis,
			PoCDescription:     vs.PoCDescription,
			PoCScript:          vs.PoCScript,
			Remediation:        vs.Remediation,
			Fix:                vs.Fix,
			ExploitationProof:  vs.ExploitationProof,
			VerificationMethod: vs.VerificationMethod,
			Verified:           vs.Verified,
		})
	}
	return rs
}

// reportExportFormat normalises the ?format= query value to a known export
// format. It returns "cef", "json", or "" — the empty string meaning "no
// export was requested; serve the default PDF report".
func reportExportFormat(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "cef":
		return "cef"
	case "json":
		return "json"
	default:
		return ""
	}
}

// writeReportExport renders the scan's findings in the requested export
// format (CEF or framework-mapped JSON) as a downloadable attachment and
// reports whether it handled the request. For an empty or unrecognised
// format it writes nothing and returns false, so the caller falls through to
// the default PDF report. The exported finding set is exactly what the PDF
// renders, projected through reporting.InferMappings for the CWE / OWASP /
// PTES / MITRE ATT&CK / NIST 800-53 columns.
func writeReportExport(w http.ResponseWriter, format, scanID string, rec *ScanRecord) bool {
	switch reportExportFormat(format) {
	case "cef":
		out := reporting.ExportCEF(reportingScanFromRecord(rec), Version)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition",
			fmt.Sprintf("attachment; filename=%q", "xalgorix_findings_"+scanID+".cef"))
		_, _ = io.WriteString(w, out)
		return true
	case "json":
		b, err := reporting.ExportJSON(reportingScanFromRecord(rec))
		if err != nil {
			// The request asked for an export; surface the failure rather than
			// silently falling through to a PDF the caller did not ask for.
			http.Error(w, "failed to render JSON export: "+err.Error(), http.StatusInternalServerError)
			return true
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition",
			fmt.Sprintf("attachment; filename=%q", "xalgorix_findings_"+scanID+".json"))
		_, _ = w.Write(b)
		return true
	default:
		return false
	}
}
