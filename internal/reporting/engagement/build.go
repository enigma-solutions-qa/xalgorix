package engagement

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/reporting"
	"github.com/xalgord/xalgorix/v4/internal/specialist"
)

// Build produces the Phase-7 deliverables — one SpecialistReport per assigned
// specialist plus the ConsolidatedReport — from the structured Input. It never
// reaches into live state and never fabricates execution detail or findings.
func Build(in Input) (Result, error) {
	version := in.Version
	if version < 1 {
		version = 1
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	cat := in.Catalog
	if cat == nil {
		c, err := specialist.Builtin()
		if err != nil {
			return Result{}, fmt.Errorf("engagement: load specialist catalog: %w", err)
		}
		cat = c
	}

	engID := strings.TrimSpace(in.EngagementID)
	if engID == "" {
		engID = strings.TrimSpace(in.Scan.ID)
	}
	generatedAt := now.UTC().Format(time.RFC3339)
	period := assessmentPeriod(in.Scan)
	mode := strings.TrimSpace(in.OperatingMode)
	if mode == "" {
		mode = "unspecified"
	}

	// Engagement-wide derivations computed once.
	allToolRows := extractToolExecutions(in.Scan)
	allEvidence := extractEvidence(in.Scan)
	notCompleted := testsNotCompleted(&in.Scan)

	// Assigned set + per-finding attribution (computed once, reused everywhere).
	assignedSet := make(map[string]bool, len(in.Assigned))
	for _, p := range in.Assigned {
		assignedSet[strings.ToUpper(strings.TrimSpace(p.ID))] = true
	}
	attrs := make([]attribution, len(in.Scan.Vulns))
	for i, v := range in.Scan.Vulns {
		attrs[i] = attributeFinding(cat, assignedSet, v)
	}

	// Per-specialist reports.
	reports := make([]SpecialistReport, 0, len(in.Assigned))
	for _, p := range in.Assigned {
		reports = append(reports, buildSpecialistReport(p, in, attrs, allToolRows, allEvidence, notCompleted, engID, generatedAt, period, mode, version))
	}

	// Consolidated report.
	consolidated := buildConsolidated(in, attrs, reports, allToolRows, engID, generatedAt, mode, version)

	return Result{
		EngagementID: engID,
		Version:      version,
		GeneratedAt:  generatedAt,
		Specialists:  reports,
		Consolidated: consolidated,
	}, nil
}

func buildSpecialistReport(
	p specialist.Profile, in Input, attrs []attribution,
	allToolRows []ToolExecRow, allEvidence []EvidenceRow, notCompleted []string,
	engID, generatedAt, period, mode string, version int,
) SpecialistReport {
	pid := strings.ToUpper(strings.TrimSpace(p.ID))

	// Findings attributed to this specialist (in scan order).
	var findings []FindingView
	var fvVulns []reporting.Vuln
	for i, v := range in.Scan.Vulns {
		a := attrs[i]
		for _, id := range a.assigned {
			if id == pid {
				findings = append(findings, buildFindingView(v, a, pid))
				fvVulns = append(fvVulns, v)
				break
			}
		}
	}

	// Tool executions attributed to this specialist by its relevant-tool families.
	toolRows := toolRowsForProfile(allToolRows, p)

	sev := reporting.RollupSeverities(fvVulns)
	risk := reporting.RiskScore(fvVulns)

	limited := len(findings) == 0 && len(toolRows) == 0
	status := assessmentStatus(in.Scan, limited)

	r := SpecialistReport{
		ReportID:         reportID(engID, pid, version),
		Title:            fmt.Sprintf("%s — %s Assessment Report", pid, p.Name),
		EngagementID:     engID,
		SpecialistID:     pid,
		SpecialistName:   p.Name,
		Version:          version,
		GeneratedAt:      generatedAt,
		AssessmentStatus: status,
		AssessmentPeriod: period,
		Limited:          limited,

		OverallRisk: reporting.RiskLabel(risk),
		RiskScore:   round1(risk),

		AuthorizedTargets:     authorizedTargets(in.Scan),
		OperatingMode:         mode,
		MandatoryRestrictions: collapse(p.MandatoryRestrictions),

		Objectives:    p.Objectives,
		Methodology:   specialistMethodology(p),
		RelevantTools: p.RelevantTools,

		ToolExecutions: toolRows,
		Severity:       sev,
		Findings:       findings,
		Evidence:       evidenceForProfile(allEvidence, p),

		TestsNotCompleted: notCompleted,
	}
	if limited {
		r.LimitedReason = "No tool executions or attributed findings were recorded for this specialist in this engagement. This is a LIMITED assessment, not a completed penetration test."
	}
	r.ExecutiveSummary = specialistExecSummary(p, sev, risk, countVerified(findings), limited)
	r.Recommendations = recommendations(sev)
	r.Retesting = retesting(findings)
	r.Limitations = specialistLimitations(mode, limited)
	r.Conclusion = specialistConclusion(p, sev, countVerified(findings), limited)
	return r
}

func buildConsolidated(
	in Input, attrs []attribution, reports []SpecialistReport,
	allToolRows []ToolExecRow, engID, generatedAt, mode string, version int,
) ConsolidatedReport {
	// Unique finding set across the whole engagement (dedup by canonical identity),
	// plus duplicate correlations.
	unique, dupCorr := dedupeVulns(in.Scan.Vulns)
	assetCorr := sameAssetCorrelations(unique)
	correlations := append(dupCorr, assetCorr...)

	combinedSev := reporting.RollupSeverities(unique)
	combinedRisk := reporting.RiskScore(unique)

	// Unattributed findings: classified to no assigned specialist.
	var unattributed []FindingView
	var suggested []string
	for i, v := range in.Scan.Vulns {
		a := attrs[i]
		if len(a.assigned) == 0 {
			unattributed = append(unattributed, buildFindingView(v, a, ""))
			suggested = append(suggested, a.all...) // disciplines the finding points to but which were not selected
		}
	}

	// Specialist references.
	refs := make([]SpecialistRef, 0, len(reports))
	profByID := map[string]specialist.Profile{}
	for _, p := range in.Assigned {
		profByID[strings.ToUpper(strings.TrimSpace(p.ID))] = p
	}
	for _, rep := range reports {
		refs = append(refs, SpecialistRef{
			ID:           rep.SpecialistID,
			Name:         rep.SpecialistName,
			ReportID:     rep.ReportID,
			Status:       profByID[rep.SpecialistID].Status,
			FindingCount: len(rep.Findings),
			Limited:      rep.Limited,
		})
	}

	// Critical remediation priorities: verified critical/high across the unique set.
	var crit []string
	for _, v := range unique {
		s := strings.ToLower(v.Severity)
		if s == "critical" || s == "high" {
			label := fmt.Sprintf("[%s] %s", strings.ToUpper(v.Severity), strings.TrimSpace(v.Title))
			if !v.Verified {
				label += " (unconfirmed — verify first)"
			}
			crit = append(crit, label)
		}
	}

	// Outstanding testing: union of specialists' incomplete methodology + disciplines
	// that findings point to but which were not selected for this engagement.
	outstanding := []string{}
	if len(reports) > 0 {
		outstanding = append(outstanding, reports[0].TestsNotCompleted...)
	}
	for _, id := range uniqueStrings(suggested) {
		if p, ok := profByID[id]; !ok { // not an assigned specialist
			_ = p
			if name := disciplineName(id); name != "" {
				outstanding = append(outstanding, fmt.Sprintf("Evidence suggests %s (%s) activity, but that specialist was not selected — consider adding it.", id, name))
			}
		}
	}

	return ConsolidatedReport{
		ReportID:               consolidatedID(engID, version),
		Title:                  "Consolidated Engagement Report",
		EngagementID:           engID,
		Version:                version,
		GeneratedAt:            generatedAt,
		ExecutiveSummary:       consolidatedExecSummary(in.Assigned, combinedSev, combinedRisk, len(correlations)),
		OverallRisk:            reporting.RiskLabel(combinedRisk),
		RiskScore:              round1(combinedRisk),
		Scope:                  authorizedTargets(in.Scan),
		OperatingMode:          mode,
		Specialists:            refs,
		CombinedSeverity:       combinedSev,
		CombinedToolExecutions: allToolRows,
		Correlations:           correlations,
		AttackPaths:            in.AttackPaths,
		UnattributedFindings:   unattributed,
		AttackSurface:          attackSurface(unique, in.Scan),
		CriticalRemediation:    uniqueStrings(crit),
		OutstandingTesting:     uniqueStrings(outstanding),
		Limitations:            consolidatedLimitations(mode),
		Conclusion:             consolidatedConclusion(in.Assigned, combinedSev),
	}
}

// ── derivation helpers ──────────────────────────────────────────────────────

func buildFindingView(v reporting.Vuln, a attribution, selfID string) FindingView {
	m := reporting.InferMappings(v)
	fv := FindingView{
		ID:               v.ID,
		Title:            v.Title,
		Severity:         v.Severity,
		Verified:         v.Verified,
		Asset:            firstNonEmpty(v.Target, "(unspecified)"),
		Endpoint:         v.Endpoint,
		Method:           v.Method,
		CVSS:             v.CVSS,
		CWE:              m.CWEID,
		CWEName:          m.CWEName,
		OWASP:            m.OWASP,
		OWASPName:        m.OWASPName,
		Description:      v.Description,
		TechnicalDetails: v.TechnicalAnalysis,
		Evidence:         firstNonEmpty(v.ExploitationProof, v.PoCDescription, v.VerificationMethod),
		Impact:           v.Impact,
		Remediation:      v.Remediation,
		Fix:              v.Fix,
		Attribution:      kindFor(a),
	}
	if v.Verified {
		fv.Confidence = "Verified — independently reproduced"
	} else {
		fv.Confidence = "Unconfirmed — requires manual verification"
	}
	if len(a.assigned) > 1 {
		for _, id := range a.assigned {
			if id != selfID {
				fv.SharedWith = append(fv.SharedWith, id)
			}
		}
	}
	return fv
}

// extractToolExecutions derives the tool-execution rows from recorded scan
// events. Only events that name a tool are considered an execution.
func extractToolExecutions(scan reporting.Scan) []ToolExecRow {
	var rows []ToolExecRow
	for _, e := range scan.Events {
		tool := strings.TrimSpace(e.ToolName)
		if tool == "" {
			continue
		}
		row := ToolExecRow{
			Tool:      tool,
			Target:    firstNonEmpty(argTarget(e.ToolArgs), scan.Target),
			Operation: summarizeArgs(e.ToolArgs, e.Content),
		}
		if strings.TrimSpace(e.Error) != "" {
			row.Status = "EXECUTED WITH ERRORS"
			row.Result = firstLine(e.Error, 160)
		} else {
			row.Status = "EXECUTED"
			row.Result = firstNonEmpty(firstLine(e.Output, 160), "completed")
		}
		rows = append(rows, row)
	}
	return rows
}

// extractEvidence derives the evidence register from recorded tool events. Each
// execution with output or an error becomes one evidence row with a stable id.
func extractEvidence(scan reporting.Scan) []EvidenceRow {
	var rows []EvidenceRow
	for i, e := range scan.Events {
		tool := strings.TrimSpace(e.ToolName)
		if tool == "" {
			continue
		}
		body := e.Output
		if strings.TrimSpace(body) == "" {
			body = e.Error
		}
		if strings.TrimSpace(body) == "" {
			continue
		}
		rows = append(rows, EvidenceRow{
			ID:          "EV-" + shortHash(fmt.Sprintf("%s#%d#%s#%s", scan.ID, i, tool, body), 10),
			SourceTool:  tool,
			Target:      firstNonEmpty(argTarget(e.ToolArgs), scan.Target),
			Description: firstLine(body, 200),
		})
	}
	return rows
}

// toolRowsForProfile keeps the engagement tool-execution rows whose tool belongs
// to this specialist's relevant-tool families (executions are not individually
// tagged with a specialist, so family membership is the honest attribution).
func toolRowsForProfile(all []ToolExecRow, p specialist.Profile) []ToolExecRow {
	fam := make(map[string]bool, len(p.RelevantTools))
	for _, t := range p.RelevantTools {
		fam[strings.ToLower(strings.TrimSpace(t))] = true
	}
	if len(fam) == 0 {
		return nil
	}
	var out []ToolExecRow
	for _, r := range all {
		if fam[strings.ToLower(r.Tool)] || operationNamesFamily(r.Operation, fam) {
			out = append(out, r)
		}
	}
	return out
}

func evidenceForProfile(all []EvidenceRow, p specialist.Profile) []EvidenceRow {
	fam := make(map[string]bool, len(p.RelevantTools))
	for _, t := range p.RelevantTools {
		fam[strings.ToLower(strings.TrimSpace(t))] = true
	}
	if len(fam) == 0 {
		return nil
	}
	var out []EvidenceRow
	for _, r := range all {
		if fam[strings.ToLower(r.SourceTool)] {
			out = append(out, r)
		}
	}
	return out
}

func operationNamesFamily(op string, fam map[string]bool) bool {
	for _, tok := range strings.FieldsFunc(strings.ToLower(op), func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' && r != '.'
	}) {
		if fam[tok] {
			return true
		}
	}
	return false
}

// testsNotCompleted lists methodology phases that did not complete, with their
// recorded reason — reusing the honest per-phase disposition the report
// generator already derives.
func testsNotCompleted(scan *reporting.Scan) []string {
	var out []string
	for _, row := range reporting.MethodologyRows(scan) {
		switch row.Status {
		case reporting.MethodologyStatusBlocked:
			out = append(out, fmt.Sprintf("Phase %d %s — BLOCKED%s", row.Num, row.Name, reasonSuffix(row.Reason)))
		case reporting.MethodologyStatusNotApplicable:
			out = append(out, fmt.Sprintf("Phase %d %s — NOT APPLICABLE%s", row.Num, row.Name, reasonSuffix(row.Reason)))
		case reporting.MethodologyStatusNotSelected:
			out = append(out, fmt.Sprintf("Phase %d %s — NOT SELECTED", row.Num, row.Name))
		case reporting.MethodologyStatusPending:
			out = append(out, fmt.Sprintf("Phase %d %s — PENDING / incomplete%s", row.Num, row.Name, reasonSuffix(row.Reason)))
		}
	}
	out = append(out, "Tool availability was not independently re-verified in this report; consult the live tool registry for INSTALLED/MISSING status.")
	return out
}

func recommendations(sev reporting.SeverityCounts) []string {
	var out []string
	if sev.Critical > 0 {
		out = append(out, fmt.Sprintf("Remediate the %d critical finding(s) immediately; treat as an active risk until confirmed fixed.", sev.Critical))
	}
	if sev.High > 0 {
		out = append(out, fmt.Sprintf("Prioritise the %d high-severity finding(s) in the current remediation cycle.", sev.High))
	}
	if sev.Medium > 0 {
		out = append(out, fmt.Sprintf("Schedule the %d medium-severity finding(s) into the normal backlog.", sev.Medium))
	}
	if sev.Low > 0 || sev.Info > 0 {
		out = append(out, fmt.Sprintf("Address the %d low/informational item(s) as hardening improvements.", sev.Low+sev.Info))
	}
	if len(out) == 0 {
		out = append(out, "No findings were recorded for this specialist; no remediation is required from this assessment.")
	}
	out = append(out, "Verify every finding tagged 'unconfirmed' before relying on it or before confirming a fix.")
	return out
}

func retesting(findings []FindingView) []string {
	var out []string
	for _, f := range findings {
		if !f.Verified {
			continue
		}
		where := f.Asset
		if f.Endpoint != "" {
			where += " " + f.Endpoint
		}
		out = append(out, fmt.Sprintf("Retest %s (%s) at %s after remediation; confirm the original reproduction no longer succeeds.", f.ID, f.Title, strings.TrimSpace(where)))
	}
	if len(out) == 0 {
		out = append(out, "No independently-verified findings require retesting from this assessment.")
	}
	return out
}

func specialistLimitations(mode string, limited bool) []string {
	out := []string{
		"Only completed work is reported; nothing here should be read as coverage of untested areas.",
		"Assessment was confined to the authorised targets; discovered-but-unauthorised assets were not tested.",
		"Evidence timestamps are recorded in the live scan log; this report's evidence register carries source and content references.",
	}
	if strings.EqualFold(mode, "passive") {
		out = append(out, "Engagement ran in PASSIVE mode: no active probes were sent, so active-only weaknesses cannot be confirmed or excluded.")
	}
	if limited {
		out = append(out, "This specialist executed no recorded tests; conclusions about its domain cannot be drawn from this engagement.")
	}
	return out
}

func specialistConclusion(p specialist.Profile, sev reporting.SeverityCounts, verified int, limited bool) string {
	if limited {
		return fmt.Sprintf("The %s specialist was assigned but recorded no executed tests or attributed findings in this engagement. No conclusion about the %s posture can be drawn; a completed assessment is still required.", p.Name, strings.ToLower(p.Name))
	}
	return fmt.Sprintf("Based only on completed work, the %s assessment recorded %d finding(s) (%d critical, %d high, %d medium, %d low, %d informational), of which %d are independently verified. Remediation should follow the prioritisation above.",
		p.Name, sev.Total, sev.Critical, sev.High, sev.Medium, sev.Low, sev.Info, verified)
}

func specialistExecSummary(p specialist.Profile, sev reporting.SeverityCounts, risk float64, verified int, limited bool) string {
	if limited {
		return fmt.Sprintf("This is a LIMITED %s report. The specialist was selected for the engagement but no tool executions or attributable findings were recorded, so this document states that limitation rather than presenting results.", p.Name)
	}
	return fmt.Sprintf("The %s specialist assessed the authorised target(s) and recorded %d finding(s): %d critical, %d high, %d medium, %d low, %d informational. Overall discipline risk is %s (%.1f/10). %d finding(s) are independently verified; the remainder require manual verification before being relied upon.",
		p.Name, sev.Total, sev.Critical, sev.High, sev.Medium, sev.Low, sev.Info, reporting.RiskLabel(risk), round1(risk), verified)
}

func specialistMethodology(p specialist.Profile) string {
	base := collapse(p.Role)
	if base != "" && !strings.HasSuffix(base, ".") {
		base += "."
	}
	return strings.TrimSpace(base + " Fine-grained technique selection is performed by the autonomous agent via the skills catalog; per-phase dispositions for this engagement are in the methodology table. Tool availability is resolved from the live registry at execution time, never assumed.")
}

func consolidatedExecSummary(assigned []specialist.Profile, sev reporting.SeverityCounts, risk float64, correlations int) string {
	return fmt.Sprintf("This engagement assigned %d specialist discipline(s) and recorded %d distinct finding(s) after de-duplication: %d critical, %d high, %d medium, %d low, %d informational. Overall engagement risk is %s (%.1f/10). %d cross-finding correlation(s) were identified. Per-discipline detail is in the individual specialist reports referenced below.",
		len(assigned), sev.Total, sev.Critical, sev.High, sev.Medium, sev.Low, sev.Info, reporting.RiskLabel(risk), round1(risk), correlations)
}

func consolidatedLimitations(mode string) []string {
	out := []string{
		"This report correlates and de-duplicates across specialists but preserves every original specialist finding; it does not replace the individual reports.",
		"Only authorised, completed testing is represented.",
	}
	if strings.EqualFold(mode, "passive") {
		out = append(out, "Engagement ran in PASSIVE mode: active-only weaknesses are neither confirmed nor excluded.")
	}
	return out
}

func consolidatedConclusion(assigned []specialist.Profile, sev reporting.SeverityCounts) string {
	names := make([]string, 0, len(assigned))
	for _, p := range assigned {
		names = append(names, p.ID)
	}
	return fmt.Sprintf("Across disciplines %s, the engagement recorded %d distinct finding(s) (%d critical, %d high). Address the critical remediation priorities first, then retest as described, and close the outstanding testing gaps before declaring the engagement complete.",
		strings.Join(names, ", "), sev.Total, sev.Critical, sev.High)
}

func attackSurface(unique []reporting.Vuln, scan reporting.Scan) []string {
	var surf []string
	surf = append(surf, strings.TrimSpace(scan.Target))
	for _, v := range unique {
		if ep := strings.TrimSpace(v.Endpoint); ep != "" {
			if t := strings.TrimSpace(v.Target); t != "" {
				surf = append(surf, t+" "+ep)
			} else {
				surf = append(surf, ep)
			}
		}
	}
	return uniqueStrings(surf)
}

// ── small helpers ───────────────────────────────────────────────────────────

func authorizedTargets(scan reporting.Scan) []string {
	t := strings.TrimSpace(scan.Target)
	if t == "" {
		return []string{"(target not recorded)"}
	}
	return []string{t}
}

func assessmentPeriod(scan reporting.Scan) string {
	start := firstNonEmpty(strings.TrimSpace(scan.StartedAt), "unknown")
	end := firstNonEmpty(strings.TrimSpace(scan.FinishedAt), "unknown")
	return start + " → " + end
}

func assessmentStatus(scan reporting.Scan, limited bool) string {
	s := strings.ToUpper(strings.TrimSpace(scan.Status))
	if s == "" {
		s = "UNKNOWN"
	}
	if limited {
		return s + " (LIMITED — no executed tests for this specialist)"
	}
	return s
}

func countVerified(findings []FindingView) int {
	n := 0
	for _, f := range findings {
		if f.Verified {
			n++
		}
	}
	return n
}

func disciplineName(id string) string {
	if c, err := specialist.Builtin(); err == nil {
		if p, ok := c.Lookup(id); ok {
			return p.Name
		}
	}
	return ""
}

func reportID(engID, specialistID string, version int) string {
	return fmt.Sprintf("XAL-%s-%s-v%d", sanitizeID(engID), specialistID, version)
}

func consolidatedID(engID string, version int) string {
	return fmt.Sprintf("XAL-%s-CONSOLIDATED-v%d", sanitizeID(engID), version)
}

func sanitizeID(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		}
		if b.Len() >= 12 {
			break
		}
	}
	if b.Len() == 0 {
		return "ENG"
	}
	return strings.ToUpper(b.String())
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func firstLine(s string, max int) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	if max > 0 && len(s) > max {
		s = s[:max] + "…"
	}
	return s
}

func reasonSuffix(reason string) string {
	reason = collapse(reason)
	if reason == "" {
		return ""
	}
	return ": " + reason
}

func summarizeArgs(args map[string]string, content string) string {
	if len(args) == 0 {
		return firstLine(content, 120)
	}
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+firstLine(args[k], 60))
	}
	return firstLine(strings.Join(parts, " "), 160)
}

func argTarget(args map[string]string) string {
	for _, k := range []string{"target", "url", "host", "endpoint", "address"} {
		if v, ok := args[k]; ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func collapse(s string) string { return strings.Join(strings.Fields(s), " ") }

func round1(f float64) float64 {
	return float64(int64(f*10+0.5)) / 10
}
