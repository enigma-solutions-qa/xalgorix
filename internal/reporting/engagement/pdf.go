package engagement

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/go-pdf/fpdf"
	"github.com/xalgord/xalgorix/v4/internal/reporting"
)

// PDF renders this specialist report as a professional PDF document (A4, page
// numbers, severity colouring). It uses the SAME PDF library as the single-scan
// report (github.com/go-pdf/fpdf, core cp1252 fonts) and transliterates text to
// ASCII up front so the core-font renderer never produces mojibake.
func (sr SpecialistReport) PDF() ([]byte, error) {
	d := newPDFDoc(sr.Title)
	d.brand()
	d.h1(sr.Title)
	d.meta([]string{
		"Report ID: " + sr.ReportID + "   Version: " + fmt.Sprintf("%d", sr.Version),
		"Engagement: " + sr.EngagementID + "   Specialist: " + sr.SpecialistID + " - " + sr.SpecialistName,
		"Generated: " + sr.GeneratedAt + "   Status: " + sr.AssessmentStatus,
		"Assessment period: " + sr.AssessmentPeriod + "   Operating mode: " + sr.OperatingMode,
	})
	if sr.Limited {
		d.banner("LIMITED ASSESSMENT. " + sr.LimitedReason)
	}

	d.h2("1. Executive summary")
	d.para(sr.ExecutiveSummary)
	d.riskLine(sr.OverallRisk, sr.RiskScore)

	d.h2("2. Scope")
	d.bullets(sr.AuthorizedTargets)
	d.kv("Operating mode", sr.OperatingMode)
	if sr.MandatoryRestrictions != "" {
		d.kv("Mandatory restrictions", sr.MandatoryRestrictions)
	}

	d.h2("3. Methodology")
	d.para(sr.Methodology)
	if len(sr.Objectives) > 0 {
		d.h3("Assessment objectives")
		d.bullets(sr.Objectives)
	}
	if len(sr.RelevantTools) > 0 {
		d.kv("Relevant tool families", strings.Join(sr.RelevantTools, ", ")+" (availability resolved from the live registry, not assumed)")
	}

	d.h2("4. Tool execution summary")
	if len(sr.ToolExecutions) > 0 {
		d.toolTable(sr.ToolExecutions)
	} else {
		d.muted("No tool executions in this specialist's tool families were recorded.")
	}

	d.h2("5. Findings summary")
	d.severityCards(sr.Severity)

	d.h2("6. Detailed findings")
	if len(sr.Findings) > 0 {
		for _, f := range sr.Findings {
			d.findingBlock(f)
		}
	} else {
		d.muted("No findings were attributed to this specialist.")
	}

	d.h2("7. Evidence register")
	if len(sr.Evidence) > 0 {
		d.evidenceTable(sr.Evidence)
	} else {
		d.muted("No evidence items recorded for this specialist's tool families.")
	}

	d.h2("8. Tests not completed")
	d.bullets(sr.TestsNotCompleted)
	d.h2("9. Recommendations")
	d.bullets(sr.Recommendations)
	d.h2("10. Retesting requirements")
	d.bullets(sr.Retesting)
	d.h2("11. Assessment limitations")
	d.bullets(sr.Limitations)
	d.h2("12. Conclusion")
	d.para(sr.Conclusion)

	return d.output()
}

// PDF renders the consolidated engagement report as a professional PDF document.
func (cr ConsolidatedReport) PDF() ([]byte, error) {
	d := newPDFDoc(cr.Title)
	d.brand()
	d.h1(cr.Title)
	d.meta([]string{
		"Report ID: " + cr.ReportID + "   Version: " + fmt.Sprintf("%d", cr.Version),
		"Engagement: " + cr.EngagementID + "   Generated: " + cr.GeneratedAt + "   Operating mode: " + cr.OperatingMode,
	})

	d.h2("1. Executive summary")
	d.para(cr.ExecutiveSummary)
	d.riskLine(cr.OverallRisk, cr.RiskScore)

	d.h2("2. Scope & targets")
	d.bullets(cr.Scope)

	d.h2("3. Specialists involved")
	if len(cr.Specialists) > 0 {
		rows := make([][]string, 0, len(cr.Specialists))
		for _, s := range cr.Specialists {
			fc := fmt.Sprintf("%d", s.FindingCount)
			if s.Limited {
				fc += " (limited)"
			}
			rows = append(rows, []string{s.ID, s.Name, s.Status, fc, s.ReportID})
		}
		d.table([]string{"ID", "Specialist", "Maturity", "Findings", "Report"},
			[]float64{0.07, 0.34, 0.13, 0.18, 0.28}, rows)
	} else {
		d.muted("No specialists were assigned.")
	}

	d.h2("4. Combined findings summary")
	d.severityCards(cr.CombinedSeverity)
	d.muted("Counts are de-duplicated across specialists; each specialist's originals are preserved in its own report.")

	d.h2("5. Combined tool execution summary")
	if len(cr.CombinedToolExecutions) > 0 {
		d.toolTable(cr.CombinedToolExecutions)
	} else {
		d.muted("No tool executions recorded for this engagement.")
	}

	d.h2("6. Cross-finding correlations")
	if len(cr.Correlations) > 0 {
		rows := make([][]string, 0, len(cr.Correlations))
		for _, c := range cr.Correlations {
			rows = append(rows, []string{string(c.Kind), c.Asset, strings.Join(c.FindingIDs, ", "), c.Note})
		}
		d.table([]string{"Kind", "Asset", "Findings", "Note"},
			[]float64{0.14, 0.22, 0.22, 0.42}, rows)
	} else {
		d.muted("No cross-finding correlations identified.")
	}

	d.h2("7. Unattributed findings")
	if len(cr.UnattributedFindings) > 0 {
		d.muted("Findings not confidently mapped to any selected specialist - preserved here, not dropped.")
		for _, f := range cr.UnattributedFindings {
			d.findingBlock(f)
		}
	} else {
		d.muted("All recorded findings were attributed to a selected specialist.")
	}

	d.h2("8. Attack-surface summary")
	d.bullets(cr.AttackSurface)
	d.h2("9. Critical remediation priorities")
	if len(cr.CriticalRemediation) > 0 {
		d.bullets(cr.CriticalRemediation)
	} else {
		d.muted("No critical or high-severity findings recorded.")
	}
	d.h2("10. Outstanding testing")
	d.bullets(cr.OutstandingTesting)
	d.h2("11. Scope limitations")
	d.bullets(cr.Limitations)
	d.h2("12. Final assessment conclusion")
	d.para(cr.Conclusion)

	return d.output()
}

// ── PDF building helper ──────────────────────────────────────────────────────

type pdfDoc struct {
	pdf *fpdf.Fpdf
	w   float64 // usable content width (mm)
}

func newPDFDoc(title string) *pdfDoc {
	p := fpdf.New("P", "mm", "A4", "")
	p.SetTitle(asciiSafe(title), false)
	p.SetMargins(15, 15, 15)
	p.SetAutoPageBreak(true, 16)
	p.AliasNbPages("")
	pageW, _ := p.GetPageSize()
	d := &pdfDoc{pdf: p, w: pageW - 30}
	p.SetFooterFunc(func() {
		p.SetY(-12)
		p.SetFont("Helvetica", "", 8)
		p.SetTextColor(140, 140, 150)
		p.CellFormat(0, 6, asciiSafe(fmt.Sprintf("XALGORIX   -   page %d of {nb}   -   generated from structured records; no results fabricated", p.PageNo())), "", 0, "C", false, 0, "")
	})
	p.AddPage()
	return d
}

func (d *pdfDoc) brand() {
	d.pdf.SetFont("Helvetica", "B", 10)
	d.pdf.SetTextColor(91, 46, 229)
	d.pdf.CellFormat(0, 6, "XALGORIX", "", 1, "L", false, 0, "")
}

func (d *pdfDoc) h1(s string) {
	d.pdf.SetFont("Helvetica", "B", 17)
	d.pdf.SetTextColor(26, 31, 43)
	d.pdf.MultiCell(d.w, 8, asciiSafe(s), "", "L", false)
	d.pdf.Ln(1)
}

func (d *pdfDoc) meta(lines []string) {
	d.pdf.SetFont("Helvetica", "", 9)
	d.pdf.SetTextColor(91, 100, 114)
	for _, l := range lines {
		d.pdf.MultiCell(d.w, 5, asciiSafe(l), "", "L", false)
	}
	d.pdf.Ln(2)
}

func (d *pdfDoc) banner(s string) {
	d.pdf.SetFillColor(255, 244, 229)
	d.pdf.SetTextColor(138, 80, 0)
	d.pdf.SetFont("Helvetica", "B", 9)
	d.pdf.MultiCell(d.w, 5.5, asciiSafe(s), "1", "L", true)
	d.pdf.Ln(2)
}

func (d *pdfDoc) h2(s string) {
	d.pdf.Ln(2)
	d.pdf.SetDrawColor(227, 230, 234)
	d.pdf.SetLineWidth(0.5)
	d.pdf.SetFont("Helvetica", "B", 12)
	d.pdf.SetTextColor(26, 31, 43)
	y := d.pdf.GetY()
	d.pdf.CellFormat(d.w, 7, asciiSafe(s), "", 2, "L", false, 0, "")
	d.pdf.Line(15, y+7, 15+d.w, y+7)
	d.pdf.Ln(1.5)
}

func (d *pdfDoc) h3(s string) {
	d.pdf.SetFont("Helvetica", "B", 10)
	d.pdf.SetTextColor(26, 31, 43)
	d.pdf.MultiCell(d.w, 5.5, asciiSafe(s), "", "L", false)
}

func (d *pdfDoc) para(s string) {
	if strings.TrimSpace(s) == "" {
		return
	}
	d.pdf.SetFont("Helvetica", "", 10)
	d.pdf.SetTextColor(40, 46, 58)
	d.pdf.MultiCell(d.w, 5, asciiSafe(s), "", "L", false)
	d.pdf.Ln(1)
}

func (d *pdfDoc) muted(s string) {
	d.pdf.SetFont("Helvetica", "I", 9)
	d.pdf.SetTextColor(120, 128, 140)
	d.pdf.MultiCell(d.w, 5, asciiSafe(s), "", "L", false)
}

func (d *pdfDoc) kv(label, val string) {
	d.pdf.SetFont("Helvetica", "B", 9.5)
	d.pdf.SetTextColor(26, 31, 43)
	lw := d.pdf.GetStringWidth(asciiSafe(label)+": ") + 1
	d.pdf.CellFormat(lw, 5, asciiSafe(label)+":", "", 0, "L", false, 0, "")
	d.pdf.SetFont("Helvetica", "", 9.5)
	d.pdf.SetTextColor(40, 46, 58)
	d.pdf.MultiCell(d.w-lw, 5, asciiSafe(val), "", "L", false)
}

func (d *pdfDoc) bullets(items []string) {
	d.pdf.SetFont("Helvetica", "", 9.5)
	d.pdf.SetTextColor(40, 46, 58)
	if len(items) == 0 {
		d.muted("(none)")
		return
	}
	for _, it := range items {
		x := d.pdf.GetX()
		d.pdf.CellFormat(4, 5, "-", "", 0, "L", false, 0, "")
		d.pdf.MultiCell(d.w-4, 5, asciiSafe(it), "", "L", false)
		d.pdf.SetX(x)
	}
	d.pdf.Ln(1)
}

func (d *pdfDoc) riskLine(label string, score float64) {
	d.pdf.SetFont("Helvetica", "B", 9.5)
	d.pdf.SetTextColor(26, 31, 43)
	d.pdf.CellFormat(d.pdf.GetStringWidth("Overall risk: ")+1, 6, "Overall risk:", "", 0, "L", false, 0, "")
	r, g, b, tr, tg, tb := severityRGB(label)
	d.pdf.SetFillColor(r, g, b)
	d.pdf.SetTextColor(tr, tg, tb)
	badge := fmt.Sprintf(" %s ", label)
	d.pdf.CellFormat(d.pdf.GetStringWidth(badge)+2, 6, asciiSafe(badge), "", 0, "C", true, 0, "")
	d.pdf.SetFont("Helvetica", "", 9.5)
	d.pdf.SetTextColor(40, 46, 58)
	d.pdf.CellFormat(0, 6, asciiSafe(fmt.Sprintf("  (%.1f/10)", score)), "", 1, "L", false, 0, "")
	d.pdf.Ln(1)
}

func (d *pdfDoc) severityCards(s reporting.SeverityCounts) {
	cards := []struct {
		label string
		n     int
	}{
		{"Critical", s.Critical}, {"High", s.High}, {"Medium", s.Medium}, {"Low", s.Low}, {"Info", s.Info},
	}
	cw := d.w / 5
	y := d.pdf.GetY()
	for i, c := range cards {
		r, g, b, tr, tg, tb := severityRGB(c.label)
		x := 15 + float64(i)*cw
		d.pdf.SetXY(x, y)
		d.pdf.SetFillColor(r, g, b)
		d.pdf.SetTextColor(tr, tg, tb)
		d.pdf.SetFont("Helvetica", "B", 13)
		d.pdf.CellFormat(cw-2, 8, fmt.Sprintf("%d", c.n), "1", 2, "C", true, 0, "")
		d.pdf.SetFont("Helvetica", "", 8)
		d.pdf.CellFormat(cw-2, 5, c.label, "LRB", 0, "C", true, 0, "")
	}
	d.pdf.SetXY(15, y+13)
	d.pdf.Ln(1)
}

func (d *pdfDoc) findingBlock(f FindingView) {
	r, g, b, tr, tg, tb := severityRGB(f.Severity)
	d.pdf.SetFillColor(r, g, b)
	d.pdf.SetTextColor(tr, tg, tb)
	d.pdf.SetFont("Helvetica", "B", 9)
	sev := " " + strings.ToUpper(firstNonEmpty(f.Severity, "INFO")) + " "
	d.pdf.CellFormat(d.pdf.GetStringWidth(sev)+2, 6, asciiSafe(sev), "", 0, "C", true, 0, "")
	d.pdf.SetFont("Helvetica", "B", 10)
	d.pdf.SetTextColor(26, 31, 43)
	d.pdf.CellFormat(0, 6, asciiSafe("  "+f.ID+" - "+f.Title), "", 1, "L", false, 0, "")
	d.kv("Confidence", f.Confidence)
	asset := f.Asset
	if f.Endpoint != "" {
		asset += "   Endpoint: " + f.Endpoint
	}
	if f.Method != "" {
		asset += "   Method: " + f.Method
	}
	d.kv("Asset", asset)
	if len(f.SharedWith) > 0 {
		d.kv("Shared with", strings.Join(f.SharedWith, ", "))
	}
	if f.CWE != "" {
		m := f.CWE + " " + f.CWEName
		if f.OWASP != "" {
			m += "   OWASP: " + f.OWASP + " " + f.OWASPName
		}
		if f.CVSS > 0 {
			m += fmt.Sprintf("   CVSS: %.1f", f.CVSS)
		}
		d.kv("Mapping", m)
	}
	if f.Description != "" {
		d.kv("Description", f.Description)
	}
	if f.TechnicalDetails != "" {
		d.kv("Technical detail", f.TechnicalDetails)
	}
	if f.Evidence != "" {
		d.kv("Evidence", f.Evidence)
	}
	if f.Impact != "" {
		d.kv("Impact", f.Impact)
	}
	if f.Remediation != "" {
		d.kv("Remediation", f.Remediation)
	}
	if f.Fix != "" {
		d.kv("Fix", f.Fix)
	}
	d.pdf.Ln(2)
}

func (d *pdfDoc) toolTable(rows []ToolExecRow) {
	data := make([][]string, 0, len(rows))
	for _, r := range rows {
		data = append(data, []string{r.Tool, r.Target, r.Operation, r.Result, r.Status})
	}
	d.table([]string{"Tool", "Target", "Operation", "Result", "Status"},
		[]float64{0.14, 0.20, 0.26, 0.24, 0.16}, data)
}

func (d *pdfDoc) evidenceTable(rows []EvidenceRow) {
	data := make([][]string, 0, len(rows))
	for _, r := range rows {
		data = append(data, []string{r.ID, r.SourceTool, r.Target, r.Description})
	}
	d.table([]string{"ID", "Source tool", "Target", "Description"},
		[]float64{0.16, 0.16, 0.22, 0.46}, data)
}

// table renders a simple grid. widthFracs are fractions of the content width and
// should sum to ~1.0. Cells are single-line, truncated to fit their column.
func (d *pdfDoc) table(headers []string, widthFracs []float64, rows [][]string) {
	cols := make([]float64, len(widthFracs))
	for i, f := range widthFracs {
		cols[i] = f * d.w
	}
	d.pdf.SetFont("Helvetica", "B", 8.5)
	d.pdf.SetFillColor(238, 240, 243)
	d.pdf.SetTextColor(26, 31, 43)
	for i, h := range headers {
		d.pdf.CellFormat(cols[i], 6, asciiSafe(h), "1", 0, "L", true, 0, "")
	}
	d.pdf.Ln(-1)
	d.pdf.SetFont("Helvetica", "", 8.5)
	d.pdf.SetTextColor(40, 46, 58)
	for _, row := range rows {
		for i := range headers {
			cell := ""
			if i < len(row) {
				cell = row[i]
			}
			d.pdf.CellFormat(cols[i], 5.5, d.truncToWidth(cell, cols[i]-2), "1", 0, "L", false, 0, "")
		}
		d.pdf.Ln(-1)
	}
	d.pdf.Ln(1)
}

func (d *pdfDoc) truncToWidth(s string, maxW float64) string {
	s = asciiSafe(strings.Join(strings.Fields(s), " "))
	if d.pdf.GetStringWidth(s) <= maxW {
		return s
	}
	rs := []rune(s)
	for len(rs) > 1 && d.pdf.GetStringWidth(string(rs)+"...") > maxW {
		rs = rs[:len(rs)-1]
	}
	return string(rs) + "..."
}

func (d *pdfDoc) output() ([]byte, error) {
	var buf bytes.Buffer
	if err := d.pdf.Output(&buf); err != nil {
		return nil, fmt.Errorf("engagement: render pdf: %w", err)
	}
	return buf.Bytes(), nil
}

// severityRGB returns the fill RGB and the text RGB for a severity/risk label.
func severityRGB(label string) (r, g, b, tr, tg, tb int) {
	switch strings.ToLower(strings.TrimSpace(label)) {
	case "critical":
		return 176, 0, 32, 255, 255, 255
	case "high":
		return 226, 86, 29, 255, 255, 255
	case "medium":
		return 199, 145, 0, 26, 31, 43
	case "low":
		return 47, 143, 78, 255, 255, 255
	default:
		return 91, 100, 114, 255, 255, 255
	}
}

// asciiSafe transliterates the non-ASCII punctuation this package emits (en/em
// dashes, arrows, bullets, ellipsis, smart quotes, mid-dot) to ASCII so the
// core-font PDF renderer stays mojibake-free. It mirrors the single-scan
// report's sanitizeForPDF intent; any remaining printable non-ASCII rune
// becomes '?', non-printables are dropped (newlines/tabs kept).
func asciiSafe(s string) string {
	repl := map[rune]string{
		'‐': "-", '‑': "-", '‒': "-", '–': "-", '—': "-", '―': "-", '−': "-",
		'‘': "'", '’': "'", '‚': "'", '‛': "'", '′': "'",
		'“': "\"", '”': "\"", '„': "\"", '″': "\"", '«': "\"", '»': "\"",
		'…': "...", '•': "*", '·': "-", '‣': "*", '◦': "*",
		'→': "->", '⇒': "=>", '←': "<-", '↔': "<->",
		' ': " ", ' ': " ", ' ': " ", '×': "x", '⁄': "/",
	}
	var b strings.Builder
	for _, r := range s {
		if r < 128 {
			b.WriteRune(r)
			continue
		}
		if x, ok := repl[r]; ok {
			b.WriteString(x)
			continue
		}
		if r >= 32 {
			b.WriteByte('?')
		}
	}
	return b.String()
}
