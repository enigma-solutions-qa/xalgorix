package engagement

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// JSON renders the structured retest & regression comparison. This is the
// machine-readable source of truth; HTML and PDF are derived from the same struct.
func (rr RetestResult) JSON() ([]byte, error) {
	return json.MarshalIndent(rr, "", "  ")
}

// HTML renders the retest report as a self-contained HTML document.
func (rr RetestResult) HTML() (string, error) {
	return renderTemplate(retestTemplate, rr)
}

// statusClass maps a retest status (or the synthetic "NEW" bucket) to one of the
// shared severity CSS classes, so retest badges match the rest of the report's
// visual language.
func statusClass(status string) string {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case string(RetestRegression), "NEW":
		return "crit"
	case string(RetestOpen):
		return "high"
	case string(RetestPartiallyFixed):
		return "med"
	case string(RetestFixed):
		return "low"
	default: // UNVERIFIED
		return "info"
	}
}

// statusOrder is the fixed display order for retest summary rows.
var statusOrder = []RetestStatus{RetestFixed, RetestPartiallyFixed, RetestOpen, RetestRegression, RetestUnverified}

// PDF renders the retest report as a professional PDF document.
func (rr RetestResult) PDF() ([]byte, error) {
	d := newPDFDoc(rr.Title)
	d.brand()
	d.h1(rr.Title)
	meta := []string{
		"Report ID: " + rr.ReportID + "   Version: " + fmt.Sprintf("%d", rr.Version),
		"Engagement: " + rr.EngagementID + "   Retest of: " + firstNonEmpty(rr.PriorEngagementID, "(unspecified)"),
		"Generated: " + rr.GeneratedAt,
	}
	d.meta(meta)
	d.banner("Absence of a finding is reported as FIXED only where the retest demonstrably exercised the asset; otherwise it is UNVERIFIED, never assumed fixed.")

	d.h2("1. Retest summary")
	rows := make([][]string, 0, len(statusOrder)+1)
	for _, s := range statusOrder {
		rows = append(rows, []string{string(s), fmt.Sprintf("%d", rr.Summary[string(s)])})
	}
	rows = append(rows, []string{"NEW (not in prior)", fmt.Sprintf("%d", rr.Summary["NEW"])})
	d.table([]string{"Disposition", "Count"}, []float64{0.7, 0.3}, rows)

	d.h2("2. Prior findings - disposition")
	if len(rr.Findings) > 0 {
		frows := make([][]string, 0, len(rr.Findings))
		for _, f := range rr.Findings {
			cur := f.CurrentSeverity
			if cur == "" {
				cur = "ABSENT"
			}
			frows = append(frows, []string{f.ID, f.Title, f.PriorSeverity, cur, string(f.Status), f.Rationale})
		}
		d.table([]string{"ID", "Title", "Prior", "Current", "Status", "Rationale"},
			[]float64{0.10, 0.22, 0.09, 0.09, 0.14, 0.36}, frows)
	} else {
		d.muted("No prior findings were supplied for retest.")
	}

	d.h2("3. New findings on retest")
	if len(rr.NewFindings) > 0 {
		nrows := make([][]string, 0, len(rr.NewFindings))
		for _, f := range rr.NewFindings {
			asset := f.Asset
			if f.Endpoint != "" {
				asset += " " + f.Endpoint
			}
			nrows = append(nrows, []string{f.ID, strings.ToUpper(f.Severity), f.Title, asset})
		}
		d.table([]string{"ID", "Severity", "Title", "Asset"},
			[]float64{0.14, 0.14, 0.34, 0.38}, nrows)
	} else {
		d.muted("No findings were observed on the retest that were absent in the prior engagement.")
	}

	d.h2("4. Conclusion")
	d.para(rr.Conclusion)
	d.muted("Updated per-specialist and consolidated reports for this engagement are produced separately at the same version by the engagement report builder.")

	return d.output()
}

// WriteFiles writes the retest report set into dir as JSON, HTML and PDF. It
// returns the paths written, in order. dir is created if absent.
func (rr RetestResult) WriteFiles(dir string) ([]string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("engagement: create retest dir: %w", err)
	}
	var written []string
	base := fmt.Sprintf("retest-%s-v%d", sanitizeID(rr.EngagementID), rr.Version)

	jb, err := rr.JSON()
	if err != nil {
		return written, err
	}
	jp := filepath.Join(dir, base+".json")
	if err := os.WriteFile(jp, jb, 0o644); err != nil {
		return written, fmt.Errorf("engagement: write retest json: %w", err)
	}
	written = append(written, jp)

	html, err := rr.HTML()
	if err != nil {
		return written, err
	}
	hp := filepath.Join(dir, base+".html")
	if err := os.WriteFile(hp, []byte(html), 0o644); err != nil {
		return written, fmt.Errorf("engagement: write retest html: %w", err)
	}
	written = append(written, hp)

	pdf, err := rr.PDF()
	if err != nil {
		return written, err
	}
	pp := filepath.Join(dir, base+".pdf")
	if err := os.WriteFile(pp, pdf, 0o644); err != nil {
		return written, fmt.Errorf("engagement: write retest pdf: %w", err)
	}
	written = append(written, pp)

	return written, nil
}

const retestTemplate = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>{{.Title}} — {{.EngagementID}}</title><style>` + reportCSS + `</style></head><body><div class="wrap">
<div class="brand">XALGORIX</div>
<h1>{{.Title}}</h1>
<div class="meta">
<b>Report ID:</b> {{.ReportID}} &nbsp;·&nbsp; <b>Version:</b> {{.Version}}<br>
<b>Engagement:</b> {{.EngagementID}} &nbsp;·&nbsp; <b>Retest of:</b> {{if .PriorEngagementID}}{{.PriorEngagementID}}{{else}}(unspecified){{end}}<br>
<b>Generated:</b> {{.GeneratedAt}}
</div>
<div class="banner">Absence of a finding is reported as <b>FIXED</b> only where the retest demonstrably exercised the asset; otherwise it is <b>UNVERIFIED</b>, never assumed fixed.</div>

<h2>1. Retest summary</h2>
<div class="cards">
<div class="card low"><span class="n">{{index .Summary "FIXED"}}</span>Fixed</div>
<div class="card med"><span class="n">{{index .Summary "PARTIALLY_FIXED"}}</span>Partially fixed</div>
<div class="card high"><span class="n">{{index .Summary "OPEN"}}</span>Open</div>
<div class="card crit"><span class="n">{{index .Summary "REGRESSION"}}</span>Regression</div>
<div class="card info"><span class="n">{{index .Summary "UNVERIFIED"}}</span>Unverified</div>
<div class="card crit"><span class="n">{{index .Summary "NEW"}}</span>New</div>
</div>

<h2>2. Prior findings — disposition</h2>
{{if .Findings}}<table><tr><th>ID</th><th>Title</th><th>Prior</th><th>Current</th><th>Status</th><th>Rationale</th></tr>
{{range .Findings}}<tr><td>{{.ID}}</td><td>{{.Title}}</td><td>{{.PriorSeverity}}</td><td>{{if .CurrentSeverity}}{{.CurrentSeverity}}{{else}}ABSENT{{end}}</td><td><span class="badge {{statusClass (printf "%s" .Status)}}">{{.Status}}</span></td><td>{{.Rationale}}</td></tr>{{end}}</table>
{{else}}<p class="muted">No prior findings were supplied for retest.</p>{{end}}

<h2>3. New findings on retest</h2>
{{if .NewFindings}}<p class="muted">Present on the retest, absent (by identity) in the prior engagement.</p>
<table><tr><th>ID</th><th>Severity</th><th>Title</th><th>Asset</th></tr>
{{range .NewFindings}}<tr><td>{{.ID}}</td><td><span class="badge {{sevClass .Severity}}">{{.Severity}}</span></td><td>{{.Title}}</td><td>{{.Asset}}{{if .Endpoint}} · {{.Endpoint}}{{end}}</td></tr>{{end}}</table>
{{else}}<p class="muted">No findings were observed on the retest that were absent in the prior engagement.</p>{{end}}

<h2>4. Conclusion</h2>
<p>{{.Conclusion}}</p>
<p class="muted">Updated per-specialist and consolidated reports for this engagement are produced separately at the same version by the engagement report builder.</p>

<div class="foot">Xalgorix · Retest report {{.ReportID}} · Generated {{.GeneratedAt}}. Compares a prior engagement's findings against a retest run; absence is never treated as remediation without evidence the asset was exercised.</div>
</div></body></html>`
