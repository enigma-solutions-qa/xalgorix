package engagement

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"strings"
)

// JSON renders the complete, structured deliverable set. This is the
// machine-readable source of truth; HTML and (later) PDF are derived from the
// same structs.
func (r Result) JSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// HTML renders one specialist report as a self-contained HTML document suitable
// for display directly in the dashboard (no external assets).
func (sr SpecialistReport) HTML() (string, error) {
	return renderTemplate(specialistTemplate, sr)
}

// HTML renders the consolidated engagement report as a self-contained document.
func (cr ConsolidatedReport) HTML() (string, error) {
	return renderTemplate(consolidatedTemplate, cr)
}

// WriteFiles writes the full deliverable set into dir: one JSON file with
// everything, one HTML file per specialist report, and one consolidated HTML
// file. It returns the paths written, in order. dir is created if absent.
func (r Result) WriteFiles(dir string) ([]string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("engagement: create report dir: %w", err)
	}
	var written []string

	jsonBytes, err := r.JSON()
	if err != nil {
		return written, err
	}
	jsonPath := filepath.Join(dir, fmt.Sprintf("engagement-%s-v%d.json", sanitizeID(r.EngagementID), r.Version))
	if err := os.WriteFile(jsonPath, jsonBytes, 0o644); err != nil {
		return written, fmt.Errorf("engagement: write json: %w", err)
	}
	written = append(written, jsonPath)

	for _, sr := range r.Specialists {
		html, err := sr.HTML()
		if err != nil {
			return written, err
		}
		p := filepath.Join(dir, fmt.Sprintf("%s-report-v%d.html", strings.ToLower(sr.SpecialistID), r.Version))
		if err := os.WriteFile(p, []byte(html), 0o644); err != nil {
			return written, fmt.Errorf("engagement: write specialist html: %w", err)
		}
		written = append(written, p)

		pdf, err := sr.PDF()
		if err != nil {
			return written, err
		}
		pp := filepath.Join(dir, fmt.Sprintf("%s-report-v%d.pdf", strings.ToLower(sr.SpecialistID), r.Version))
		if err := os.WriteFile(pp, pdf, 0o644); err != nil {
			return written, fmt.Errorf("engagement: write specialist pdf: %w", err)
		}
		written = append(written, pp)
	}

	chtml, err := r.Consolidated.HTML()
	if err != nil {
		return written, err
	}
	cp := filepath.Join(dir, fmt.Sprintf("consolidated-report-v%d.html", r.Version))
	if err := os.WriteFile(cp, []byte(chtml), 0o644); err != nil {
		return written, fmt.Errorf("engagement: write consolidated html: %w", err)
	}
	written = append(written, cp)

	cpdf, err := r.Consolidated.PDF()
	if err != nil {
		return written, err
	}
	cpp := filepath.Join(dir, fmt.Sprintf("consolidated-report-v%d.pdf", r.Version))
	if err := os.WriteFile(cpp, cpdf, 0o644); err != nil {
		return written, fmt.Errorf("engagement: write consolidated pdf: %w", err)
	}
	written = append(written, cpp)

	return written, nil
}

func renderTemplate(src string, data any) (string, error) {
	t, err := template.New("report").Funcs(templateFuncs).Parse(src)
	if err != nil {
		return "", fmt.Errorf("engagement: parse template: %w", err)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("engagement: execute template: %w", err)
	}
	return buf.String(), nil
}

var templateFuncs = template.FuncMap{
	"sevClass": func(sev string) string {
		switch strings.ToLower(strings.TrimSpace(sev)) {
		case "critical":
			return "crit"
		case "high":
			return "high"
		case "medium":
			return "med"
		case "low":
			return "low"
		default:
			return "info"
		}
	},
	"join":        func(xs []string) string { return strings.Join(xs, ", ") },
	"statusClass": statusClass,
}

const reportCSS = `
body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#1a1f2b;margin:0;background:#f6f7f9}
.wrap{max-width:900px;margin:0 auto;padding:32px 28px 64px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 10px;border-bottom:2px solid #e3e6ea;padding-bottom:6px}
h3{font-size:14px;margin:18px 0 6px}
.brand{font-weight:700;color:#5b2ee5;letter-spacing:.04em}
.meta{font-size:12px;color:#5b6472;line-height:1.7}
.meta b{color:#1a1f2b}
.banner{background:#fff4e5;border:1px solid #ffcc80;color:#8a5000;padding:10px 14px;border-radius:8px;margin:14px 0;font-size:13px}
table{border-collapse:collapse;width:100%;font-size:12.5px;margin:8px 0}
th,td{border:1px solid #e3e6ea;padding:6px 9px;text-align:left;vertical-align:top}
th{background:#eef0f3}
.cards{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}
.card{flex:1;min-width:90px;border-radius:8px;padding:10px;text-align:center;color:#fff;font-size:12px}
.card .n{display:block;font-size:20px;font-weight:700}
.crit{background:#b00020}.high{background:#e2561d}.med{background:#c79100;color:#1a1f2b}.low{background:#2f8f4e}.info{background:#5b6472}
.badge{display:inline-block;padding:1px 7px;border-radius:10px;color:#fff;font-size:11px;font-weight:600}
.finding{border:1px solid #e3e6ea;border-radius:8px;padding:12px 14px;margin:10px 0;background:#fff}
.finding .ttl{font-weight:600;font-size:13.5px}
.kv{font-size:12px;color:#5b6472;margin:3px 0}
.kv b{color:#1a1f2b}
.unconf{color:#8a5000}
ul{margin:6px 0 6px 18px;padding:0;font-size:12.5px}li{margin:2px 0}
.muted{color:#5b6472;font-size:12px}
.foot{margin-top:40px;border-top:1px solid #e3e6ea;padding-top:12px;font-size:11px;color:#8a909c}
pre{white-space:pre-wrap;word-break:break-word;background:#f0f2f5;padding:8px;border-radius:6px;font-size:11.5px;margin:4px 0}
`

const specialistTemplate = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>{{.Title}}</title><style>` + reportCSS + `</style></head><body><div class="wrap">
<div class="brand">XALGORIX</div>
<h1>{{.Title}}</h1>
<div class="meta">
<b>Report ID:</b> {{.ReportID}} &nbsp;·&nbsp; <b>Version:</b> {{.Version}}<br>
<b>Engagement:</b> {{.EngagementID}} &nbsp;·&nbsp; <b>Specialist:</b> {{.SpecialistID}} — {{.SpecialistName}}<br>
<b>Generated:</b> {{.GeneratedAt}} &nbsp;·&nbsp; <b>Status:</b> {{.AssessmentStatus}}<br>
<b>Assessment period:</b> {{.AssessmentPeriod}} &nbsp;·&nbsp; <b>Operating mode:</b> {{.OperatingMode}}
</div>
{{if .Limited}}<div class="banner"><b>LIMITED ASSESSMENT.</b> {{.LimitedReason}}</div>{{end}}

<h2>1. Executive summary</h2>
<p>{{.ExecutiveSummary}}</p>
<p class="kv"><b>Overall risk:</b> <span class="badge {{sevClass .OverallRisk}}">{{.OverallRisk}}</span> ({{printf "%.1f" .RiskScore}}/10)</p>

<h2>2. Scope</h2>
<ul>{{range .AuthorizedTargets}}<li>{{.}}</li>{{end}}</ul>
<p class="kv"><b>Operating mode:</b> {{.OperatingMode}}</p>
{{if .MandatoryRestrictions}}<p class="kv"><b>Mandatory restrictions:</b> {{.MandatoryRestrictions}}</p>{{end}}

<h2>3. Methodology</h2>
<p>{{.Methodology}}</p>
{{if .Objectives}}<h3>Assessment objectives</h3><ul>{{range .Objectives}}<li>{{.}}</li>{{end}}</ul>{{end}}
{{if .RelevantTools}}<p class="kv"><b>Relevant tool families:</b> {{join .RelevantTools}} <span class="muted">(availability resolved from the live registry, not assumed)</span></p>{{end}}

<h2>4. Tool execution summary</h2>
{{if .ToolExecutions}}<table><tr><th>Tool</th><th>Target</th><th>Operation</th><th>Result</th><th>Status</th></tr>
{{range .ToolExecutions}}<tr><td>{{.Tool}}</td><td>{{.Target}}</td><td>{{.Operation}}</td><td>{{.Result}}</td><td>{{.Status}}</td></tr>{{end}}</table>
{{else}}<p class="muted">No tool executions in this specialist's tool families were recorded for this engagement.</p>{{end}}

<h2>5. Findings summary</h2>
<div class="cards">
<div class="card crit"><span class="n">{{.Severity.Critical}}</span>Critical</div>
<div class="card high"><span class="n">{{.Severity.High}}</span>High</div>
<div class="card med"><span class="n">{{.Severity.Medium}}</span>Medium</div>
<div class="card low"><span class="n">{{.Severity.Low}}</span>Low</div>
<div class="card info"><span class="n">{{.Severity.Info}}</span>Info</div>
</div>

<h2>6. Detailed findings</h2>
{{if .Findings}}{{range .Findings}}
<div class="finding">
<div class="ttl"><span class="badge {{sevClass .Severity}}">{{.Severity}}</span> {{.ID}} — {{.Title}}</div>
<div class="kv"><b>Confidence:</b> <span class="{{if not .Verified}}unconf{{end}}">{{.Confidence}}</span>{{if .SharedWith}} &nbsp;·&nbsp; <b>Shared with:</b> {{join .SharedWith}}{{end}}</div>
<div class="kv"><b>Asset:</b> {{.Asset}}{{if .Endpoint}} &nbsp;·&nbsp; <b>Endpoint:</b> {{.Endpoint}}{{end}}{{if .Method}} &nbsp;·&nbsp; <b>Method:</b> {{.Method}}{{end}}</div>
{{if .CWE}}<div class="kv"><b>CWE:</b> {{.CWE}} {{.CWEName}}{{if .OWASP}} &nbsp;·&nbsp; <b>OWASP:</b> {{.OWASP}} {{.OWASPName}}{{end}}{{if .CVSS}} &nbsp;·&nbsp; <b>CVSS:</b> {{printf "%.1f" .CVSS}}{{end}}</div>{{end}}
{{if .Description}}<div class="kv"><b>Description:</b> {{.Description}}</div>{{end}}
{{if .TechnicalDetails}}<div class="kv"><b>Technical detail:</b> {{.TechnicalDetails}}</div>{{end}}
{{if .Evidence}}<div class="kv"><b>Evidence:</b></div><pre>{{.Evidence}}</pre>{{end}}
{{if .Impact}}<div class="kv"><b>Impact:</b> {{.Impact}}</div>{{end}}
{{if .Remediation}}<div class="kv"><b>Remediation:</b> {{.Remediation}}</div>{{end}}
{{if .Fix}}<div class="kv"><b>Fix:</b></div><pre>{{.Fix}}</pre>{{end}}
</div>
{{end}}{{else}}<p class="muted">No findings were attributed to this specialist.</p>{{end}}

<h2>7. Evidence register</h2>
{{if .Evidence}}<table><tr><th>ID</th><th>Source tool</th><th>Target</th><th>Description</th></tr>
{{range .Evidence}}<tr><td>{{.ID}}</td><td>{{.SourceTool}}</td><td>{{.Target}}</td><td>{{.Description}}</td></tr>{{end}}</table>
{{else}}<p class="muted">No evidence items recorded for this specialist's tool families.</p>{{end}}

<h2>8. Tests not completed</h2>
<ul>{{range .TestsNotCompleted}}<li>{{.}}</li>{{end}}</ul>

<h2>9. Recommendations</h2>
<ul>{{range .Recommendations}}<li>{{.}}</li>{{end}}</ul>

<h2>10. Retesting requirements</h2>
<ul>{{range .Retesting}}<li>{{.}}</li>{{end}}</ul>

<h2>11. Assessment limitations</h2>
<ul>{{range .Limitations}}<li>{{.}}</li>{{end}}</ul>

<h2>12. Conclusion</h2>
<p>{{.Conclusion}}</p>

<div class="foot">Xalgorix · Report {{.ReportID}} · Generated {{.GeneratedAt}} · Engagement {{.EngagementID}}. Generated from structured execution and finding records; no results are fabricated.</div>
</div></body></html>`

const consolidatedTemplate = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>{{.Title}} — {{.EngagementID}}</title><style>` + reportCSS + `</style></head><body><div class="wrap">
<div class="brand">XALGORIX</div>
<h1>{{.Title}}</h1>
<div class="meta">
<b>Report ID:</b> {{.ReportID}} &nbsp;·&nbsp; <b>Version:</b> {{.Version}}<br>
<b>Engagement:</b> {{.EngagementID}} &nbsp;·&nbsp; <b>Generated:</b> {{.GeneratedAt}} &nbsp;·&nbsp; <b>Operating mode:</b> {{.OperatingMode}}
</div>

<h2>1. Executive summary</h2>
<p>{{.ExecutiveSummary}}</p>
<p class="kv"><b>Overall engagement risk:</b> <span class="badge {{sevClass .OverallRisk}}">{{.OverallRisk}}</span> ({{printf "%.1f" .RiskScore}}/10)</p>

<h2>2. Scope &amp; targets</h2>
<ul>{{range .Scope}}<li>{{.}}</li>{{end}}</ul>

<h2>3. Specialists involved</h2>
<table><tr><th>ID</th><th>Specialist</th><th>Maturity</th><th>Findings</th><th>Report</th></tr>
{{range .Specialists}}<tr><td>{{.ID}}</td><td>{{.Name}}</td><td>{{.Status}}</td><td>{{.FindingCount}}{{if .Limited}} (limited){{end}}</td><td>{{.ReportID}}</td></tr>{{end}}</table>

<h2>4. Combined findings summary</h2>
<div class="cards">
<div class="card crit"><span class="n">{{.CombinedSeverity.Critical}}</span>Critical</div>
<div class="card high"><span class="n">{{.CombinedSeverity.High}}</span>High</div>
<div class="card med"><span class="n">{{.CombinedSeverity.Medium}}</span>Medium</div>
<div class="card low"><span class="n">{{.CombinedSeverity.Low}}</span>Low</div>
<div class="card info"><span class="n">{{.CombinedSeverity.Info}}</span>Info</div>
</div>
<p class="muted">Counts are de-duplicated across specialists; each specialist's original findings are preserved in its own report.</p>

<h2>5. Combined tool execution summary</h2>
{{if .CombinedToolExecutions}}<table><tr><th>Tool</th><th>Target</th><th>Operation</th><th>Result</th><th>Status</th></tr>
{{range .CombinedToolExecutions}}<tr><td>{{.Tool}}</td><td>{{.Target}}</td><td>{{.Operation}}</td><td>{{.Result}}</td><td>{{.Status}}</td></tr>{{end}}</table>
{{else}}<p class="muted">No tool executions recorded for this engagement.</p>{{end}}

<h2>6. Cross-finding correlations</h2>
{{if .Correlations}}<table><tr><th>Kind</th><th>Asset</th><th>Findings</th><th>Note</th></tr>
{{range .Correlations}}<tr><td>{{.Kind}}</td><td>{{.Asset}}</td><td>{{join .FindingIDs}}</td><td>{{.Note}}</td></tr>{{end}}</table>
{{else}}<p class="muted">No cross-finding correlations identified.</p>{{end}}

<h2>7. Unattributed findings</h2>
{{if .UnattributedFindings}}<p class="muted">Findings not confidently mapped to any selected specialist — preserved here rather than dropped.</p>
{{range .UnattributedFindings}}<div class="finding"><div class="ttl"><span class="badge {{sevClass .Severity}}">{{.Severity}}</span> {{.ID}} — {{.Title}}</div>
<div class="kv"><b>Asset:</b> {{.Asset}}{{if .Endpoint}} &nbsp;·&nbsp; {{.Endpoint}}{{end}} &nbsp;·&nbsp; <span class="{{if not .Verified}}unconf{{end}}">{{.Confidence}}</span></div></div>{{end}}
{{else}}<p class="muted">All recorded findings were attributed to a selected specialist.</p>{{end}}

<h2>8. Attack-surface summary</h2>
<ul>{{range .AttackSurface}}<li>{{.}}</li>{{end}}</ul>

<h2>9. Critical remediation priorities</h2>
{{if .CriticalRemediation}}<ul>{{range .CriticalRemediation}}<li>{{.}}</li>{{end}}</ul>{{else}}<p class="muted">No critical or high-severity findings recorded.</p>{{end}}

<h2>10. Outstanding testing</h2>
<ul>{{range .OutstandingTesting}}<li>{{.}}</li>{{end}}</ul>

<h2>11. Scope limitations</h2>
<ul>{{range .Limitations}}<li>{{.}}</li>{{end}}</ul>

<h2>12. Final assessment conclusion</h2>
<p>{{.Conclusion}}</p>

<div class="foot">Xalgorix · Consolidated report {{.ReportID}} · Generated {{.GeneratedAt}}. Correlates and de-duplicates across specialists without discarding original findings; no results are fabricated.</div>
</div></body></html>`
