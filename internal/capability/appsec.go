package capability

import (
	"encoding/json"
	"fmt"
	"strings"
)

// appsec.go implements Category J (SAST, SCA & Secrets Security). Every
// capability is a read-only/passive static analysis of supplied source, deps or
// an image — no target traffic (like the document discipline). The secret
// scanner deliberately reports only the rule, file and line and NEVER the secret
// value, honouring the no-exfiltration rule. All map to the `analyze` engagement.

func srcPathInput() []Input {
	return []Input{{Name: "path", Description: "Path to accessible source / repo / project to analyse", Required: true, Validate: validFilePath}}
}

// AppSecCapabilities returns the Category J capabilities.
func AppSecCapabilities() []*Capability {
	return []*Capability{
		{
			ID: "appsec.sast_scan", ToolName: "sast_semgrep", Discipline: "appsec", Category: "J",
			Title:       "Static application security test",
			Description: "Static-analyse source for security anti-patterns (semgrep). Read-only, no target traffic.",
			Inputs:      srcPathInput(), TargetInput: "", Effect: ReadOnly, Mode: Passive,
			Prereqs: []Prereq{{Kind: PrereqTarget, Detail: "accessible source is required"}},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"semgrep", "--config", "auto", "--json", "--quiet", in["path"]}, nil
			},
			Normalize: normalizeSemgrep,
		},
		{
			ID: "appsec.secret_scan", ToolName: "secret_gitleaks", Discipline: "appsec", Category: "J",
			Title:       "Secret detection",
			Description: "Detect secrets/credentials in a source tree (gitleaks). Read-only; reports rule/file/line only, never the secret value.",
			Inputs:      srcPathInput(), TargetInput: "", Effect: ReadOnly, Mode: Passive,
			Prereqs: []Prereq{{Kind: PrereqTarget, Detail: "accessible source is required"}},
			Adapter: func(in map[string]string) ([]string, error) {
				// `dir` (not the deprecated `detect`) scans the working tree, so a
				// non-git source dir is scanned too. `--config` supplies our baseline
				// ruleset because the image's gitleaks build reports nothing with its
				// embedded defaults. `--exit-code 0` so a found secret is read from the
				// JSON report, not inferred from the process exit code.
				cfg, err := gitleaksConfigPath()
				if err != nil {
					return nil, err
				}
				// `--report-path -` (dash) is gitleaks' documented stdout sink; the
				// older `/dev/stdout` form silently yields EMPTY stdout in this build
				// (the report is written but never reaches the pipe), which read as
				// "clean" — the false negative being fixed here.
				return []string{"gitleaks", "dir", in["path"], "--config", cfg, "--report-format", "json", "--report-path", "-", "--no-banner", "--exit-code", "0"}, nil
			},
			Normalize: normalizeGitleaks,
		},
		{
			ID: "appsec.dependency_scan", ToolName: "sca_osv", Discipline: "appsec", Category: "J",
			Title:       "Dependency (SCA) scan",
			Description: "Scan dependencies for known-vulnerable components (osv-scanner). Read-only, offline manifest analysis.",
			Inputs:      srcPathInput(), TargetInput: "", Effect: ReadOnly, Mode: Passive,
			Prereqs: []Prereq{{Kind: PrereqTarget, Detail: "accessible dependency manifests are required"}},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"osv-scanner", "--format", "json", "-r", in["path"]}, nil
			},
			Normalize: normalizeOSV,
		},
	}
}

type semgrepReport struct {
	Results []struct {
		CheckID string `json:"check_id"`
		Path    string `json:"path"`
		Start   struct {
			Line int `json:"line"`
		} `json:"start"`
		Extra struct {
			Severity string `json:"severity"`
			Message  string `json:"message"`
		} `json:"extra"`
	} `json:"results"`
}

func semgrepSeverity(s string) string {
	switch strings.ToUpper(s) {
	case "ERROR":
		return "high"
	case "WARNING":
		return "medium"
	default:
		return "low" // INFO
	}
}

func normalizeSemgrep(raw ExecResult, in map[string]string) ([]Finding, error) {
	out := strings.TrimSpace(raw.Output)
	if out == "" {
		return nil, nil
	}
	var rep semgrepReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		return []Finding{{Severity: "info", Status: StatusNotAssessable, Confidence: "needs-review",
			Title: "semgrep output was not parseable JSON", Evidence: []Evidence{{Kind: "command", Detail: "semgrep"}}}}, nil
	}
	if len(rep.Results) == 0 {
		return []Finding{{Severity: "info", Status: StatusClean, Confidence: "tool-asserted",
			Title: "semgrep found no matches", Evidence: []Evidence{{Kind: "command", Detail: "semgrep"}}}}, nil
	}
	var fs []Finding
	for _, r := range rep.Results {
		fs = append(fs, Finding{
			Severity: semgrepSeverity(r.Extra.Severity), Status: StatusFound, Confidence: "tool-asserted",
			Title:    "semgrep: " + r.CheckID,
			Detail:   fmt.Sprintf("%s:%d — %s", r.Path, r.Start.Line, firstLine(r.Extra.Message)),
			Evidence: []Evidence{{Kind: "output-excerpt", Detail: r.CheckID}},
		})
	}
	return fs, nil
}

type gitleaksFinding struct {
	Description string `json:"Description"`
	File        string `json:"File"`
	StartLine   int    `json:"StartLine"`
	RuleID      string `json:"RuleID"`
	// Secret and Match are intentionally NOT read: a value is never surfaced.
}

// normalizeGitleaks reports each secret by rule/file/line only — never the value.
func normalizeGitleaks(raw ExecResult, in map[string]string) ([]Finding, error) {
	out := strings.TrimSpace(raw.Output)
	if out == "" || out == "[]" {
		return []Finding{{Severity: "info", Status: StatusClean, Confidence: "tool-asserted",
			Title: "No secrets detected", Evidence: []Evidence{{Kind: "command", Detail: "gitleaks"}}}}, nil
	}
	var hits []gitleaksFinding
	if err := json.Unmarshal([]byte(out), &hits); err != nil {
		return []Finding{{Severity: "info", Status: StatusNotAssessable, Confidence: "needs-review",
			Title: "gitleaks output was not parseable JSON", Evidence: []Evidence{{Kind: "command", Detail: "gitleaks"}}}}, nil
	}
	var fs []Finding
	for _, h := range hits {
		rule := h.RuleID
		if rule == "" {
			rule = h.Description
		}
		fs = append(fs, Finding{
			Severity: "high", Status: StatusFound, Confidence: "tool-asserted",
			Title:    "Exposed secret: " + rule,
			Detail:   fmt.Sprintf("%s:%d (value redacted)", h.File, h.StartLine),
			Evidence: []Evidence{{Kind: "output-excerpt", Detail: rule + " @ " + h.File}},
		})
	}
	if len(fs) == 0 {
		return []Finding{{Severity: "info", Status: StatusClean, Confidence: "tool-asserted",
			Title: "No secrets detected", Evidence: []Evidence{{Kind: "command", Detail: "gitleaks"}}}}, nil
	}
	return fs, nil
}

type osvReport struct {
	Results []struct {
		Packages []struct {
			Package struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"package"`
			Vulnerabilities []struct {
				ID      string `json:"id"`
				Summary string `json:"summary"`
			} `json:"vulnerabilities"`
		} `json:"packages"`
	} `json:"results"`
}

func normalizeOSV(raw ExecResult, in map[string]string) ([]Finding, error) {
	out := strings.TrimSpace(raw.Output)
	// §14.13 fail-closed: osv-scanner exits 0 (scanned, no vulns) or 1 (vulns
	// found). Any other exit — notably 128 "no package sources found" when the
	// path holds no manifest osv recognises — means NOTHING was scanned, so it
	// must be not_assessable, never a false "no vulnerable dependencies". An
	// executor error is treated the same.
	if raw.Err != nil || (raw.ExitCode != 0 && raw.ExitCode != 1) {
		detail := "osv-scanner did not scan any dependency manifest"
		if raw.Err != nil {
			detail += ": " + firstLine(raw.Err.Error())
		} else {
			detail += fmt.Sprintf(" (exited %d — supply a recognised lockfile/manifest, e.g. requirements.txt, package-lock.json)", raw.ExitCode)
		}
		return []Finding{{Severity: "info", Status: StatusNotAssessable, Confidence: "needs-review",
			Title: "Dependency scan not assessable (no manifest scanned)", Detail: detail,
			Evidence: []Evidence{{Kind: "command", Detail: "osv-scanner"}}}}, nil
	}
	if out == "" {
		return []Finding{{Severity: "info", Status: StatusClean, Confidence: "tool-asserted",
			Title: "No vulnerable dependencies reported", Evidence: []Evidence{{Kind: "command", Detail: "osv-scanner"}}}}, nil
	}
	var rep osvReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		return []Finding{{Severity: "info", Status: StatusNotAssessable, Confidence: "needs-review",
			Title: "osv-scanner output was not parseable JSON", Evidence: []Evidence{{Kind: "command", Detail: "osv-scanner"}}}}, nil
	}
	var fs []Finding
	for _, res := range rep.Results {
		for _, p := range res.Packages {
			for _, v := range p.Vulnerabilities {
				fs = append(fs, Finding{
					Severity: "medium", Status: StatusFound, Confidence: "tool-asserted",
					Title:    fmt.Sprintf("Vulnerable dependency %s@%s: %s", p.Package.Name, p.Package.Version, v.ID),
					Detail:   firstLine(v.Summary),
					Evidence: []Evidence{{Kind: "output-excerpt", Detail: v.ID}},
				})
			}
		}
	}
	if len(fs) == 0 {
		return []Finding{{Severity: "info", Status: StatusClean, Confidence: "tool-asserted",
			Title: "No vulnerable dependencies reported", Evidence: []Evidence{{Kind: "command", Detail: "osv-scanner"}}}}, nil
	}
	return fs, nil
}
