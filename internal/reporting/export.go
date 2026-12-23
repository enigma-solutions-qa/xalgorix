package reporting

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// Machine-readable exports of a completed scan for ingestion by SIEM,
// GRC, and ticketing systems. Two formats are provided:
//
//   - CEF (ArcSight Common Event Format), one event per finding, suitable
//     for syslog forwarding to a SIEM — the same integration shape Core
//     Impact exposes as "Export results into Syslog (CEF formatted)".
//   - JSON, a structured document carrying scan metadata and every finding
//     with its full framework mappings (CWE, OWASP, PTES, MITRE ATT&CK,
//     NIST 800-53), suitable for Splunk HEC, ServiceNow, or a custom
//     ticketing webhook.
//
// Both reuse InferMappings, so SIEM/GRC correlation sees exactly the
// framework references that appear in the PDF report.

const (
	// cefVersion is the CEF specification version this exporter emits.
	cefVersion = "0"
	cefVendor  = "Xalgorix"
	cefProduct = "Xalgorix AI Pentest"
)

// severityToCEF maps a finding severity string to the CEF 0–10 integer
// severity scale. Unknown/empty severities map to 0.
func severityToCEF(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 10
	case "high":
		return 8
	case "medium", "moderate":
		return 5
	case "low":
		return 3
	case "info", "informational":
		return 1
	default:
		return 0
	}
}

// cefEscapeHeader escapes a CEF header field (pipe and backslash).
func cefEscapeHeader(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `|`, `\|`)
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return s
}

// cefEscapeExt escapes a CEF extension value (equals, backslash, newlines).
func cefEscapeExt(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `=`, `\=`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, "\r", `\r`)
	return s
}

// cefExt appends a key=value pair to the builder when the value is
// non-empty, escaping the value and separating pairs with a space.
func cefExt(b *strings.Builder, key, val string) {
	if val == "" {
		return
	}
	if b.Len() > 0 {
		b.WriteByte(' ')
	}
	b.WriteString(key)
	b.WriteByte('=')
	b.WriteString(cefEscapeExt(val))
}

// ExportCEF renders every finding in the scan as one CEF event line,
// joined by newlines. productVersion is stamped into the CEF header
// (pass the running Xalgorix version, or "" to omit). The result is ready
// to forward to a syslog collector; callers that need an RFC-3164 syslog
// prefix can prepend one per line.
func ExportCEF(scan Scan, productVersion string) string {
	version := productVersion
	if version == "" {
		version = "unknown"
	}
	lines := make([]string, 0, len(scan.Vulns))
	for _, v := range scan.Vulns {
		m := InferMappings(v)

		// Signature id: prefer CWE, then the finding id, then a constant.
		sig := m.CWEID
		if sig == "" {
			sig = v.CWE
		}
		if sig == "" {
			sig = v.ID
		}
		if sig == "" {
			sig = "XALG-FINDING"
		}

		name := v.Title
		if name == "" {
			name = "Unnamed finding"
		}

		header := fmt.Sprintf("CEF:%s|%s|%s|%s|%s|%s|%d|",
			cefVersion,
			cefEscapeHeader(cefVendor),
			cefEscapeHeader(cefProduct),
			cefEscapeHeader(version),
			cefEscapeHeader(sig),
			cefEscapeHeader(name),
			severityToCEF(v.Severity),
		)

		var ext strings.Builder
		cefExt(&ext, "externalId", v.ID)
		cefExt(&ext, "dhost", v.Target)
		cefExt(&ext, "request", v.Endpoint)
		cefExt(&ext, "requestMethod", v.Method)
		if v.CVSS > 0 {
			cefExt(&ext, "cvss", strconv.FormatFloat(v.CVSS, 'f', 1, 64))
		}
		cefExt(&ext, "cs1", m.CWEID)
		cefExt(&ext, "cs1Label", "CWE")
		cefExt(&ext, "cs2", m.OWASP)
		cefExt(&ext, "cs2Label", "OWASP")
		if m.ATTACKID != "" {
			cefExt(&ext, "cs3", m.ATTACKID+" "+m.ATTACKName)
			cefExt(&ext, "cs3Label", "MitreAttack")
		}
		if m.NISTID != "" {
			cefExt(&ext, "cs4", m.NISTID+" "+m.NISTName)
			cefExt(&ext, "cs4Label", "NIST80053")
		}
		cefExt(&ext, "cve", v.CVE)
		cefExt(&ext, "cs5", m.PTES)
		cefExt(&ext, "cs5Label", "PTESPhase")
		cefExt(&ext, "cs6", boolStr(v.Verified))
		cefExt(&ext, "cs6Label", "ExploitVerified")

		lines = append(lines, header+ext.String())
	}
	return strings.Join(lines, "\n")
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// FindingExport is the per-finding JSON projection, enriched with inferred
// framework mappings.
type FindingExport struct {
	ID             string  `json:"id"`
	Title          string  `json:"title"`
	Severity       string  `json:"severity"`
	Target         string  `json:"target,omitempty"`
	Endpoint       string  `json:"endpoint,omitempty"`
	Method         string  `json:"method,omitempty"`
	CVSS           float64 `json:"cvss,omitempty"`
	CVSSVector     string  `json:"cvss_vector,omitempty"`
	CVE            string  `json:"cve,omitempty"`
	CWE            string  `json:"cwe,omitempty"`
	CWEName        string  `json:"cwe_name,omitempty"`
	OWASP          string  `json:"owasp,omitempty"`
	OWASPName      string  `json:"owasp_name,omitempty"`
	PTES           string  `json:"ptes_phase,omitempty"`
	AttackID       string  `json:"mitre_attack_id,omitempty"`
	AttackName     string  `json:"mitre_attack_name,omitempty"`
	AttackTactic   string  `json:"mitre_attack_tactic,omitempty"`
	NISTControl    string  `json:"nist_80053_control,omitempty"`
	NISTControlName string `json:"nist_80053_control_name,omitempty"`
	Verified       bool    `json:"exploit_verified"`
	Description    string  `json:"description,omitempty"`
	Remediation    string  `json:"remediation,omitempty"`
}

// ScanExport is the top-level JSON export document.
type ScanExport struct {
	Schema      string          `json:"schema"`
	Tool        string          `json:"tool"`
	ScanID      string          `json:"scan_id"`
	ScanName    string          `json:"scan_name,omitempty"`
	Target      string          `json:"target,omitempty"`
	Company     string          `json:"company,omitempty"`
	StartedAt   string          `json:"started_at,omitempty"`
	FinishedAt  string          `json:"finished_at,omitempty"`
	Status      string          `json:"status,omitempty"`
	FindingCount int            `json:"finding_count"`
	Severities  map[string]int  `json:"severity_counts"`
	Findings    []FindingExport `json:"findings"`
}

// exportSchema identifies the JSON export format version so downstream
// consumers can gate on it.
const exportSchema = "xalgorix.scan-export.v1"

// ExportJSON renders the scan and all its findings (with inferred CWE,
// OWASP, PTES, MITRE ATT&CK, and NIST 800-53 mappings) as an indented
// JSON document for SIEM/GRC/ticketing ingestion.
func ExportJSON(scan Scan) ([]byte, error) {
	counts := map[string]int{}
	findings := make([]FindingExport, 0, len(scan.Vulns))
	for _, v := range scan.Vulns {
		m := InferMappings(v)
		sev := strings.ToLower(strings.TrimSpace(v.Severity))
		if sev == "" {
			sev = "unknown"
		}
		counts[sev]++
		findings = append(findings, FindingExport{
			ID:              v.ID,
			Title:           v.Title,
			Severity:        sev,
			Target:          v.Target,
			Endpoint:        v.Endpoint,
			Method:          v.Method,
			CVSS:            v.CVSS,
			CVSSVector:      v.CVSSVector,
			CVE:             v.CVE,
			CWE:             m.CWEID,
			CWEName:         m.CWEName,
			OWASP:           m.OWASP,
			OWASPName:       m.OWASPName,
			PTES:            m.PTES,
			AttackID:        m.ATTACKID,
			AttackName:      m.ATTACKName,
			AttackTactic:    m.ATTACKTactic,
			NISTControl:     m.NISTID,
			NISTControlName: m.NISTName,
			Verified:        v.Verified,
			Description:     v.Description,
			Remediation:     v.Remediation,
		})
	}
	doc := ScanExport{
		Schema:       exportSchema,
		Tool:         cefProduct,
		ScanID:       scan.ID,
		ScanName:     scan.Name,
		Target:       scan.Target,
		Company:      scan.CompanyName,
		StartedAt:    scan.StartedAt,
		FinishedAt:   scan.FinishedAt,
		Status:       scan.Status,
		FindingCount: len(findings),
		Severities:   counts,
		Findings:     findings,
	}
	return json.MarshalIndent(doc, "", "  ")
}
