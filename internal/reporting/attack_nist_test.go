package reporting

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestInferMappingsATTACKAndNIST(t *testing.T) {
	cases := []struct {
		name       string
		vuln       Vuln
		wantAttack string
		wantTactic string
		wantNIST   string
	}{
		{
			name:       "sqli → T1190 / SI-10",
			vuln:       Vuln{Title: "SQL Injection in login", Description: "error-based sql injection"},
			wantAttack: "T1190",
			wantTactic: "Initial Access",
			wantNIST:   "SI-10",
		},
		{
			name:       "xss → JavaScript execution",
			vuln:       Vuln{Title: "Reflected XSS", Description: "cross-site scripting"},
			wantAttack: "T1059.007",
			wantTactic: "Execution",
			wantNIST:   "SI-10",
		},
		{
			name:       "idor → access enforcement",
			vuln:       Vuln{Title: "IDOR on orders", Description: "insecure direct object reference"},
			wantAttack: "T1190",
			wantTactic: "Initial Access",
			wantNIST:   "AC-3",
		},
		{
			name:       "csrf → user execution / session authenticity",
			vuln:       Vuln{Title: "CSRF", Description: "cross-site request forgery"},
			wantAttack: "T1204",
			wantTactic: "Execution",
			wantNIST:   "SC-23",
		},
		{
			name:       "info disclosure → reconnaissance / error handling",
			vuln:       Vuln{Title: "Information Disclosure", Description: "sensitive data exposure"},
			wantAttack: "T1592",
			wantTactic: "Reconnaissance",
			wantNIST:   "SI-11",
		},
		{
			name:       "missing header → no ATT&CK, CM-6",
			vuln:       Vuln{Title: "Missing security header", Description: "content-security-policy not set"},
			wantAttack: "",
			wantTactic: "",
			wantNIST:   "CM-6",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := InferMappings(tc.vuln)
			if m.ATTACKID != tc.wantAttack {
				t.Errorf("ATTACKID = %q, want %q", m.ATTACKID, tc.wantAttack)
			}
			if m.ATTACKTactic != tc.wantTactic {
				t.Errorf("ATTACKTactic = %q, want %q", m.ATTACKTactic, tc.wantTactic)
			}
			if m.NISTID != tc.wantNIST {
				t.Errorf("NISTID = %q, want %q", m.NISTID, tc.wantNIST)
			}
			// When an ATT&CK id is present, its name must be too.
			if m.ATTACKID != "" && m.ATTACKName == "" {
				t.Errorf("ATTACKID %q has empty ATTACKName", m.ATTACKID)
			}
			if m.NISTID != "" && m.NISTName == "" {
				t.Errorf("NISTID %q has empty NISTName", m.NISTID)
			}
		})
	}
}

// Every vuln type that has an ATT&CK or NIST entry must carry a non-empty
// name and (for ATT&CK) a tactic — guards against half-filled table rows.
func TestATTACKAndNISTTablesWellFormed(t *testing.T) {
	for vt, e := range vulnTypeToATTACK {
		if e.ID == "" || e.Name == "" || e.Tactic == "" {
			t.Errorf("vulnTypeToATTACK[%q] incomplete: %+v", vt, e)
		}
	}
	for vt, e := range vulnTypeToNIST {
		if e.ID == "" || e.Name == "" {
			t.Errorf("vulnTypeToNIST[%q] incomplete: %+v", vt, e)
		}
	}
}

func TestExportCEF(t *testing.T) {
	scan := Scan{
		ID:     "scan-1",
		Target: "https://demo.test",
		Vulns: []Vuln{
			{
				ID:       "XALG-1",
				Title:    "SQL Injection",
				Severity: "Critical",
				Target:   "https://demo.test",
				Endpoint: "/login?id=1",
				Method:   "POST",
				CVSS:     9.8,
				Description: "sql injection",
				Verified: true,
			},
		},
	}
	out := ExportCEF(scan, "v4.6.0")
	if !strings.HasPrefix(out, "CEF:0|Xalgorix|Xalgorix AI Pentest|v4.6.0|CWE-89|SQL Injection|10|") {
		t.Fatalf("unexpected CEF header line:\n%s", out)
	}
	for _, want := range []string{
		"cs1=CWE-89", "cs2=A03", "cs3=T1190 Exploit Public-Facing Application",
		"cs4=SI-10 Information Input Validation", "cvss=9.8", "cs6=true",
		"dhost=https://demo.test",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("CEF output missing %q\ngot: %s", want, out)
		}
	}
}

func TestExportCEFEscaping(t *testing.T) {
	scan := Scan{
		Vulns: []Vuln{{
			ID:       "A|B",
			Title:    "Weird | title\nwith newline",
			Severity: "high",
			Endpoint: "/a=b",
		}},
	}
	out := ExportCEF(scan, "")
	if strings.Contains(out, "\n") {
		t.Errorf("CEF line must not contain a raw newline from the title: %q", out)
	}
	if !strings.Contains(out, `Weird \| title`) {
		t.Errorf("pipe in header not escaped: %s", out)
	}
	if !strings.Contains(out, `request=/a\=b`) {
		t.Errorf("equals in extension not escaped: %s", out)
	}
}

func TestExportJSON(t *testing.T) {
	scan := Scan{
		ID:     "scan-9",
		Name:   "Nightly",
		Target: "https://demo.test",
		Status: "completed",
		Vulns: []Vuln{
			{ID: "V1", Title: "SQL Injection", Severity: "Critical", Description: "sqli", Verified: true},
			{ID: "V2", Title: "Missing security header", Severity: "Low", Description: "hsts missing"},
		},
	}
	b, err := ExportJSON(scan)
	if err != nil {
		t.Fatalf("ExportJSON error: %v", err)
	}
	var doc ScanExport
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("export is not valid JSON: %v", err)
	}
	if doc.Schema != exportSchema {
		t.Errorf("schema = %q, want %q", doc.Schema, exportSchema)
	}
	if doc.FindingCount != 2 || len(doc.Findings) != 2 {
		t.Fatalf("finding count = %d / len %d, want 2", doc.FindingCount, len(doc.Findings))
	}
	if doc.Severities["critical"] != 1 || doc.Severities["low"] != 1 {
		t.Errorf("severity counts wrong: %+v", doc.Severities)
	}
	if doc.Findings[0].AttackID != "T1190" || doc.Findings[0].NISTControl != "SI-10" {
		t.Errorf("finding 0 mappings wrong: %+v", doc.Findings[0])
	}
	// Hardening-only finding: no ATT&CK, but a NIST control.
	if doc.Findings[1].AttackID != "" || doc.Findings[1].NISTControl != "CM-6" {
		t.Errorf("finding 1 mappings wrong: %+v", doc.Findings[1])
	}
}
