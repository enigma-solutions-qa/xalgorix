package reporting

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Mappings holds inferred security framework references for a single
// vulnerability — CWE id and name, OWASP Top 10 (2021) category id and
// name, PTES phase, the most representative MITRE ATT&CK (Enterprise)
// technique and tactic, and the primary NIST SP 800-53 Rev. 5 control.
// Empty strings indicate "unknown / no mapping".
//
// The ATT&CK and NIST associations are indicative: a web/API vulnerability
// class does not map one-to-one onto an adversary technique or a control,
// so each vuln type is tied to the single most defensible reference for
// reporting and SIEM/GRC correlation, not an exhaustive list.
type Mappings struct {
	CWEID        string // e.g. "CWE-79"
	CWEName      string // e.g. "Cross-site Scripting"
	OWASP        string // e.g. "A03"
	OWASPName    string // e.g. "Injection"
	PTES         string // e.g. "Exploitation"
	ATTACKID     string // e.g. "T1190"
	ATTACKName   string // e.g. "Exploit Public-Facing Application"
	ATTACKTactic string // e.g. "Initial Access"
	NISTID       string // e.g. "SI-10"
	NISTName     string // e.g. "Information Input Validation"
}

// cweEntry maps a vulnerability type to its CWE identifier and short name.
type cweEntry struct {
	ID   string
	Name string
}

// vulnTypeToCWE maps inferVulnType() output → CWE.
var vulnTypeToCWE = map[string]cweEntry{
	"xss":                {"CWE-79", "Cross-site Scripting"},
	"sqli":               {"CWE-89", "SQL Injection"},
	"ssrf":               {"CWE-918", "Server-Side Request Forgery"},
	"idor":               {"CWE-639", "Authorization Bypass Through User-Controlled Key"},
	"lfi":                {"CWE-22", "Path Traversal"},
	"rfi":                {"CWE-98", "Remote File Inclusion"},
	"rce":                {"CWE-78", "OS Command Injection"},
	"csrf":               {"CWE-352", "Cross-Site Request Forgery"},
	"xxe":                {"CWE-611", "XML External Entity"},
	"open_redirect":      {"CWE-601", "URL Redirection to Untrusted Site"},
	"auth_bypass":        {"CWE-287", "Improper Authentication"},
	"info_disclosure":    {"CWE-200", "Exposure of Sensitive Information"},
	"subdomain_takeover": {"CWE-284", "Improper Access Control"},
	"clickjacking":       {"CWE-1021", "Improper Restriction of Rendered UI Layers"},
	"cors":               {"CWE-942", "Permissive Cross-domain Policy"},
	"crlf":               {"CWE-93", "CRLF Injection"},
	"ssti":               {"CWE-1336", "Server-Side Template Injection"},
	"deserialization":    {"CWE-502", "Deserialization of Untrusted Data"},
	"missing_header":     {"CWE-693", "Protection Mechanism Failure"},
	"version_disclosure": {"CWE-200", "Exposure of Sensitive Information"},
	"file_upload":        {"CWE-434", "Unrestricted Upload of File with Dangerous Type"},
}

// cweIDToName provides O(1) reverse lookup from CWE ID → name for
// agent-provided CWE values that may not exist in vulnTypeToCWE.
var cweIDToName map[string]string

func init() {
	cweIDToName = make(map[string]string, len(vulnTypeToCWE))
	for _, entry := range vulnTypeToCWE {
		cweIDToName[entry.ID] = entry.Name
	}
}

// owaspEntry holds an OWASP Top 10 (2021) category.
type owaspEntry struct {
	ID   string
	Name string
}

// cweToOWASP maps CWE IDs to OWASP Top 10 2021 categories.
var cweToOWASP = map[string]owaspEntry{
	// A01:2021 – Broken Access Control
	"CWE-639":  {"A01", "Broken Access Control"},
	"CWE-284":  {"A01", "Broken Access Control"},
	"CWE-942":  {"A01", "Broken Access Control"},
	"CWE-601":  {"A01", "Broken Access Control"},
	"CWE-22":   {"A01", "Broken Access Control"},
	"CWE-1021": {"A01", "Broken Access Control"},

	// A02:2021 – Cryptographic Failures
	// (no direct CWE mappings from our vuln types yet)

	// A03:2021 – Injection
	"CWE-79":   {"A03", "Injection"},
	"CWE-89":   {"A03", "Injection"},
	"CWE-78":   {"A03", "Injection"},
	"CWE-93":   {"A03", "Injection"},
	"CWE-611":  {"A03", "Injection"},
	"CWE-1336": {"A03", "Injection"},
	"CWE-98":   {"A03", "Injection"},

	// A04:2021 – Insecure Design
	"CWE-434": {"A04", "Insecure Design"},

	// A05:2021 – Security Misconfiguration
	"CWE-693": {"A05", "Security Misconfiguration"},
	"CWE-200": {"A05", "Security Misconfiguration"},

	// A07:2021 – Identification and Authentication Failures
	"CWE-287": {"A07", "Identification and Authentication Failures"},
	"CWE-352": {"A07", "Identification and Authentication Failures"},

	// A08:2021 – Software and Data Integrity Failures
	"CWE-502": {"A08", "Software and Data Integrity Failures"},

	// A10:2021 – Server-Side Request Forgery
	"CWE-918": {"A10", "Server-Side Request Forgery"},
}

// owaspIDToName provides direct OWASP ID → name lookup for agent-provided
// OWASP values where no CWE is available to cross-reference.
var owaspIDToName = map[string]string{
	"A01": "Broken Access Control",
	"A02": "Cryptographic Failures",
	"A03": "Injection",
	"A04": "Insecure Design",
	"A05": "Security Misconfiguration",
	"A06": "Vulnerable and Outdated Components",
	"A07": "Identification and Authentication Failures",
	"A08": "Software and Data Integrity Failures",
	"A09": "Security Logging and Monitoring Failures",
	"A10": "Server-Side Request Forgery",
}

// vulnTypeToPTES maps vulnerability type → PTES testing phase.
var vulnTypeToPTES = map[string]string{
	"xss":                "Vulnerability Analysis",
	"sqli":               "Exploitation",
	"ssrf":               "Exploitation",
	"idor":               "Exploitation",
	"lfi":                "Exploitation",
	"rfi":                "Exploitation",
	"rce":                "Exploitation",
	"csrf":               "Vulnerability Analysis",
	"xxe":                "Exploitation",
	"open_redirect":      "Vulnerability Analysis",
	"auth_bypass":        "Exploitation",
	"info_disclosure":    "Intelligence Gathering",
	"subdomain_takeover": "Intelligence Gathering",
	"clickjacking":       "Vulnerability Analysis",
	"cors":               "Vulnerability Analysis",
	"crlf":               "Vulnerability Analysis",
	"ssti":               "Exploitation",
	"deserialization":    "Exploitation",
	"missing_header":     "Vulnerability Analysis",
	"version_disclosure": "Intelligence Gathering",
	"file_upload":        "Exploitation",
}

// attackEntry holds a MITRE ATT&CK (Enterprise) technique reference.
type attackEntry struct {
	ID     string // technique id, e.g. "T1190" or sub-technique "T1059.007"
	Name   string // technique name
	Tactic string // the governing tactic, e.g. "Initial Access"
}

// vulnTypeToATTACK maps a vulnerability type → its most representative
// MITRE ATT&CK Enterprise technique. Externally exploitable web/API flaws
// land under T1190 (Exploit Public-Facing Application, Initial Access);
// classes that abuse an authenticated victim's browser land under user
// execution; information leaks land under reconnaissance. Types with no
// clean technique (pure hardening gaps) are intentionally absent.
var vulnTypeToATTACK = map[string]attackEntry{
	"sqli":            {"T1190", "Exploit Public-Facing Application", "Initial Access"},
	"rce":             {"T1190", "Exploit Public-Facing Application", "Initial Access"},
	"ssrf":            {"T1190", "Exploit Public-Facing Application", "Initial Access"},
	"lfi":             {"T1190", "Exploit Public-Facing Application", "Initial Access"},
	"rfi":             {"T1190", "Exploit Public-Facing Application", "Initial Access"},
	"xxe":             {"T1190", "Exploit Public-Facing Application", "Initial Access"},
	"ssti":            {"T1190", "Exploit Public-Facing Application", "Initial Access"},
	"deserialization": {"T1190", "Exploit Public-Facing Application", "Initial Access"},
	"file_upload":     {"T1190", "Exploit Public-Facing Application", "Initial Access"},
	"idor":            {"T1190", "Exploit Public-Facing Application", "Initial Access"},
	"auth_bypass":     {"T1190", "Exploit Public-Facing Application", "Initial Access"},
	"cors":            {"T1190", "Exploit Public-Facing Application", "Initial Access"},
	"crlf":            {"T1190", "Exploit Public-Facing Application", "Initial Access"},
	"xss":             {"T1059.007", "Command and Scripting Interpreter: JavaScript", "Execution"},
	"csrf":            {"T1204", "User Execution", "Execution"},
	"clickjacking":    {"T1204", "User Execution", "Execution"},
	"open_redirect":   {"T1204", "User Execution", "Execution"},
	"info_disclosure":    {"T1592", "Gather Victim Host Information", "Reconnaissance"},
	"version_disclosure": {"T1592", "Gather Victim Host Information", "Reconnaissance"},
	"subdomain_takeover": {"T1584.001", "Compromise Infrastructure: Domains", "Resource Development"},
	// missing_header has no representative ATT&CK technique (hardening gap).
}

// nistEntry holds a NIST SP 800-53 Rev. 5 control reference.
type nistEntry struct {
	ID   string // control id, e.g. "SI-10"
	Name string // control name
}

// vulnTypeToNIST maps a vulnerability type → the primary NIST SP 800-53
// Rev. 5 control whose failure the finding represents. Input-handling
// flaws map to SI-10; access-control flaws to AC-3; session/CSRF to
// SC-23; configuration/hardening gaps to CM-6; error/leakage to SI-11.
var vulnTypeToNIST = map[string]nistEntry{
	"sqli":            {"SI-10", "Information Input Validation"},
	"rce":             {"SI-10", "Information Input Validation"},
	"ssrf":            {"SI-10", "Information Input Validation"},
	"lfi":             {"SI-10", "Information Input Validation"},
	"rfi":             {"SI-10", "Information Input Validation"},
	"xxe":             {"SI-10", "Information Input Validation"},
	"ssti":            {"SI-10", "Information Input Validation"},
	"deserialization": {"SI-10", "Information Input Validation"},
	"file_upload":     {"SI-10", "Information Input Validation"},
	"xss":             {"SI-10", "Information Input Validation"},
	"crlf":            {"SI-10", "Information Input Validation"},
	"open_redirect":   {"SI-10", "Information Input Validation"},
	"idor":            {"AC-3", "Access Enforcement"},
	"auth_bypass":     {"AC-3", "Access Enforcement"},
	"cors":            {"AC-4", "Information Flow Enforcement"},
	"csrf":            {"SC-23", "Session Authenticity"},
	"clickjacking":    {"SC-18", "Mobile Code"},
	"missing_header":  {"CM-6", "Configuration Settings"},
	"version_disclosure": {"CM-6", "Configuration Settings"},
	"info_disclosure":    {"SI-11", "Error Handling"},
	"subdomain_takeover": {"CM-8", "System Component Inventory"},
}

// vulnTypeKeywords mirrors the legacy report-pipeline classifier so the
// reporting package can infer mappings from a free-form title and
// description without reaching back into the web layer.
var vulnTypeKeywords = []struct {
	typeName string
	keywords []string
}{
	{"rce", []string{"remote code execution", "rce", "command injection", "os command", "code execution"}},
	{"sqli", []string{"sql injection", "sqli", "sql inject", "blind sql", "union select", "error-based sql"}},
	{"xss", []string{"xss", "cross-site scripting", "cross site scripting", "reflected xss", "stored xss", "dom xss", "script injection"}},
	{"ssrf", []string{"ssrf", "server-side request forgery", "server side request forgery"}},
	{"idor", []string{"idor", "insecure direct object", "broken access control", "unauthorized access"}},
	{"lfi", []string{"local file inclusion", "lfi", "file inclusion", "path traversal", "directory traversal"}},
	{"rfi", []string{"remote file inclusion", "rfi"}},
	{"file_upload", []string{"file upload", "unrestricted upload", "webshell upload", "malicious file upload", "arbitrary file upload"}},
	{"csrf", []string{"csrf", "cross-site request forgery", "cross site request forgery"}},
	{"xxe", []string{"xxe", "xml external entity"}},
	{"open_redirect", []string{"open redirect", "url redirect", "unvalidated redirect"}},
	{"auth_bypass", []string{"authentication bypass", "auth bypass", "login bypass"}},
	{"ssti", []string{"ssti", "server-side template injection", "template injection"}},
	{"deserialization", []string{"deserialization", "insecure deserialization", "object injection"}},
	{"subdomain_takeover", []string{"subdomain takeover", "dangling dns", "unclaimed subdomain"}},
	{"clickjacking", []string{"clickjacking", "ui redressing"}},
	{"cors", []string{"cors", "cross-origin resource sharing"}},
	{"crlf", []string{"crlf injection", "http response splitting"}},
	{"info_disclosure", []string{"information disclosure", "info disclosure", "sensitive data exposure", "data leak", "credential leak", "password leak", "exposed secret", "token leak"}},
	{"missing_header", []string{"missing header", "security header", "x-frame-options", "content-security-policy", "hsts"}},
	{"version_disclosure", []string{"version disclosure", "server header", "x-powered-by", "technology disclosure"}},
}

// inferVulnType extracts a vulnerability class from title and description.
func inferVulnType(title, description string) string {
	lower := strings.ToLower(title + " " + description)
	for _, vt := range vulnTypeKeywords {
		for _, kw := range vt.keywords {
			if strings.Contains(lower, kw) {
				return vt.typeName
			}
		}
	}
	return ""
}

// owaspIDRe matches an OWASP Top 10 category ID and, if one follows, the
// year of the edition it belongs to: "A03", "A03:2021", "A3-2017".
var owaspIDRe = regexp.MustCompile(`(?i)\bA0?(10|[1-9])\b(?:\W{0,3}(20\d\d)\b)?`)

// OWASPCategoryID returns the OWASP Top 10 (2021) category ID, such as "A03",
// for an agent-provided category like "A03:2021 - Injection". Other editions
// number the categories differently, so an ID from one of them only counts
// when the category name is also given. Returns "" if value names no 2021
// category.
func OWASPCategoryID(value string) string {
	id, year := "", ""
	if m := owaspIDRe.FindStringSubmatch(value); m != nil {
		n, _ := strconv.Atoi(m[1])
		id, year = fmt.Sprintf("A%02d", n), m[2]
	}
	if id != "" && year == "2021" {
		return id
	}
	lower := strings.ToLower(value)
	for _, cat := range OWASPCategories {
		if strings.Contains(lower, strings.ToLower(owaspIDToName[cat.ID])) {
			return cat.ID
		}
	}
	if year == "" {
		return id
	}
	return ""
}

// InferMappings derives CWE, OWASP, and PTES mappings for a vulnerability.
// If the Vuln already has CWE/OWASP populated (agent-provided), those
// values take priority. Otherwise, keyword-based inference is used.
func InferMappings(v Vuln) Mappings {
	var m Mappings

	// If agent already provided CWE, use it with O(1) name lookup
	if v.CWE != "" {
		m.CWEID = v.CWE
		m.CWEName = cweIDToName[v.CWE] // empty string if unknown — fine
	}

	// If agent already provided OWASP, use its category
	if id := OWASPCategoryID(v.OWASP); id != "" {
		m.OWASP = id
		m.OWASPName = owaspIDToName[id]
	}

	// Infer from keywords if not already set
	vulnType := inferVulnType(v.Title, v.Description)
	if vulnType != "" {
		if m.CWEID == "" {
			if cwe, ok := vulnTypeToCWE[vulnType]; ok {
				m.CWEID = cwe.ID
				m.CWEName = cwe.Name
			}
		}
		if m.OWASP == "" && m.CWEID != "" {
			if owasp, ok := cweToOWASP[m.CWEID]; ok {
				m.OWASP = owasp.ID
				m.OWASPName = owasp.Name
			}
		}
		if ptes, ok := vulnTypeToPTES[vulnType]; ok {
			m.PTES = ptes
		}
		if atk, ok := vulnTypeToATTACK[vulnType]; ok {
			m.ATTACKID = atk.ID
			m.ATTACKName = atk.Name
			m.ATTACKTactic = atk.Tactic
		}
		if nist, ok := vulnTypeToNIST[vulnType]; ok {
			m.NISTID = nist.ID
			m.NISTName = nist.Name
		}
	}

	// If we have a CWE but no OWASP yet, try CWE→OWASP cross-reference
	if m.OWASP == "" && m.CWEID != "" {
		if owasp, ok := cweToOWASP[m.CWEID]; ok {
			m.OWASP = owasp.ID
			m.OWASPName = owasp.Name
		}
	}

	// Not a 2021 category and nothing to infer one from: show it as given
	if m.OWASP == "" {
		m.OWASP = strings.TrimSpace(v.OWASP)
	}

	return m
}
