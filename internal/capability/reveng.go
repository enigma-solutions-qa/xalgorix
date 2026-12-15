package capability

import (
	"regexp"
	"strings"
)

// reveng.go implements Category L (Reverse Engineering & Binary Analysis). All
// three capabilities are read-only/passive static analysis of a SUPPLIED binary
// artifact (no live target, like the document discipline). Dynamic analysis in a
// sandbox is a separate, authorised step left to the operator. A suspicious
// capability or IOC is a finding; a high-signal malware capability offers an
// exploitation/triage pivot.

func binPathInput(desc string) []Input {
	return []Input{{Name: "path", Description: desc, Required: true, Validate: validFilePath}}
}

func binPathPrereq() []Prereq {
	return []Prereq{{Kind: PrereqTarget, Detail: "a supplied binary artifact is required"}}
}

// RevengCapabilities returns the Category L capabilities.
func RevengCapabilities() []*Capability {
	return []*Capability{
		{
			ID: "reveng.binary_triage", ToolName: "re_triage", Discipline: "reveng", Category: "L",
			Title:       "Binary identification & triage",
			Description: "Identify a binary's format, architecture and protections (rabin2 -I). Read-only, static.",
			Inputs:      binPathInput("Path to the binary/firmware artifact"), TargetInput: "", Effect: ReadOnly, Mode: Passive,
			Prereqs: binPathPrereq(),
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"rabin2", "-I", in["path"]}, nil
			},
			Normalize: normalizeTriage,
		},
		{
			ID: "reveng.capability_analysis", ToolName: "re_capa", Discipline: "reveng", Category: "L",
			Title:       "Program capability analysis",
			Description: "Identify program capabilities and ATT&CK behaviours (capa). Read-only, static; suspicious behaviours are flagged.",
			Inputs:      binPathInput("Path to the executable to analyse"), TargetInput: "", Effect: ReadOnly, Mode: Passive,
			Prereqs: binPathPrereq(),
			Adapter: func(in map[string]string) ([]string, error) {
				// capa 10.x ships NO embedded rules; point -r at the rule set the
				// image installs at /opt/capa-rules. If it is absent capa exits
				// non-zero and normalizeCapa reports not_assessable (never a false clean).
				return []string{"capa", "-r", "/opt/capa-rules", in["path"]}, nil
			},
			Normalize: normalizeCapa,
		},
		{
			ID: "reveng.string_intel", ToolName: "re_strings", Discipline: "reveng", Category: "L",
			Title:       "String & IOC extraction",
			Description: "Extract (de-obfuscated) strings and surface IOCs — URLs, IPs, suspicious APIs (floss). Read-only, static.",
			Inputs:      binPathInput("Path to the binary to extract strings from"), TargetInput: "", Effect: ReadOnly, Mode: Passive,
			Prereqs: binPathPrereq(),
			Adapter: func(in map[string]string) ([]string, error) {
				// `-q` (quiet) keeps floss's progress chatter off stdout; no
				// `--no static` — embedded IOCs (URLs/IPs/API names) live in the
				// STATIC strings normalizeStringIntel scans, so all string types
				// are emitted (static + stack + tight + decoded). The earlier
				// `--no-static` was both an invalid flag (floss wants `--no static`)
				// and counterproductive, so floss errored and the cap read empty
				// output as "clean" — a false negative.
				return []string{"floss", "-q", in["path"]}, nil
			},
			Normalize: normalizeStringIntel,
		},
	}
}

// normalizeTriage parses rabin2 -I "key value" lines: identification + missing
// protections.
func normalizeTriage(raw ExecResult, in map[string]string) ([]Finding, error) {
	info := map[string]string{}
	for _, line := range strings.Split(raw.Output, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		info[strings.ToLower(f[0])] = strings.ToLower(f[1])
	}
	if len(info) == 0 {
		return []Finding{{Severity: "info", Status: StatusNotAssessable, Confidence: "needs-review",
			Title: "rabin2 produced no binary info", Evidence: []Evidence{{Kind: "command", Detail: "rabin2 -I"}}}}, nil
	}
	fs := []Finding{{Severity: "info", Status: StatusFound, Confidence: "tool-asserted",
		Title:    "Binary identified",
		Detail:   "arch=" + info["arch"] + " bits=" + info["bits"] + " lang=" + info["lang"] + " class=" + info["class"],
		Evidence: []Evidence{{Kind: "command", Detail: "rabin2 -I"}}}}
	if info["nx"] == "false" {
		fs = append(fs, Finding{Severity: "medium", Status: StatusFound, Confidence: "tool-asserted",
			Title: "NX disabled (executable stack/heap)", Evidence: []Evidence{{Kind: "command", Detail: "rabin2 -I"}}})
	}
	if info["canary"] == "false" {
		fs = append(fs, Finding{Severity: "low", Status: StatusFound, Confidence: "tool-asserted",
			Title: "No stack canary", Evidence: []Evidence{{Kind: "command", Detail: "rabin2 -I"}}})
	}
	if info["pic"] == "false" {
		fs = append(fs, Finding{Severity: "low", Status: StatusFound, Confidence: "tool-asserted",
			Title: "No PIC/PIE (fixed load address)", Evidence: []Evidence{{Kind: "command", Detail: "rabin2 -I"}}})
	}
	return fs, nil
}

// capaRisk maps a suspicious capability token to a severity (highest wins).
var capaHigh = []string{"inject", "command and control", "c2", "ransom", "encrypt file", "steal credential", "keylog"}
var capaMed = []string{"persistence", "anti-analysis", "anti-debug", "screenshot", "capture", "disable", "obfuscat"}

var capaFailRe = regexp.MustCompile(`(?i)error\s+capa:|rules not found|no rules|cannot (find|load)|embedded rules not found`)

func normalizeCapa(raw ExecResult, in map[string]string) ([]Finding, error) {
	// capa fails (non-zero) when it has no rule set ("default embedded rules not
	// found! provide your own rule set via -r"). That must be not_assessable, never
	// "no suspicious capabilities" (§14.13c false-negative).
	if raw.Err != nil || raw.ExitCode != 0 || capaFailRe.MatchString(raw.Stderr) {
		reason := firstLine(raw.Stderr)
		if reason == "" {
			reason = "capa did not complete (non-zero exit)"
		}
		if len(reason) > 160 {
			reason = reason[:160] + "..."
		}
		return []Finding{{Severity: "info", Status: StatusNotAssessable, Confidence: "needs-review",
			Title:    "Capability analysis not assessable (capa did not complete)",
			Detail:   reason,
			Evidence: []Evidence{{Kind: "command", Detail: "capa"}}}}, nil
	}
	low := strings.ToLower(raw.Output)
	var fs []Finding
	seen := map[string]bool{}
	emit := func(tokens []string, sev string) {
		for _, tok := range tokens {
			if strings.Contains(low, tok) && !seen[tok] {
				seen[tok] = true
				fs = append(fs, Finding{Severity: sev, Status: StatusFound, Confidence: "tool-asserted",
					Title:    "Suspicious capability: " + tok,
					Evidence: []Evidence{{Kind: "command", Detail: "capa"}}})
			}
		}
	}
	emit(capaHigh, "high")
	emit(capaMed, "medium")
	for i := range fs {
		if fs[i].Severity == "high" {
			fs[i].Pivots = exploitationPivot("high-signal malware capability (" + fs[i].Title + ") — deeper triage/weaponisation is a separate step (offer only)")
		}
	}
	if len(fs) == 0 {
		return []Finding{{Severity: "info", Status: StatusClean, Confidence: "tool-asserted",
			Title: "No suspicious capabilities identified", Evidence: []Evidence{{Kind: "command", Detail: "capa"}}}}, nil
	}
	return fs, nil
}

var iocURLRe = regexp.MustCompile(`https?://[^\s"'<>]+`)
var iocIPRe = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
var suspAPIRe = regexp.MustCompile(`(?i)\b(VirtualAlloc|WriteProcessMemory|CreateRemoteThread|LoadLibrary|GetProcAddress|WinExec|URLDownloadToFile|RegSetValue|CreateService)\b`)

func normalizeStringIntel(raw ExecResult, in map[string]string) ([]Finding, error) {
	var fs []Finding
	seen := map[string]bool{}
	add := func(title, sev, detail string) {
		key := title + "|" + detail
		if seen[key] {
			return
		}
		seen[key] = true
		fs = append(fs, Finding{Severity: sev, Status: StatusFound, Confidence: "tool-asserted",
			Title: title, Detail: detail, Evidence: []Evidence{{Kind: "output-excerpt", Detail: detail}}})
	}
	for _, u := range iocURLRe.FindAllString(raw.Output, -1) {
		add("Embedded URL (possible C2/download)", "medium", u)
	}
	for _, ip := range iocIPRe.FindAllString(raw.Output, -1) {
		add("Embedded IP address", "low", ip)
	}
	for _, api := range suspAPIRe.FindAllString(raw.Output, -1) {
		add("Suspicious API reference", "medium", api)
	}
	if len(fs) == 0 {
		return []Finding{{Severity: "info", Status: StatusClean, Confidence: "tool-asserted",
			Title: "No notable strings/IOCs extracted", Evidence: []Evidence{{Kind: "command", Detail: "floss"}}}}, nil
	}
	return fs, nil
}
