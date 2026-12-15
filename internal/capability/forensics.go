package capability

import (
	"regexp"
	"strings"
)

// forensics.go implements Category K (Digital Forensics & Incident Response).
// Every capability is read-only and NON-destructive: it works on supplied
// images/artifacts and never modifies the original (no extraction, no writes).
// The hash capability serves the "record hashes" evidence-integrity mandate.
// All map to the analyze engagement; certainty is never overstated — an
// unparseable tool result is not_assessable, not a conclusion.

// ForensicsCapabilities returns the Category K capabilities.
func ForensicsCapabilities() []*Capability {
	return []*Capability{
		{
			ID: "forensics.hash_integrity", ToolName: "dfir_hash", Discipline: "forensics", Category: "K",
			Title:       "Evidence hash / integrity record",
			Description: "Record a cryptographic hash of a supplied evidence file (sha256sum). Read-only, non-destructive.",
			Inputs:      binPathInput("Path to the evidence file/image"), TargetInput: "", Effect: ReadOnly, Mode: Passive,
			Prereqs: []Prereq{{Kind: PrereqTarget, Detail: "a supplied evidence file/image is required"}},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"sha256sum", in["path"]}, nil
			},
			Normalize: normalizeHash,
		},
		{
			ID: "forensics.yara_scan", ToolName: "dfir_yara", Discipline: "forensics", Category: "K",
			Title:       "YARA signature scan",
			Description: "Scan a supplied artifact/image against YARA rules (yara). Read-only; matches name the detected family/rule.",
			Inputs: []Input{
				{Name: "rules", Description: "Path to the YARA rules file", Required: true, Validate: validFilePath},
				{Name: "path", Description: "Path to the artifact/image to scan", Required: true, Validate: validFilePath},
			},
			TargetInput: "", Effect: ReadOnly, Mode: Passive,
			Prereqs: []Prereq{{Kind: PrereqTarget, Detail: "YARA rules and a supplied artifact are required"}},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"yara", "-r", in["rules"], in["path"]}, nil
			},
			Normalize: normalizeYara,
		},
		{
			ID: "forensics.file_carve", ToolName: "dfir_carve", Discipline: "forensics", Category: "K",
			Title:       "Embedded-content signature scan",
			Description: "Identify embedded files/firmware signatures in an image (binwalk, signature-scan only — no extraction). Read-only, non-destructive.",
			Inputs:      binPathInput("Path to the image/firmware to scan"), TargetInput: "", Effect: ReadOnly, Mode: Passive,
			Prereqs: []Prereq{{Kind: PrereqTarget, Detail: "a supplied image/firmware is required"}},
			Adapter: func(in map[string]string) ([]string, error) {
				// signature scan ONLY — never -e/--extract (that would write files).
				return []string{"binwalk", in["path"]}, nil
			},
			Normalize: normalizeCarve,
		},
	}
}

var sha256Re = regexp.MustCompile(`\b[0-9a-fA-F]{64}\b`)

// normalizeHash records the evidence hash as an integrity finding.
func normalizeHash(raw ExecResult, in map[string]string) ([]Finding, error) {
	m := sha256Re.FindString(raw.Output)
	if m == "" {
		return []Finding{{Severity: "info", Status: StatusNotAssessable, Confidence: "needs-review",
			Title: "no hash produced for the evidence file", Evidence: []Evidence{{Kind: "command", Detail: "sha256sum"}}}}, nil
	}
	return []Finding{{Severity: "info", Status: StatusFound, Confidence: "validated",
		Title:    "Evidence integrity hash recorded",
		Detail:   "sha256=" + m,
		Evidence: []Evidence{{Kind: "artifact", Detail: "sha256=" + m}}}}, nil
}

// normalizeYara reports each rule match as a finding (the rule names the family).
func normalizeYara(raw ExecResult, in map[string]string) ([]Finding, error) {
	var fs []Finding
	for _, line := range strings.Split(raw.Output, "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		// yara prints: "<rule_name> <matched_path>"
		if len(f) < 2 {
			continue
		}
		rule := f[0]
		if !regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`).MatchString(rule) {
			continue
		}
		fs = append(fs, Finding{Severity: "medium", Status: StatusFound, Confidence: "tool-asserted",
			Title:    "YARA match: " + rule,
			Detail:   strings.TrimSpace(line),
			Evidence: []Evidence{{Kind: "output-excerpt", Detail: strings.TrimSpace(line)}}})
	}
	if len(fs) == 0 {
		return []Finding{{Severity: "info", Status: StatusClean, Confidence: "tool-asserted",
			Title: "No YARA matches", Evidence: []Evidence{{Kind: "command", Detail: "yara"}}}}, nil
	}
	return fs, nil
}

// carveSensitive bumps the severity of a signature to medium; everything else
// binwalk reports is still surfaced (info/low). The earlier allowlist-only approach
// DROPPED any signature not in it (e.g. "Zip archive data") → false "clean".
var carveSensitive = []string{"private key", "rsa", "certificate", "password", "boot", "squashfs", "filesystem"}

var carveOffsetRe = regexp.MustCompile(`^\d`)

func normalizeCarve(raw ExecResult, in map[string]string) ([]Finding, error) {
	var fs []Finding
	seen := map[string]bool{}
	for _, line := range strings.Split(raw.Output, "\n") {
		l := strings.TrimSpace(line)
		// binwalk signature lines start with a decimal offset ("<dec> <hex> <desc>").
		if l == "" || !carveOffsetRe.MatchString(l) || seen[l] {
			continue
		}
		seen[l] = true
		desc := l
		if cols := strings.Fields(l); len(cols) >= 3 {
			desc = strings.Join(cols[2:], " ")
		}
		low := strings.ToLower(desc)
		sev := "low"
		for _, tok := range carveSensitive {
			if strings.Contains(low, tok) {
				sev = "medium"
				break
			}
		}
		title := desc
		if len(title) > 60 {
			title = title[:60] + "..."
		}
		// Surface EVERY distinct signature binwalk found, not just an allowlist.
		fs = append(fs, Finding{Severity: sev, Status: StatusFound, Confidence: "tool-asserted",
			Title:    "Embedded signature: " + title,
			Detail:   l,
			Evidence: []Evidence{{Kind: "output-excerpt", Detail: l}}})
	}
	if len(fs) == 0 {
		return []Finding{{Severity: "info", Status: StatusClean, Confidence: "tool-asserted",
			Title: "No embedded signatures identified", Evidence: []Evidence{{Kind: "command", Detail: "binwalk"}}}}, nil
	}
	return fs, nil
}
