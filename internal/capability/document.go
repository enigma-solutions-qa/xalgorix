package capability

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// document.go implements Category H (PDF & Document Security) — a BENIGN-ONLY,
// analysis-only discipline. Every capability here is read-only/passive: it
// inspects a SUPPLIED artifact (a PDF file path), sends no traffic to any live
// host (TargetInput is empty, so the gate's scope/live-vs-lab checks do not
// apply), and NEVER generates or weaponises a document. Adapters own argv and
// invoke stock analysers (pdfid/qpdf/exiftool); normalizers parse their output
// deterministically. Golden-output tests live in document_test.go.
//
// Mapping note: the H profile (profiles.yaml, slug document-security) declares
// relevant_tools [qpdf, pdfid, pdf-parser, exiftool, peepdf] and execution_modes
// [passive]; these capabilities are the typed, gated realisation of that profile.

// validFilePath accepts a local artifact path: alphanumerics plus . _ - / only,
// no shell metacharacters (argv is used, but we still reject metachars defensively)
// and no NUL. It is deliberately strict — a document analyser reads a path the
// operator supplied, never a model-authored string.
var filePathRe = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)

func validFilePath(v string) (string, error) {
	if hasMeta(v) { // hasMeta (network.go) also rejects spaces/quotes
		return "", fmt.Errorf("illegal characters in file path %q", v)
	}
	if !filePathRe.MatchString(v) {
		return "", fmt.Errorf("not a valid file path (allowed: A-Za-z0-9 . _ - /): %q", v)
	}
	return v, nil
}

// fileInput is the single typed input every document capability takes.
func fileInput() []Input {
	return []Input{{
		Name:        "file",
		Description: "Path to the supplied PDF/document artifact to analyse (read-only)",
		Required:    true,
		Validate:    validFilePath,
	}}
}

// artifactPrereq records that a document artifact must be supplied. Check is nil:
// the requirement is declared for the operator's awareness; if the file is
// absent the underlying tool fails cleanly and the run returns StatusError, never
// a fake pass.
func artifactPrereq() []Prereq {
	return []Prereq{{Kind: PrereqTarget, Detail: "a supplied PDF/document artifact is required"}}
}

// riskyPDFKey classifies the pdfid structural keys whose presence is worth a
// finding. Auto-executing / active-content keys are medium; structural extras
// are info. A key absent from this map is ignored.
var riskyPDFKey = map[string]string{
	"/JS":          "medium", // JavaScript present
	"/JavaScript":  "medium", // JavaScript present
	"/OpenAction":  "medium", // runs on open
	"/AA":          "medium", // additional (auto) actions
	"/Launch":      "medium", // launches an external program
	"/EmbeddedFile": "medium", // carries an embedded payload
	"/JBIG2Decode": "low",    // historically exploited decoder
	"/RichMedia":   "low",    // embedded Flash/rich media
	"/XFA":         "info",   // XML forms
	"/AcroForm":    "info",   // interactive form
	"/ObjStm":      "info",   // object streams (obfuscation surface)
}

// riskyPDFReason gives the human reason for a flagged key.
var riskyPDFReason = map[string]string{
	"/JS":          "embedded JavaScript",
	"/JavaScript":  "embedded JavaScript",
	"/OpenAction":  "action executed automatically when the document opens",
	"/AA":          "additional (automatic) actions",
	"/Launch":      "Launch action can start an external program",
	"/EmbeddedFile": "embedded file / payload",
	"/JBIG2Decode": "JBIG2 decoder (historically exploited)",
	"/RichMedia":   "embedded rich media",
	"/XFA":         "XFA form",
	"/AcroForm":    "interactive AcroForm",
	"/ObjStm":      "object streams present (obfuscation surface)",
}

// parsePdfidCounts extracts "<key> <count>" lines from pdfid output.
func parsePdfidCounts(output string) map[string]int {
	counts := map[string]int{}
	for _, line := range strings.Split(output, "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) < 2 || !strings.HasPrefix(f[0], "/") {
			continue
		}
		n, err := strconv.Atoi(f[len(f)-1])
		if err != nil {
			continue
		}
		counts[f[0]] = n
	}
	return counts
}

// DocumentCapabilities returns the Category H (PDF & Document) capabilities.
// All are read-only/passive artifact analysers (TargetInput empty).
func DocumentCapabilities() []*Capability {
	return []*Capability{
		{
			ID: "document.pdf_metadata", ToolName: "doc_pdf_metadata", Discipline: "document", Category: "H",
			Title:       "PDF metadata",
			Description: "Extract document metadata (producer, creator, author, dates, encryption flag) with exiftool. Read-only, artifact-only.",
			Inputs:      fileInput(), TargetInput: "", Effect: ReadOnly, Mode: Passive,
			Prereqs: artifactPrereq(),
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"exiftool", in["file"]}, nil
			},
			Normalize: normalizePDFMetadata,
		},
		{
			ID: "document.pdf_active_content", ToolName: "doc_pdf_active_content", Discipline: "document", Category: "H",
			Title:       "PDF active-content & embedded-object detection",
			Description: "Detect JavaScript, auto-actions (OpenAction/AA), Launch actions and embedded files in a PDF with pdfid. Read-only, artifact-only.",
			Inputs:      fileInput(), TargetInput: "", Effect: ReadOnly, Mode: Passive,
			Prereqs: artifactPrereq(),
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"pdfid", in["file"]}, nil
			},
			Normalize: normalizePDFActiveContent,
		},
		{
			ID: "document.pdf_structure", ToolName: "doc_pdf_structure", Discipline: "document", Category: "H",
			Title:       "PDF structural / malformed-object check",
			Description: "Check a PDF for malformed objects, broken xref and stream-encoding errors with qpdf --check. Read-only, artifact-only.",
			Inputs:      fileInput(), TargetInput: "", Effect: ReadOnly, Mode: Passive,
			Prereqs: artifactPrereq(),
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"qpdf", "--check", in["file"]}, nil
			},
			Normalize: normalizePDFStructure,
		},
		{
			ID: "document.pdf_security", ToolName: "doc_pdf_security", Discipline: "document", Category: "H",
			Title:       "PDF security settings",
			Description: "Report a PDF's encryption and permission settings with qpdf --show-encryption; flag weak (RC4/40-bit) encryption. Read-only, artifact-only.",
			Inputs:      fileInput(), TargetInput: "", Effect: ReadOnly, Mode: Passive,
			Prereqs: artifactPrereq(),
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"qpdf", "--show-encryption", in["file"]}, nil
			},
			Normalize: normalizePDFSecurity,
		},
	}
}

// normalizePDFMetadata turns exiftool "Tag : Value" lines into an info summary
// finding and flags an encrypted document.
func normalizePDFMetadata(raw ExecResult, in map[string]string) ([]Finding, error) {
	meta := map[string]string{}
	for _, line := range strings.Split(raw.Output, "\n") {
		if i := strings.Index(line, ":"); i > 0 {
			k := strings.TrimSpace(line[:i])
			v := strings.TrimSpace(line[i+1:])
			if k != "" && v != "" {
				meta[k] = v
			}
		}
	}
	if len(meta) == 0 {
		return nil, nil
	}
	var parts []string
	for _, k := range []string{"PDF Version", "Producer", "Creator", "Author", "Create Date", "Modify Date"} {
		if v, ok := meta[k]; ok {
			parts = append(parts, k+"="+v)
		}
	}
	fs := []Finding{{
		Severity: "info", Status: StatusFound, Confidence: "tool-asserted",
		Title:    "Document metadata extracted",
		Detail:   strings.Join(parts, "; "),
		Evidence: []Evidence{{Kind: "command", Detail: "exiftool"}},
	}}
	if v, ok := meta["Encryption"]; ok {
		fs = append(fs, Finding{
			Severity: "info", Status: StatusFound, Confidence: "tool-asserted",
			Title: "Document is encrypted", Detail: v,
		})
	}
	return fs, nil
}

// normalizePDFActiveContent flags active-content and embedded-object keys.
func normalizePDFActiveContent(raw ExecResult, in map[string]string) ([]Finding, error) {
	counts := parsePdfidCounts(raw.Output)
	var fs []Finding
	// deterministic order
	for _, key := range []string{"/OpenAction", "/AA", "/Launch", "/JS", "/JavaScript", "/EmbeddedFile", "/JBIG2Decode", "/RichMedia", "/XFA", "/AcroForm", "/ObjStm"} {
		n := counts[key]
		if n <= 0 {
			continue
		}
		sev, ok := riskyPDFKey[key]
		if !ok {
			continue
		}
		fs = append(fs, Finding{
			Severity: sev, Status: StatusFound, Confidence: "tool-asserted",
			Title:    fmt.Sprintf("%s present (%d): %s", key, n, riskyPDFReason[key]),
			Evidence: []Evidence{{Kind: "command", Detail: "pdfid"}},
		})
	}
	return fs, nil
}

// normalizePDFStructure flags malformed/damaged structure from qpdf --check.
func normalizePDFStructure(raw ExecResult, in map[string]string) ([]Finding, error) {
	text := raw.Output + "\n" + raw.Stderr
	low := strings.ToLower(text)
	warnings := strings.Count(text, "WARNING")
	// qpdf's success signature; do not let the word "errors" in "no ... errors
	// found" read as a defect.
	clean := strings.Contains(low, "no syntax or stream encoding errors found")
	hasError := !clean && (strings.Contains(low, "error") || strings.Contains(low, "damaged"))
	damaged := warnings > 0 || hasError
	if !damaged {
		return nil, nil // clean
	}
	var excerpt string
	for _, line := range strings.Split(text, "\n") {
		l := strings.TrimSpace(line)
		if strings.Contains(l, "WARNING") || strings.Contains(strings.ToLower(l), "error") || strings.Contains(strings.ToLower(l), "damaged") {
			excerpt = l
			break
		}
	}
	return []Finding{{
		Severity: "medium", Status: StatusFound, Confidence: "tool-asserted",
		Title:    fmt.Sprintf("Malformed/damaged PDF structure (%d warning(s))", warnings),
		Detail:   "qpdf --check reported structural or stream-encoding problems",
		Evidence: []Evidence{{Kind: "output-excerpt", Detail: excerpt}},
	}}, nil
}

// normalizePDFSecurity reports encryption posture and flags weak encryption.
func normalizePDFSecurity(raw ExecResult, in map[string]string) ([]Finding, error) {
	text := raw.Output + "\n" + raw.Stderr
	low := strings.ToLower(text)
	if strings.Contains(low, "not encrypted") {
		return []Finding{{
			Severity: "info", Status: StatusFound, Confidence: "tool-asserted",
			Title: "Document is not encrypted", Evidence: []Evidence{{Kind: "command", Detail: "qpdf --show-encryption"}},
		}}, nil
	}
	weak := strings.Contains(text, "RC4") || strings.Contains(low, "40 bit") || strings.Contains(low, "40-bit") || strings.Contains(text, "R = 2")
	sev := "info"
	title := "Document is encrypted"
	if weak {
		sev = "medium"
		title = "Weak PDF encryption (RC4/40-bit or R=2)"
	}
	var method string
	for _, line := range strings.Split(text, "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(l, "R =") || strings.Contains(l, "encryption method") {
			method += l + " "
		}
	}
	return []Finding{{
		Severity: sev, Status: StatusFound, Confidence: "tool-asserted",
		Title: title, Detail: strings.TrimSpace(method),
		Evidence: []Evidence{{Kind: "command", Detail: "qpdf --show-encryption"}},
	}}, nil
}
