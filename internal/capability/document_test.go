package capability

import (
	"strings"
	"testing"
)

const samplePdfid = `PDFiD 0.2.8 test.pdf
 PDF Header: %PDF-1.7
 obj                   12
 endobj                12
 stream                 3
 endstream              3
 /Page                  1
 /Encrypt               0
 /ObjStm                0
 /JS                    1
 /JavaScript            1
 /AA                    0
 /OpenAction            1
 /AcroForm              1
 /JBIG2Decode           0
 /RichMedia             0
 /Launch                1
 /EmbeddedFile          1
 /XFA                   0
`

const sampleExiftool = `ExifTool Version Number         : 12.76
File Name                       : test.pdf
PDF Version                     : 1.7
Producer                        : LibreOffice 7.5
Creator                         : Writer
Author                          : Alice
Create Date                     : 2026:01:02 03:04:05
Encryption                      : Standard V2.3 (128-bit)
`

func TestParsePdfidCounts(t *testing.T) {
	c := parsePdfidCounts(samplePdfid)
	if c["/JS"] != 1 || c["/OpenAction"] != 1 || c["/Launch"] != 1 || c["/EmbeddedFile"] != 1 {
		t.Fatalf("counts = %+v", c)
	}
	if c["/AA"] != 0 {
		t.Errorf("/AA = %d, want 0", c["/AA"])
	}
}

func TestPDFActiveContentFlags(t *testing.T) {
	c, ok := ByID("document.pdf_active_content")
	if !ok {
		t.Fatal("document.pdf_active_content not registered")
	}
	fake := func(string, []string) (ExecResult, error) { return ExecResult{Output: samplePdfid}, nil }
	rr := Run(c, map[string]string{"file": "test.pdf"}, EngagementCtx{}, fake)
	if rr.Status != StatusFound {
		t.Fatalf("status = %v", rr.Status)
	}
	var medium, info int
	for _, f := range rr.Findings {
		switch f.Severity {
		case "medium":
			medium++
		case "info":
			info++
		}
	}
	// OpenAction, Launch, JS, JavaScript, EmbeddedFile = 5 medium; AcroForm = 1 info
	if medium != 5 || info != 1 {
		t.Fatalf("medium=%d info=%d, want 5/1; findings=%+v", medium, info, rr.Findings)
	}
}

func TestPDFActiveContentClean(t *testing.T) {
	c, _ := ByID("document.pdf_active_content")
	clean := "PDFiD 0.2.8 clean.pdf\n /JS 0\n /OpenAction 0\n /Launch 0\n /EmbeddedFile 0\n /AcroForm 0\n"
	fake := func(string, []string) (ExecResult, error) { return ExecResult{Output: clean}, nil }
	rr := Run(c, map[string]string{"file": "clean.pdf"}, EngagementCtx{}, fake)
	if rr.Status != StatusClean {
		t.Fatalf("status = %v, want clean; findings=%+v", rr.Status, rr.Findings)
	}
}

func TestPDFMetadata(t *testing.T) {
	fs, _ := normalizePDFMetadata(ExecResult{Output: sampleExiftool}, nil)
	if len(fs) != 2 {
		t.Fatalf("got %d findings, want 2 (summary + encrypted): %+v", len(fs), fs)
	}
	if !strings.Contains(fs[0].Detail, "Producer=LibreOffice 7.5") || !strings.Contains(fs[0].Detail, "Author=Alice") {
		t.Errorf("summary detail = %q", fs[0].Detail)
	}
	if fs[1].Title != "Document is encrypted" {
		t.Errorf("second finding = %q", fs[1].Title)
	}
}

func TestPDFStructureMalformed(t *testing.T) {
	bad := ExecResult{Output: "checking bad.pdf\nPDF Version: 1.4\nWARNING: bad.pdf (object 5 0): expected endobj\nWARNING: bad.pdf: file is damaged\n"}
	fs, _ := normalizePDFStructure(bad, nil)
	if len(fs) != 1 || fs[0].Severity != "medium" {
		t.Fatalf("malformed: got %+v", fs)
	}
	if !strings.Contains(fs[0].Title, "2 warning") {
		t.Errorf("title = %q", fs[0].Title)
	}
}

func TestPDFStructureCleanNotMisflagged(t *testing.T) {
	// The clean signature contains the word "errors" — must NOT be read as a defect.
	good := ExecResult{Output: "checking good.pdf\nPDF Version: 1.7\nFile is not encrypted\nNo syntax or stream encoding errors found; the file may still contain\n"}
	fs, _ := normalizePDFStructure(good, nil)
	if len(fs) != 0 {
		t.Fatalf("clean PDF produced findings: %+v", fs)
	}
}

func TestPDFSecurity(t *testing.T) {
	// not encrypted
	fs, _ := normalizePDFSecurity(ExecResult{Output: "File is not encrypted\n"}, nil)
	if len(fs) != 1 || fs[0].Title != "Document is not encrypted" {
		t.Fatalf("not-encrypted: %+v", fs)
	}
	// weak RC4
	fs, _ = normalizePDFSecurity(ExecResult{Output: "R = 2\nP = -44\nstream encryption method: RC4\n"}, nil)
	if len(fs) != 1 || fs[0].Severity != "medium" {
		t.Fatalf("weak: %+v", fs)
	}
	// strong AES
	fs, _ = normalizePDFSecurity(ExecResult{Output: "R = 6\nP = -3904\nstream encryption method: AESv3\n"}, nil)
	if len(fs) != 1 || fs[0].Severity != "info" {
		t.Fatalf("strong: %+v", fs)
	}
}

func TestDocumentCapsRegisteredAndPassiveAllowed(t *testing.T) {
	for _, id := range []string{"document.pdf_metadata", "document.pdf_active_content", "document.pdf_structure", "document.pdf_security"} {
		c, ok := ByID(id)
		if !ok {
			t.Fatalf("%s not registered in catalog", id)
		}
		if c.Effect != ReadOnly || c.Mode != Passive {
			t.Errorf("%s effect/mode = %v/%v, want read-only/passive", id, c.Effect, c.Mode)
		}
		if c.TargetInput != "" {
			t.Errorf("%s TargetInput = %q, want empty (artifact analyser)", id, c.TargetInput)
		}
		// A passive read-only artifact analyser is gated Allow even with a
		// read-only-only live policy present — it never touches a live host.
		d := Decide(c, "", EngagementCtx{Policy: NewEngagementPolicy([]string{"demo.example"}, nil)})
		if d.Action != ActAllow {
			t.Errorf("%s gate = %v, want allow; reason=%s", id, gateActionName(d.Action), d.Reason)
		}
	}
	if _, ok := ByToolName("doc_pdf_active_content"); !ok {
		t.Error("doc_pdf_active_content not resolvable by tool name")
	}
}

func TestDocumentCapRejectsBadPath(t *testing.T) {
	c, _ := ByID("document.pdf_metadata")
	fake := func(string, []string) (ExecResult, error) { return ExecResult{Output: "should not run"}, nil }
	rr := Run(c, map[string]string{"file": "foo.pdf; rm -rf /"}, EngagementCtx{}, fake)
	if rr.Status != StatusError {
		t.Fatalf("malicious path status = %v, want error (rejected at validation)", rr.Status)
	}
}
