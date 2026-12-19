package engagement

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestPDF_SpecialistAndConsolidated(t *testing.T) {
	res, err := Build(sampleInput(t))
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	for _, sr := range res.Specialists {
		b, err := sr.PDF()
		if err != nil {
			t.Fatalf("specialist %s PDF: %v", sr.SpecialistID, err)
		}
		if !bytes.HasPrefix(b, []byte("%PDF")) {
			t.Errorf("specialist %s: not a PDF (prefix %q)", sr.SpecialistID, string(b[:min(8, len(b))]))
		}
		if len(b) < 800 {
			t.Errorf("specialist %s PDF suspiciously small: %d bytes", sr.SpecialistID, len(b))
		}
	}
	b, err := res.Consolidated.PDF()
	if err != nil {
		t.Fatalf("consolidated PDF: %v", err)
	}
	if !bytes.HasPrefix(b, []byte("%PDF")) {
		t.Error("consolidated: not a PDF")
	}
}

func TestWriteFiles_AllFormats(t *testing.T) {
	res, err := Build(sampleInput(t))
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	dir := t.TempDir()
	paths, err := res.WriteFiles(dir)
	if err != nil {
		t.Fatalf("WriteFiles: %v", err)
	}
	// 1 JSON + (HTML + PDF) per specialist + (HTML + PDF) consolidated.
	want := 1 + len(res.Specialists)*2 + 2
	if len(paths) != want {
		t.Errorf("wrote %d files, want %d: %v", len(paths), want, paths)
	}
	for _, p := range paths {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("declared path missing: %s", p)
			continue
		}
		if filepath.Ext(p) == ".pdf" {
			b, _ := os.ReadFile(p)
			if !bytes.HasPrefix(b, []byte("%PDF")) {
				t.Errorf("%s is not a valid PDF", p)
			}
		}
	}
}

func TestVersioning(t *testing.T) {
	dir := t.TempDir()
	in := sampleInput(t)

	if got := NextVersion(dir, in.EngagementID); got != 1 {
		t.Errorf("NextVersion on empty dir = %d, want 1", got)
	}

	res1, err := BuildNext(dir, in)
	if err != nil {
		t.Fatalf("BuildNext #1: %v", err)
	}
	if res1.Version != 1 {
		t.Errorf("first BuildNext version = %d, want 1", res1.Version)
	}
	if _, err := res1.WriteFiles(dir); err != nil {
		t.Fatalf("WriteFiles v1: %v", err)
	}

	if got := NextVersion(dir, in.EngagementID); got != 2 {
		t.Errorf("NextVersion after v1 = %d, want 2", got)
	}
	res2, err := BuildNext(dir, in)
	if err != nil {
		t.Fatalf("BuildNext #2: %v", err)
	}
	if res2.Version != 2 {
		t.Errorf("second BuildNext version = %d, want 2", res2.Version)
	}
	if _, err := res2.WriteFiles(dir); err != nil {
		t.Fatalf("WriteFiles v2: %v", err)
	}

	vs := VersionsOnDisk(dir, in.EngagementID)
	if len(vs) != 2 || vs[0] != 1 || vs[1] != 2 {
		t.Errorf("VersionsOnDisk = %v, want [1 2]", vs)
	}
	// v1 artifacts must still exist (not overwritten).
	if _, err := os.Stat(filepath.Join(dir, "engagement-"+sanitizeID(in.EngagementID)+"-v1.json")); err != nil {
		t.Errorf("v1 JSON was lost: %v", err)
	}
}
