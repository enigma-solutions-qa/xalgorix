package capability

import (
	"strings"
	"testing"
)

func TestRevengRegistered(t *testing.T) {
	for _, id := range []string{"reveng.binary_triage", "reveng.capability_analysis", "reveng.string_intel"} {
		if _, ok := ByID(id); !ok {
			t.Errorf("%s not registered", id)
		}
	}
}

func TestTriageReportsIdAndMissingProtections(t *testing.T) {
	out := ExecResult{Output: "arch     x86\nbits     64\nclass    ELF64\nlang     c\nnx       false\ncanary   false\npic      true\n"}
	fs, _ := normalizeTriage(out, nil)
	var titles []string
	for _, f := range fs {
		titles = append(titles, f.Title)
	}
	joined := strings.Join(titles, "|")
	if !strings.Contains(joined, "Binary identified") || !strings.Contains(joined, "NX disabled") || !strings.Contains(joined, "No stack canary") {
		t.Fatalf("triage findings = %q", joined)
	}
	// pic=true must NOT produce a "No PIC" finding
	if strings.Contains(joined, "No PIC") {
		t.Errorf("pic=true wrongly flagged: %q", joined)
	}
}

func TestCapaFlagsInjectionWithPivot(t *testing.T) {
	out := ExecResult{Output: "CAPABILITY                         NAMESPACE\ninject thread                      host-interaction/process/inject\n"}
	fs, _ := normalizeCapa(out, nil)
	if len(fs) == 0 || fs[0].Severity != "high" || len(fs[0].Pivots) != 1 {
		t.Fatalf("capa inject = %+v, want high + pivot", fs)
	}
}

func TestCapaCleanWhenBenign(t *testing.T) {
	fs, _ := normalizeCapa(ExecResult{Output: "get common file path\nreference analysis via api\n"}, nil)
	if len(fs) != 1 || fs[0].Status != StatusClean {
		t.Fatalf("benign capa = %+v, want clean", fs)
	}
}

func TestStringIntelSurfacesIOCs(t *testing.T) {
	out := ExecResult{Output: "harmless\nhttp://evil.example/c2\n192.168.13.37\nVirtualAlloc\nmore text\n"}
	fs, _ := normalizeStringIntel(out, nil)
	if len(fs) != 3 {
		t.Fatalf("want url+ip+api = 3 findings, got %+v", fs)
	}
}
