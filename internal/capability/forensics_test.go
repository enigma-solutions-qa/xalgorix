package capability

import (
	"strings"
	"testing"
)

func TestForensicsRegistered(t *testing.T) {
	for _, id := range []string{"forensics.hash_integrity", "forensics.yara_scan", "forensics.file_carve"} {
		if _, ok := ByID(id); !ok {
			t.Errorf("%s not registered", id)
		}
	}
}

func TestHashIntegrityRecorded(t *testing.T) {
	h := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	fs, _ := normalizeHash(ExecResult{Output: h + "  evidence.img"}, nil)
	if len(fs) != 1 || fs[0].Status != StatusFound || !strings.Contains(fs[0].Detail, h) {
		t.Fatalf("hash = %+v", fs)
	}
}

func TestHashMissingNotAssessable(t *testing.T) {
	fs, _ := normalizeHash(ExecResult{Output: "sha256sum: evidence.img: No such file"}, nil)
	if len(fs) != 1 || fs[0].Status != StatusNotAssessable {
		t.Fatalf("missing hash = %+v, want not_assessable", fs)
	}
}

func TestYaraMatchesFlagged(t *testing.T) {
	fs, _ := normalizeYara(ExecResult{Output: "Emotet_Loader /evidence/sample.bin\nAgentTesla /evidence/sample.bin\n"}, nil)
	if len(fs) != 2 {
		t.Fatalf("yara = %+v, want 2 matches", fs)
	}
}

func TestYaraNoMatchClean(t *testing.T) {
	fs, _ := normalizeYara(ExecResult{Output: ""}, nil)
	if len(fs) != 1 || fs[0].Status != StatusClean {
		t.Fatalf("no yara match = %+v, want clean", fs)
	}
}

func TestCarveFlagsNotableSignatures(t *testing.T) {
	out := ExecResult{Output: "DECIMAL       HEXADECIMAL     DESCRIPTION\n0             0x0             ELF executable\n2048          0x800           PEM RSA private key\nquiet footer\n"}
	fs, _ := normalizeCarve(out, nil)
	if len(fs) != 2 {
		t.Fatalf("carve = %+v, want 2 (executable + private key)", fs)
	}
	// the private-key line should be medium
	var medium bool
	for _, f := range fs {
		if f.Severity == "medium" {
			medium = true
		}
	}
	if !medium {
		t.Errorf("private-key signature should be medium: %+v", fs)
	}
}
