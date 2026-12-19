package capability

import (
	"strings"
	"testing"
)

func TestAppSecRegistered(t *testing.T) {
	for _, id := range []string{"appsec.sast_scan", "appsec.secret_scan", "appsec.dependency_scan"} {
		if _, ok := ByID(id); !ok {
			t.Errorf("%s not registered", id)
		}
	}
}

func TestSemgrepSeverityMap(t *testing.T) {
	js := `{"results":[
	  {"check_id":"sql-injection","path":"a.py","start":{"line":10},"extra":{"severity":"ERROR","message":"tainted"}},
	  {"check_id":"weak-hash","path":"b.py","start":{"line":3},"extra":{"severity":"WARNING","message":"md5"}}
	]}`
	fs, _ := normalizeSemgrep(ExecResult{Output: js}, nil)
	if len(fs) != 2 || fs[0].Severity != "high" || fs[1].Severity != "medium" {
		t.Fatalf("semgrep = %+v", fs)
	}
}

func TestSemgrepEmptyClean(t *testing.T) {
	fs, _ := normalizeSemgrep(ExecResult{Output: `{"results":[]}`}, nil)
	if len(fs) != 1 || fs[0].Status != StatusClean {
		t.Fatalf("empty semgrep = %+v, want clean", fs)
	}
}

func TestGitleaksRedactsSecretValue(t *testing.T) {
	const secret = "AKIAIOSFODNN7EXAMPLEKEY"
	js := `[{"Description":"AWS Access Key","File":"config/prod.env","StartLine":4,"RuleID":"aws-access-key","Secret":"` + secret + `","Match":"key=` + secret + `"}]`
	fs, _ := normalizeGitleaks(ExecResult{Output: js}, nil)
	if len(fs) != 1 || fs[0].Severity != "high" {
		t.Fatalf("gitleaks = %+v", fs)
	}
	// The secret value must NEVER appear in any finding field.
	blob := fs[0].Title + "|" + fs[0].Detail
	for _, e := range fs[0].Evidence {
		blob += "|" + e.Detail
	}
	if strings.Contains(blob, secret) {
		t.Fatalf("secret value leaked into finding: %q", blob)
	}
	if !strings.Contains(blob, "aws-access-key") || !strings.Contains(blob, "prod.env") {
		t.Errorf("finding should name the rule and file, got %q", blob)
	}
}

func TestGitleaksEmptyClean(t *testing.T) {
	fs, _ := normalizeGitleaks(ExecResult{Output: "[]"}, nil)
	if len(fs) != 1 || fs[0].Status != StatusClean {
		t.Fatalf("no secrets = %+v, want clean", fs)
	}
}

func TestOSVParsesVulnerableDeps(t *testing.T) {
	js := `{"results":[{"packages":[
	  {"package":{"name":"lodash","version":"4.17.19"},"vulnerabilities":[{"id":"GHSA-xxxx","summary":"prototype pollution"}]}
	]}]}`
	fs, _ := normalizeOSV(ExecResult{Output: js}, nil)
	if len(fs) != 1 || !strings.Contains(fs[0].Title, "lodash@4.17.19") || !strings.Contains(fs[0].Title, "GHSA-xxxx") {
		t.Fatalf("osv = %+v", fs)
	}
}

// TestOSVNoManifestNotAssessable is the §14.13 fail-closed regression: osv-scanner
// exit 128 ("no package sources found") means NOTHING was scanned, so the result
// must be not_assessable, never a false "no vulnerable dependencies".
func TestOSVNoManifestNotAssessable(t *testing.T) {
	fs, _ := normalizeOSV(ExecResult{Output: "", ExitCode: 128}, nil)
	if len(fs) != 1 || fs[0].Status != StatusNotAssessable {
		t.Fatalf("osv exit 128 must be not_assessable, got %+v", fs)
	}
}
