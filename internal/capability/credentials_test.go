package capability

import (
	"strings"
	"testing"
)

func TestCredentialsRegisteredAndGates(t *testing.T) {
	for _, id := range []string{"credentials.hash_audit", "credentials.auth_test"} {
		if _, ok := ByID(id); !ok {
			t.Fatalf("%s not registered", id)
		}
	}
	// hash_audit: reports crackable count + pivot, never the plaintext value
	fs, _ := normalizeHashAudit(ExecResult{Output: "admin:Summer2024\n1 password hash cracked"}, nil)
	if len(fs) != 1 || fs[0].Severity != "high" || len(fs[0].Pivots) == 0 {
		t.Fatalf("hash audit = %+v, want 1 high + pivot", fs)
	}
	if strings.Contains(fs[0].Title+fs[0].Detail, "Summer2024") {
		t.Fatalf("plaintext leaked into finding: %+v", fs[0])
	}
	// auth_test: never unattended; attended+approved runs, password redacted
	at, _ := ByID("credentials.auth_test")
	args := map[string]string{"proto": "ssh", "target": "10.0.0.5:22", "user": "admin"}
	fake := func(string, []string) (ExecResult, error) {
		return ExecResult{Output: "[22][ssh] host: 10.0.0.5   login: admin   password: hunter2"}, nil
	}
	if rr := Run(at, args, EngagementCtx{InScope: allowAll, HumanPresent: false}, fake); rr.Status != StatusNotAssessable {
		t.Fatalf("unattended auth_test = %v, want not_assessable", rr.Status)
	}
	rr := Run(at, args, EngagementCtx{InScope: allowAll, HumanPresent: true, ApprovalGranted: func(string, string) bool { return true }}, fake)
	if rr.Status != StatusFound {
		t.Fatalf("approved auth_test = %v, want found", rr.Status)
	}
	for _, f := range rr.Findings {
		if strings.Contains(f.Title+f.Detail, "hunter2") {
			t.Fatalf("password leaked into finding: %+v", f)
		}
	}
}
