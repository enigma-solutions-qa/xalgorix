package capability

import "testing"

func TestDatabaseRegistered(t *testing.T) {
	for _, id := range []string{"data_services.db_auth_assess", "data_services.default_creds_probe"} {
		if _, ok := ByID(id); !ok {
			t.Errorf("%s not registered", id)
		}
	}
	if _, err := validProto("mssql"); err != nil {
		t.Errorf("validProto(mssql) rejected: %v", err)
	}
	if _, err := validProto("bogus"); err == nil {
		t.Errorf("validProto(bogus) should be rejected")
	}
}

func TestDBAuthCredentialGate(t *testing.T) {
	c, _ := ByID("data_services.db_auth_assess")
	args := map[string]string{"proto": "mssql", "target": "10.0.0.5"}
	fake := func(string, []string) (ExecResult, error) { return ExecResult{Output: "MSSQL ... (Pwn3d!)"}, nil }
	// no creds -> not_assessable
	if rr := Run(c, args, EngagementCtx{InScope: allowAll, CredentialPresent: func(string) bool { return false }}, fake); rr.Status != StatusNotAssessable {
		t.Fatalf("no-creds db_auth = %v, want not_assessable", rr.Status)
	}
	// creds -> runs, admin access = high + pivot
	rr := Run(c, args, EngagementCtx{InScope: allowAll, CredentialPresent: func(string) bool { return true }}, fake)
	if rr.Status != StatusFound || rr.Findings[0].Severity != "high" || len(rr.Findings[0].Pivots) != 1 {
		t.Fatalf("db_auth with creds = %v; %+v", rr.Status, rr.Findings)
	}
}

func TestDefaultCredsGateMatrix(t *testing.T) {
	c, _ := ByID("data_services.default_creds_probe")
	args := map[string]string{"proto": "mssql", "target": "10.0.0.5"}
	fake := func(string, []string) (ExecResult, error) { return ExecResult{Output: "MSSQL [+] sa:sa"}, nil }
	// unattended intrusive -> not_assessable
	if rr := Run(c, args, EngagementCtx{InScope: allowAll, HumanPresent: false}, fake); rr.Status != StatusNotAssessable {
		t.Fatalf("unattended default-creds = %v, want not_assessable", rr.Status)
	}
	// attended, unapproved -> require_approval
	if rr := Run(c, args, EngagementCtx{InScope: allowAll, HumanPresent: true}, fake); rr.Decision.Action != ActRequireApproval {
		t.Fatalf("attended-unapproved default-creds = %v, want require_approval", gateActionName(rr.Decision.Action))
	}
	// attended, approved -> runs + pivot
	rr := Run(c, args, EngagementCtx{InScope: allowAll, HumanPresent: true, ApprovalGranted: func(string, string) bool { return true }}, fake)
	if rr.Status != StatusFound || len(rr.Findings[0].Pivots) != 1 {
		t.Fatalf("approved default-creds = %v; %+v", rr.Status, rr.Findings)
	}
}
