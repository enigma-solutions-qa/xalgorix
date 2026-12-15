package capability

import "testing"

func TestIdentityRegistered(t *testing.T) {
	for _, id := range []string{"identity.adcs_assess", "identity.kerberoast"} {
		if _, ok := ByID(id); !ok {
			t.Errorf("%s not registered", id)
		}
	}
}

func TestADCSCredentialGate(t *testing.T) {
	c, _ := ByID("identity.adcs_assess")
	args := map[string]string{"target": "10.0.0.5"}
	fake := func(string, []string) (ExecResult, error) { return ExecResult{Output: "Template X : ESC1"}, nil }
	// no AD creds -> not_assessable
	rr := Run(c, args, EngagementCtx{InScope: allowAll, CredentialPresent: func(string) bool { return false }}, fake)
	if rr.Status != StatusNotAssessable {
		t.Fatalf("no-creds adcs = %v, want not_assessable", rr.Status)
	}
	// creds -> runs, flags ESC
	rr = Run(c, args, EngagementCtx{InScope: allowAll, CredentialPresent: func(string) bool { return true }}, fake)
	if rr.Status != StatusFound || len(rr.Findings) == 0 || rr.Findings[0].Severity != "high" {
		t.Fatalf("adcs with creds = %v; %+v", rr.Status, rr.Findings)
	}
}

func TestKerberoastGateMatrix(t *testing.T) {
	c, _ := ByID("identity.kerberoast")
	args := map[string]string{"target": "10.0.0.5"}
	fake := func(string, []string) (ExecResult, error) { return ExecResult{Output: "$krb5tgs$23$..."}, nil }
	creds := func(string) bool { return true }
	// no creds -> not_assessable (prereq)
	if rr := Run(c, args, EngagementCtx{InScope: allowAll, HumanPresent: true, CredentialPresent: func(string) bool { return false }}, fake); rr.Status != StatusNotAssessable {
		t.Fatalf("no-creds kerberoast = %v, want not_assessable", rr.Status)
	}
	// creds, unattended -> not_assessable (intrusive + exploitation-attended)
	if rr := Run(c, args, EngagementCtx{InScope: allowAll, HumanPresent: false, CredentialPresent: creds}, fake); rr.Status != StatusNotAssessable {
		t.Fatalf("unattended kerberoast = %v, want not_assessable", rr.Status)
	}
	// creds, attended, unapproved -> require_approval
	if rr := Run(c, args, EngagementCtx{InScope: allowAll, HumanPresent: true, CredentialPresent: creds}, fake); rr.Decision.Action != ActRequireApproval {
		t.Fatalf("attended-unapproved kerberoast = %v, want require_approval", gateActionName(rr.Decision.Action))
	}
	// creds, attended, approved -> runs + pivot
	rr := Run(c, args, EngagementCtx{InScope: allowAll, HumanPresent: true, CredentialPresent: creds, ApprovalGranted: func(string, string) bool { return true }}, fake)
	if rr.Status != StatusFound || len(rr.Findings[0].Pivots) != 1 {
		t.Fatalf("approved kerberoast = %v; %+v", rr.Status, rr.Findings)
	}
}
