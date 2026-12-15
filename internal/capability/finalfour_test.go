package capability

import "testing"

// finalfour_test.go covers F (mobile), M (social), Q (ics_ot) and S (redteam):
// registration, one normalizer each, and the distinctive gate (device-gated /
// attended / never-auto-launched).

func TestFinalFourRegistered(t *testing.T) {
	for _, id := range []string{
		"mobile.apk_static", "mobile.dynamic_instrument",
		"social.email_auth_audit", "social.phishing_sim",
		"ics_ot.protocol_passive_id", "ics_ot.modbus_read",
		"redteam.attack_inventory", "redteam.c2_operation",
	} {
		if _, ok := ByID(id); !ok {
			t.Errorf("%s not registered", id)
		}
	}
}

func TestMobileStaticAndDeviceGate(t *testing.T) {
	st, _ := ByID("mobile.apk_static")
	fs, _ := normalizeAPKStatic(ExecResult{Output: "application-debuggable\nuses-permission: name='android.permission.READ_SMS'\n"}, nil)
	if len(fs) != 2 {
		t.Fatalf("apk static = %+v, want debuggable + READ_SMS", fs)
	}
	_ = st
	dy, _ := ByID("mobile.dynamic_instrument")
	args := map[string]string{"package": "com.example.app"}
	fake := func(string, []string) (ExecResult, error) { return ExecResult{Output: "attached"}, nil }
	if rr := Run(dy, args, EngagementCtx{HumanPresent: true, HardwarePresent: func(string) bool { return false }}, fake); rr.Status != StatusNotAssessable {
		t.Fatalf("no-device instrument = %v, want not_assessable", rr.Status)
	}
	if rr := Run(dy, args, EngagementCtx{HumanPresent: true, HardwarePresent: func(string) bool { return true }}, fake); rr.Status != StatusFound {
		t.Fatalf("device+attended instrument = %v, want found", rr.Status)
	}
}

func TestSocialAuditAndPhishingGate(t *testing.T) {
	fs, _ := normalizeEmailAuth(ExecResult{Output: "DMARC record: v=DMARC1; p=none"}, nil)
	if len(fs) == 0 || fs[0].Severity != "medium" {
		t.Fatalf("dmarc p=none = %+v, want a medium finding", fs)
	}
	ph, _ := ByID("social.phishing_sim")
	args := map[string]string{"domain": "example.com"}
	fake := func(string, []string) (ExecResult, error) { return ExecResult{Output: "campaign done"}, nil }
	// never auto-delivers: unattended -> not_assessable
	if rr := Run(ph, args, EngagementCtx{InScope: allowAll, HumanPresent: false}, fake); rr.Status != StatusNotAssessable {
		t.Fatalf("unattended phishing = %v, want not_assessable", rr.Status)
	}
	// attended + approved -> runs
	rr := Run(ph, args, EngagementCtx{InScope: allowAll, HumanPresent: true, ApprovalGranted: func(string, string) bool { return true }}, fake)
	if rr.Status != StatusFound {
		t.Fatalf("approved phishing = %v, want found", rr.Status)
	}
}

func TestICSPassiveAndReadOnlyGate(t *testing.T) {
	fs, _ := normalizeICSProto(ExecResult{Output: "frame 1: Modbus/TCP read holding registers"}, nil)
	if len(fs) == 0 || fs[0].Status != StatusFound {
		t.Fatalf("modbus proto id = %+v, want a found finding", fs)
	}
	mb, _ := ByID("ics_ot.modbus_read")
	args := map[string]string{"target": "10.0.0.9"}
	fake := func(string, []string) (ExecResult, error) { return ExecResult{Output: "HR[0]=42"}, nil }
	// device-gated
	if rr := Run(mb, args, EngagementCtx{InScope: allowAll, HumanPresent: true, HardwarePresent: func(string) bool { return false }}, fake); rr.Status != StatusNotAssessable {
		t.Fatalf("no-interface modbus = %v, want not_assessable", rr.Status)
	}
	if rr := Run(mb, args, EngagementCtx{InScope: allowAll, HumanPresent: true, HardwarePresent: func(string) bool { return true }}, fake); rr.Status != StatusFound {
		t.Fatalf("interface+attended modbus = %v, want found", rr.Status)
	}
}

func TestRedteamInventoryAndC2NeverAutoLaunch(t *testing.T) {
	inv, _ := ByID("redteam.attack_inventory")
	fakeInv := func(string, []string) (ExecResult, error) { return ExecResult{Output: "T1059\nT1055\n"}, nil }
	if rr := Run(inv, map[string]string{"platform": "windows"}, EngagementCtx{}, fakeInv); rr.Status != StatusFound {
		t.Fatalf("inventory = %v, want found", rr.Status)
	}
	c2, _ := ByID("redteam.c2_operation")
	args := map[string]string{"range": "lab.range.alpha"}
	fake := func(string, []string) (ExecResult, error) { return ExecResult{Output: "session opened"}, nil }
	// never auto-launched: unattended -> not_assessable
	if rr := Run(c2, args, EngagementCtx{HumanPresent: false}, fake); rr.Status != StatusNotAssessable {
		t.Fatalf("unattended C2 = %v, want not_assessable", rr.Status)
	}
	// attended + approved -> runs
	rr := Run(c2, args, EngagementCtx{HumanPresent: true, ApprovalGranted: func(string, string) bool { return true }}, fake)
	if rr.Status != StatusFound {
		t.Fatalf("approved C2 = %v, want found", rr.Status)
	}
}
