package capability

import "testing"

func TestWifiRegistered(t *testing.T) {
	for _, id := range []string{"wifi.survey", "wifi.wps_assess", "wifi.deauth_handshake"} {
		if _, ok := ByID(id); !ok {
			t.Errorf("%s not registered", id)
		}
	}
}

func TestWifiSurveyFlagsWeakEncryption(t *testing.T) {
	out := ExecResult{Output: "AA:BB:CC:DD:EE:01  -40  OPN  CoffeeWifi\nAA:BB:CC:DD:EE:02  -55  WEP  OldRouter\nAA:BB:CC:DD:EE:03  -60  WPA2 HomeNet\n"}
	fs, _ := normalizeWifiSurvey(out, nil)
	if len(fs) != 2 {
		t.Fatalf("want 2 weak-enc findings, got %+v", fs)
	}
	for _, f := range fs {
		if f.Severity != "high" {
			t.Errorf("weak-enc finding severity = %q, want high", f.Severity)
		}
	}
}

func TestWifiSurveyCleanWhenAllWPA(t *testing.T) {
	fs, _ := normalizeWifiSurvey(ExecResult{Output: "AA:BB:CC:DD:EE:03  -60  WPA2 HomeNet\n"}, nil)
	if len(fs) != 1 || fs[0].Status != StatusClean {
		t.Fatalf("all-WPA = %+v, want clean", fs)
	}
}

func TestWPSUnlockedFlaggedLockedSkipped(t *testing.T) {
	// wash columns: BSSID Ch dBm WPS Lck ESSID — Lck is a standalone Yes/No.
	out := ExecResult{Output: "AA:BB:CC:DD:EE:01   6  -40  2.0  No   Router1\nAA:BB:CC:DD:EE:02  11  -55  2.0  Yes  Router2\n"}
	fs, _ := normalizeWPS(out, nil)
	if len(fs) != 1 {
		t.Fatalf("want only the unlocked AP, got %+v", fs)
	}
}

func TestWifiSurveyHardwareAndAttendedGate(t *testing.T) {
	c, _ := ByID("wifi.survey")
	args := map[string]string{"iface": "wlan0mon"}
	fake := func(string, []string) (ExecResult, error) {
		return ExecResult{Output: "AA:BB:CC:DD:EE:01 -40 OPN Open"}, nil
	}
	// no monitor-mode adapter -> not_assessable (prereq)
	rr := Run(c, args, EngagementCtx{HardwarePresent: func(string) bool { return false }, HumanPresent: true}, fake)
	if rr.Status != StatusNotAssessable {
		t.Fatalf("no adapter = %v, want not_assessable", rr.Status)
	}
	// adapter present but unattended -> not_assessable (attended mode)
	rr = Run(c, args, EngagementCtx{HardwarePresent: func(string) bool { return true }, HumanPresent: false}, fake)
	if rr.Status != StatusNotAssessable {
		t.Fatalf("unattended = %v, want not_assessable", rr.Status)
	}
	// adapter + operator -> runs
	rr = Run(c, args, EngagementCtx{HardwarePresent: func(string) bool { return true }, HumanPresent: true}, fake)
	if rr.Status != StatusFound {
		t.Fatalf("attended+adapter = %v, want found; %+v", rr.Status, rr.Findings)
	}
}

func TestWifiDeauthGateMatrix(t *testing.T) {
	c, _ := ByID("wifi.deauth_handshake")
	args := map[string]string{"iface": "wlan0mon", "bssid": "AA:BB:CC:DD:EE:01"}
	fake := func(string, []string) (ExecResult, error) {
		return ExecResult{Output: "WPA handshake: AA:BB:CC:DD:EE:01"}, nil
	}
	hw := func(string) bool { return true }
	// intrusive + wifi exploitation-attended + no operator -> not_assessable
	rr := Run(c, args, EngagementCtx{HardwarePresent: hw, HumanPresent: false}, fake)
	if rr.Status != StatusNotAssessable {
		t.Fatalf("unattended deauth = %v, want not_assessable", rr.Status)
	}
	// attended, unapproved -> require_approval
	rr = Run(c, args, EngagementCtx{HardwarePresent: hw, HumanPresent: true}, fake)
	if rr.Status != StatusRefused || rr.Decision.Action != ActRequireApproval {
		t.Fatalf("attended-unapproved deauth = %v/%v, want refused/require_approval", rr.Status, gateActionName(rr.Decision.Action))
	}
	// attended + approved -> runs, captures, offers pivot
	rr = Run(c, args, EngagementCtx{HardwarePresent: hw, HumanPresent: true, ApprovalGranted: func(string, string) bool { return true }}, fake)
	if rr.Status != StatusFound || len(rr.Findings) == 0 || len(rr.Findings[0].Pivots) != 1 {
		t.Fatalf("approved deauth = %v; %+v", rr.Status, rr.Findings)
	}
}
