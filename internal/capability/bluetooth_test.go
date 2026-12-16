package capability

import (
	"strings"
	"testing"
)

// btPolicy returns a policy whose bluetooth discipline is exploitation-attended,
// matching profiles.yaml.
func btPolicy() EngagementPolicy {
	return EngagementPolicy{}.WithExploitation(map[string]string{"bluetooth": "attended"})
}

func hw(present bool) func(string) bool { return func(string) bool { return present } }

const sampleHcitoolScan = "Scanning ...\n\tAA:BB:CC:DD:EE:FF\tMyPhone\n\t11:22:33:44:55:66\t\n"

func TestBTCapsRegistered(t *testing.T) {
	for _, id := range []string{"bluetooth.hci_scan", "bluetooth.gatt_enum", "bluetooth.pairing_assess"} {
		if _, ok := ByID(id); !ok {
			t.Errorf("%s not registered", id)
		}
	}
	if _, ok := ByToolName("bt_pairing_assess"); !ok {
		t.Error("bt_pairing_assess not resolvable by tool name")
	}
}

func TestBTScanNoAdapterIsNotAssessable(t *testing.T) {
	c, _ := ByID("bluetooth.hci_scan")
	fake := func(string, []string) (ExecResult, error) { return ExecResult{Output: "SHOULD NOT RUN"}, nil }
	rr := Run(c, map[string]string{"adapter": "hci0"}, EngagementCtx{HumanPresent: true, Policy: btPolicy(), HardwarePresent: hw(false)}, fake)
	if rr.Status != StatusNotAssessable {
		t.Fatalf("no-adapter status = %v, want not_assessable", rr.Status)
	}
}

func TestBTScanMissingAdapterFailsClosed(t *testing.T) {
	c, _ := ByID("bluetooth.hci_scan")
	fake := func(string, []string) (ExecResult, error) { return ExecResult{Output: "SHOULD NOT RUN"}, nil }
	// No adapter input at all: required-input validation must reject before the
	// gate/exec — fail closed (error), never a pass, never an execution.
	rr := Run(c, nil, EngagementCtx{HumanPresent: true, Policy: btPolicy(), HardwarePresent: hw(true)}, fake)
	if rr.Status != StatusError {
		t.Fatalf("missing-adapter status = %v, want error (fail closed on required input)", rr.Status)
	}
}

func TestBTScanHCIDownIsNotAssessable(t *testing.T) {
	c, _ := ByID("bluetooth.hci_scan")
	fake := func(string, []string) (ExecResult, error) {
		return ExecResult{Output: "", Stderr: "Can't open device hci0: No such device", ExitCode: 1}, nil
	}
	rr := Run(c, map[string]string{"adapter": "hci0"}, EngagementCtx{HumanPresent: true, Policy: btPolicy(), HardwarePresent: hw(true)}, fake)
	if rr.Status != StatusNotAssessable {
		t.Fatalf("hci-down status = %v, want not_assessable; %+v", rr.Status, rr.Findings)
	}
}

func TestBTScanAdapterButUnattendedIsNotAssessable(t *testing.T) {
	c, _ := ByID("bluetooth.hci_scan")
	fake := func(string, []string) (ExecResult, error) { return ExecResult{Output: sampleHcitoolScan}, nil }
	rr := Run(c, map[string]string{"adapter": "hci0"}, EngagementCtx{HumanPresent: false, Policy: btPolicy(), HardwarePresent: hw(true)}, fake)
	if rr.Status != StatusNotAssessable {
		t.Fatalf("unattended status = %v, want not_assessable (attended-only)", rr.Status)
	}
}

func TestBTScanAttendedWithAdapterRuns(t *testing.T) {
	c, _ := ByID("bluetooth.hci_scan")
	var gotArgv []string
	fake := func(_ string, argv []string) (ExecResult, error) { gotArgv = argv; return ExecResult{Output: sampleHcitoolScan}, nil }
	rr := Run(c, map[string]string{"adapter": "hci1"}, EngagementCtx{HumanPresent: true, Policy: btPolicy(), HardwarePresent: hw(true)}, fake)
	if rr.Status != StatusFound {
		t.Fatalf("attended+adapter status = %v, want found; %+v", rr.Status, rr.Findings)
	}
	if len(rr.Findings) != 2 {
		t.Fatalf("got %d devices, want 2: %+v", len(rr.Findings), rr.Findings)
	}
	// The selected adapter must reach the tool argv: hcitool -i hci1 scan.
	joined := strings.Join(gotArgv, " ")
	if !strings.Contains(joined, "-i hci1") {
		t.Fatalf("selected adapter not in argv: %v", gotArgv)
	}
}

func TestBTScanRejectsBadAdapter(t *testing.T) {
	c, _ := ByID("bluetooth.hci_scan")
	fake := func(string, []string) (ExecResult, error) { return ExecResult{Output: "x"}, nil }
	rr := Run(c, map[string]string{"adapter": "wlan0; rm -rf /"}, EngagementCtx{HumanPresent: true, Policy: btPolicy(), HardwarePresent: hw(true)}, fake)
	if rr.Status != StatusError {
		t.Fatalf("bad adapter status = %v, want error (validation reject)", rr.Status)
	}
}

func TestBTGattRejectsBadAddr(t *testing.T) {
	c, _ := ByID("bluetooth.gatt_enum")
	fake := func(string, []string) (ExecResult, error) { return ExecResult{Output: "x"}, nil }
	rr := Run(c, map[string]string{"adapter": "hci0", "mac": "not-a-mac"}, EngagementCtx{HumanPresent: true, Policy: btPolicy(), HardwarePresent: hw(true)}, fake)
	if rr.Status != StatusError {
		t.Fatalf("bad addr status = %v, want error (validation reject)", rr.Status)
	}
}

func TestBTPairingIntrusiveGate(t *testing.T) {
	c, _ := ByID("bluetooth.pairing_assess")
	weak := "Requesting information ...\n\tBD Address: AA:BB:CC:DD:EE:FF\n\tLMP Version: 4.0\n\tFeatures: 0xff\n"
	fake := func(string, []string) (ExecResult, error) { return ExecResult{Output: weak}, nil }
	args := map[string]string{"adapter": "hci0", "mac": "AA:BB:CC:DD:EE:FF"}

	// unattended -> not_assessable (exploitation is attended-by-default)
	rr := Run(c, args, EngagementCtx{HumanPresent: false, Policy: btPolicy(), HardwarePresent: hw(true)}, fake)
	if rr.Status != StatusNotAssessable {
		t.Fatalf("intrusive unattended = %v, want not_assessable", rr.Status)
	}
	// attended but unapproved -> refused (approval required); must NOT execute
	rr = Run(c, args, EngagementCtx{HumanPresent: true, Policy: btPolicy(), HardwarePresent: hw(true)}, fake)
	if rr.Status != StatusRefused || rr.Decision.Action != ActRequireApproval {
		t.Fatalf("intrusive unapproved = %v / %v, want refused/require_approval", rr.Status, gateActionName(rr.Decision.Action))
	}
	// attended + approved -> runs; weak LMP (no SSP) -> medium
	approved := EngagementCtx{HumanPresent: true, Policy: btPolicy(), HardwarePresent: hw(true),
		ApprovalGranted: func(string, string) bool { return true }}
	rr = Run(c, args, approved, fake)
	if rr.Status != StatusFound {
		t.Fatalf("intrusive approved = %v, want found; %+v", rr.Status, rr.Findings)
	}
	if rr.Findings[0].Severity != "medium" || !strings.Contains(rr.Findings[0].Title, "Weak") {
		t.Errorf("weak pairing finding = %+v", rr.Findings[0])
	}
}

func TestBTPairingDeclaredIntrusiveApproval(t *testing.T) {
	c, _ := ByID("bluetooth.pairing_assess")
	if c.Effect != Intrusive || c.Mode != Approval {
		t.Fatalf("pairing effect/mode = %v/%v, want intrusive/approval", c.Effect, c.Mode)
	}
}

func TestNormalizeGATT(t *testing.T) {
	out := ExecResult{Output: "attr handle: 0x0001, end grp handle: 0x0005 uuid: 00001800-0000\nattr handle: 0x0006 uuid: 00001801-0000\n"}
	fs, _ := normalizeGATT(out, map[string]string{"adapter": "hci0", "mac": "AA:BB:CC:DD:EE:FF"})
	if len(fs) != 1 || !strings.Contains(fs[0].Title, "2 GATT") {
		t.Fatalf("gatt findings = %+v", fs)
	}
}
