package capability

import (
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/specialist"
	"github.com/xalgord/xalgorix/v4/internal/wireless"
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
	fake := func(_ string, argv []string) (ExecResult, error) {
		gotArgv = argv
		return ExecResult{Output: sampleHcitoolScan}, nil
	}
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
	approved := EngagementCtx{HumanPresent: true, Policy: btPolicy(), HardwarePresent: hw(true), DeviceOwned: owns("AA:BB:CC:DD:EE:FF"),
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

func owns(mac string) func(string, string) bool {
	return func(_, addr string) bool { return addr == mac }
}

const btMAC = "AA:BB:CC:DD:EE:FF"

func btRun(t *testing.T, id string, ec EngagementCtx, r ExecResult) (RunResult, []string) {
	t.Helper()
	c, ok := ByID(id)
	if !ok {
		t.Fatalf("%s not registered", id)
	}
	var argv []string
	rr := Run(c, map[string]string{"adapter": "hci0", "mac": btMAC}, ec, func(_ string, a []string) (ExecResult, error) {
		argv = a
		return r, nil
	})
	return rr, argv
}

func btAttended(owned bool) EngagementCtx {
	ec := EngagementCtx{HumanPresent: true, Policy: btPolicy(), HardwarePresent: hw(true),
		ApprovalGranted: func(string, string) bool { return true }}
	if owned {
		ec.DeviceOwned = owns(btMAC)
	}
	return ec
}

// A device nobody confirmed as owned must never be contacted.
func TestBTDeviceChecksNeedOwnedDevice(t *testing.T) {
	other := btAttended(false)
	other.DeviceOwned = owns("11:22:33:44:55:66")
	for _, id := range []string{"bluetooth.gatt_enum", "bluetooth.pairing_assess"} {
		for name, ec := range map[string]EngagementCtx{"nobody asked": btAttended(false), "other device": other} {
			rr, argv := btRun(t, id, ec, ExecResult{Output: "SHOULD NOT RUN"})
			if rr.Status != StatusNotAssessable || argv != nil {
				t.Errorf("%s / %s: status=%v argv=%v, want not_assessable and no execution", id, name, rr.Status, argv)
			}
		}
	}
}

// A run that failed, in words we know or not, is never reported as clean.
func TestBTFailuresAreNeverClean(t *testing.T) {
	cases := map[string][]ExecResult{
		"bluetooth.hci_scan": {
			{}, {Output: "Can't open HCI socket.: Address family not supported by protocol"},
			{Output: "Scanning ...\nInquiry failed: Device or resource busy"}, {Output: "Scanning ...", ExitCode: 1},
		},
		"bluetooth.le_scan": {
			{}, {ExitCode: 124}, {Output: "Set scan parameters failed: Input/output error", ExitCode: 1},
		},
		"bluetooth.gatt_enum": {
			{}, {Stderr: "connect error: Connection refused (111)", ExitCode: 1},
			{Output: "attr handle = 0x0001, end grp handle = 0x0005 uuid: 1800\n"}, // partial
		},
		"bluetooth.pairing_assess": {
			{}, {Output: "Can't create connection: Connection timed out", ExitCode: 1},
			{Output: "Requesting information ..."}, {Output: "\tLMP Version: 5.3"}, // no feature list
		},
	}
	for id, outs := range cases {
		for _, out := range outs {
			if rr, _ := btRun(t, id, btAttended(true), out); rr.Status != StatusNotAssessable {
				t.Errorf("%s with %+v: status=%v, want not_assessable", id, out, rr.Status)
			}
		}
	}
}

func TestBTPairingRecognisesHcitoolFeatureName(t *testing.T) {
	modern := "\tLMP Version: 5.3 (0xc)\n\tFeatures page 0: 0xff\n\t\t<encryption> <simple pairing>\n"
	rr, argv := btRun(t, "bluetooth.pairing_assess", btAttended(true), ExecResult{Output: modern})
	if rr.Status != StatusFound || rr.Findings[0].Severity != "info" {
		t.Fatalf("modern device = %v %+v, want an info finding", rr.Status, rr.Findings)
	}
	if got := strings.Join(argv, " "); got != "hcitool -i hci0 info "+btMAC {
		t.Errorf("argv = %q", got)
	}
}

func TestBLEScan(t *testing.T) {
	out := "LE Scan ...\n11:22:33:44:55:66 (unknown)\n11:22:33:44:55:66 Tag\nDisable scan failed: Input/output error\n"
	rr, argv := btRun(t, "bluetooth.le_scan", btAttended(false), ExecResult{Output: out, ExitCode: 124})
	if rr.Status != StatusFound || len(rr.Findings) != 1 || rr.Findings[0].Detail != "Tag" {
		t.Fatalf("le scan = %v %+v", rr.Status, rr.Findings)
	}
	if !wireless.IsSimpleRadioCommand(strings.Join(argv, " ")) {
		t.Errorf("the sidecar would reject %v", argv)
	}
	if rr, _ := btRun(t, "bluetooth.le_scan", btAttended(false), ExecResult{Output: "LE Scan ...\n", ExitCode: 124}); rr.Status != StatusClean {
		t.Errorf("empty completed scan = %v, want clean", rr.Status)
	}
}

func TestBTGattFinding(t *testing.T) {
	out := "attr handle = 0x0001, end grp handle = 0x0005 uuid: 1800\n" +
		"handle = 0x0002, char properties = 0x0a, char value handle = 0x0003, uuid = 2a00\n" + wireless.GATTComplete + "\n"
	rr, argv := btRun(t, "bluetooth.gatt_enum", btAttended(true), ExecResult{Output: out})
	if rr.Status != StatusFound || !strings.Contains(rr.Findings[0].Title, "1 GATT service(s) and 1 characteristic(s)") {
		t.Fatalf("gatt = %v %+v", rr.Status, rr.Findings)
	}
	if _, _, err := wireless.ParseGATTCommand(strings.Join(argv, " ")); err != nil {
		t.Errorf("the sidecar would reject %v: %v", argv, err)
	}
}

// The catalog and the implementation must list the same capabilities.
func TestProfileDCapabilitiesMatch(t *testing.T) {
	cat, err := specialist.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	d, _ := cat.Lookup("D")
	if len(d.Capabilities) != len(BluetoothCapabilities()) {
		t.Errorf("profile D lists %d capabilities, implementation has %d", len(d.Capabilities), len(BluetoothCapabilities()))
	}
	for _, ref := range d.Capabilities {
		c, ok := ByID(ref.ID)
		if !ok || c.ToolName != ref.Tool || c.Effect.String() != ref.Effect || c.Mode.String() != ref.Mode {
			t.Errorf("%s drifted from its implementation", ref.ID)
		}
	}
}
