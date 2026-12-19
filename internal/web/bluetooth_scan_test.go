package web

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/wireless"
)

const testBTDevice = "AA:BB:CC:DD:EE:FF"

// fakeSidecar answers by command and records what it was asked to run.
type fakeSidecar struct {
	ran  []string
	fail map[string]bool // keyed by a word in the command
}

func (f *fakeSidecar) exec(cmd string, _ int) (string, int, error) {
	f.ran = append(f.ran, cmd)
	for word := range f.fail {
		if strings.Contains(cmd, word) {
			return "", -1, errors.New("sidecar error")
		}
	}
	switch {
	case strings.Contains(cmd, "hciconfig "):
		return "", 0, nil
	case strings.HasSuffix(cmd, " lescan"):
		return "LE Scan ...\n11:22:33:44:55:66 Tag\n", 124, nil
	case strings.HasSuffix(cmd, " scan"):
		return "Scanning ...\n\t22:22:33:44:55:66\tSpeaker\n", 0, nil
	case wireless.IsGATTCommand(cmd):
		return "attr handle = 0x0001, end grp handle = 0xffff uuid: 1800\n" + wireless.GATTComplete + "\n", 0, nil
	case strings.Contains(cmd, " info "):
		return "\tLMP Version: 2.0\n\tFeatures: 0xff\n\t\t<encryption>\n", 0, nil
	}
	return "", 1, nil
}

func runBT(t *testing.T, f *fakeSidecar, edit func(*scanSession)) *ScanRecord {
	t.Helper()
	s := newTestServer(t, &config.Config{})
	sess := &scanSession{id: "bt", scanDir: t.TempDir(), specialists: []string{"D"}, specialistMode: "attended",
		bluetoothAdapter: "hci0", record: &ScanRecord{ID: "bt"}}
	if edit != nil {
		edit(sess)
	}
	s.runBluetoothAssessmentWith(sess, true, f.exec)
	return sess.record
}

func TestBluetoothScanDiscoversClassicAndBLE(t *testing.T) {
	f := &fakeSidecar{}
	rec := runBT(t, f, nil)
	if len(f.ran) != 4 || f.ran[0] != "hciconfig hci0 reset" || f.ran[1] != "hciconfig hci0 up" ||
		f.ran[2] != "hcitool -i hci0 scan" || f.ran[3] != "timeout --signal=INT 10 hcitool -i hci0 lescan" {
		t.Fatalf("commands = %q", f.ran)
	}
	want := map[string]string{"1801": "completed", "1802": "completed", "1803": "not_selected", "1804": "not_selected", "1805": "completed", "1806": "completed", "1807": "completed"}
	for k, v := range want {
		if rec.PhaseStatus[k] != v {
			t.Errorf("phase %s = %q, want %q", k, rec.PhaseStatus[k], v)
		}
	}
	if len(rec.Vulns) != 2 {
		t.Errorf("findings = %+v, want one Classic and one BLE", rec.Vulns)
	}
}

func TestBluetoothDeviceChecksFollowOperatorChoices(t *testing.T) {
	ran := func(f *fakeSidecar, word string) bool { return strings.Contains(strings.Join(f.ran, "\n"), word) }
	for _, tc := range []struct {
		name               string
		owned, approved    bool
		machine            bool
		mode               string
		wantGATT, wantPair string
	}{
		{"owned", true, false, false, "attended", "completed", "not_selected"},
		{"owned and approved", true, true, false, "attended", "completed", "completed"},
		{"not confirmed as owned", false, true, false, "attended", "not_applicable", "not_applicable"},
		{"started by a token", true, true, true, "attended", "not_applicable", "not_applicable"},
		{"passive mode", true, true, false, "passive", "not_applicable", "not_applicable"},
	} {
		f := &fakeSidecar{}
		rec := runBT(t, f, func(s *scanSession) {
			s.bluetoothDevice, s.bluetoothDeviceOwned, s.bluetoothPairingApproved = testBTDevice, tc.owned, tc.approved
			s.machineOrigin, s.specialistMode = tc.machine, tc.mode
		})
		if rec.PhaseStatus["1803"] != tc.wantGATT || rec.PhaseStatus["1804"] != tc.wantPair {
			t.Errorf("%s: GATT %q pairing %q, want %q %q", tc.name, rec.PhaseStatus["1803"], rec.PhaseStatus["1804"], tc.wantGATT, tc.wantPair)
		}
		if ran(f, wireless.GATTCommand) != (tc.wantGATT == "completed") || ran(f, " info ") != (tc.wantPair == "completed") {
			t.Errorf("%s: ran %q", tc.name, f.ran)
		}
	}
}

func TestBluetoothScanResetsAdapterBeforeDiscovery(t *testing.T) {
	// The adapter is cycled before any discovery command runs.
	f := &fakeSidecar{}
	runBT(t, f, nil)
	if len(f.ran) < 2 || f.ran[0] != "hciconfig hci0 reset" || f.ran[1] != "hciconfig hci0 up" {
		t.Fatalf("adapter not cycled before discovery: %q", f.ran)
	}

	// A failed reset is best-effort: discovery still runs and completes.
	f2 := &fakeSidecar{fail: map[string]bool{"hciconfig": true}}
	rec := runBT(t, f2, nil)
	if !strings.Contains(strings.Join(f2.ran, "\n"), "hcitool -i hci0 scan") {
		t.Errorf("a failed reset must not skip discovery: %q", f2.ran)
	}
	if rec.PhaseStatus["1801"] != "completed" {
		t.Errorf("discovery should complete after a failed reset: %q", rec.PhaseStatus["1801"])
	}
}

func TestBluetoothScanReportsGaps(t *testing.T) {
	rec := runBT(t, &fakeSidecar{fail: map[string]bool{"lescan": true}}, nil)
	if rec.PhaseStatus["1802"] != "completed" || !strings.Contains(rec.PhaseReasons["1802"], "BLE discovery did not complete") {
		t.Errorf("a missing BLE half must be stated: %q %q", rec.PhaseStatus["1802"], rec.PhaseReasons["1802"])
	}
	rec = runBT(t, &fakeSidecar{fail: map[string]bool{"hcitool": true}}, nil)
	for _, k := range []string{"1801", "1802", "1805", "1806"} {
		if rec.PhaseStatus[k] != "not_applicable" {
			t.Errorf("dead adapter: phase %s = %q", k, rec.PhaseStatus[k])
		}
	}
}

func TestValidateBluetoothDevice(t *testing.T) {
	ok := ScanRequest{BluetoothAdapter: "hci0", BluetoothDevice: " aa:bb:cc:dd:ee:ff ", BluetoothDeviceOwned: true}
	if err := validateBluetoothDevice(&ok); err != nil || ok.BluetoothDevice != testBTDevice {
		t.Errorf("valid request: %v, %q", err, ok.BluetoothDevice)
	}
	if err := validateBluetoothDevice(&ScanRequest{}); err != nil {
		t.Errorf("no device requested: %v", err)
	}
	for name, r := range map[string]ScanRequest{
		"approval without a device": {BluetoothAdapter: "hci0", BluetoothPairingApproved: true},
		"not owned":                 {BluetoothAdapter: "hci0", BluetoothDevice: testBTDevice},
		"no adapter":                {BluetoothDevice: testBTDevice, BluetoothDeviceOwned: true},
		"injection":                 {BluetoothAdapter: "hci0", BluetoothDevice: testBTDevice + ";id", BluetoothDeviceOwned: true},
	} {
		if validateBluetoothDevice(&r) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestWirelessAgentRejectsMalformedGATT(t *testing.T) {
	for cmd, want := range map[string]int{
		"ble-gatt -i hci0 -b " + testBTDevice + "; id": http.StatusBadRequest,
		"ble-gattx": http.StatusForbidden,
	} {
		w := httptest.NewRecorder()
		handleWirelessAgentExec(w, httptest.NewRequest(http.MethodPost, "/api/wireless/exec", strings.NewReader(`{"command":"`+cmd+`"}`)))
		if w.Code != want {
			t.Errorf("%q: HTTP %d, want %d", cmd, w.Code, want)
		}
	}
}
