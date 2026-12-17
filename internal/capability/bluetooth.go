package capability

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/wireless"
)

// bluetooth.go implements Category D (Bluetooth & BLE Security) — a
// HARDWARE-DEPENDENT, ATTENDED-ONLY discipline. Discovery/enumeration are
// read-only but attended (they need a local adapter and an operator); the
// pairing/encryption assessment is intrusive and approval-gated. The gate
// guarantees the brief's rule structurally: a Bluetooth capability NEVER
// auto-fires — with no adapter it is not_assessable, unattended it is
// not_assessable, and the intrusive one additionally needs explicit approval.
// Every capability targets a device/environment, not an IP host, so TargetInput
// is empty and the live-vs-lab network gate does not apply.
//
// SKILL: internal/tools/skills/data/custom/assessing-bluetooth-and-ble-security.

// btAddrRe matches a Bluetooth device address AA:BB:CC:DD:EE:FF.
var btAddrRe = regexp.MustCompile(`^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$`)

// btHCIRe matches an HCI adapter id (hci0, hci1, …).
var btHCIRe = regexp.MustCompile(`^hci\d+$`)

func validateBTAddr(v string) (string, error) {
	if hasMeta(v) {
		return "", fmt.Errorf("illegal characters in bluetooth address %q", v)
	}
	if !btAddrRe.MatchString(v) {
		return "", fmt.Errorf("not a valid Bluetooth address (AA:BB:CC:DD:EE:FF): %q", v)
	}
	return strings.ToUpper(v), nil
}

func validateBTHCI(v string) (string, error) {
	if hasMeta(v) {
		return "", fmt.Errorf("illegal characters in HCI adapter id %q", v)
	}
	if !btHCIRe.MatchString(v) {
		return "", fmt.Errorf("not a valid HCI adapter id (hci0, hci1, …): %q", v)
	}
	return strings.ToLower(v), nil
}

// btAdapterPrereq is the shared hardware requirement: a Bluetooth/BLE adapter.
// When the host wires EngagementCtx.HardwarePresent, an absent adapter yields
// not_assessable; otherwise the requirement is declared and the tool fails
// cleanly.
func btAdapterPrereq() Prereq {
	return Prereq{
		Kind:   PrereqHardware,
		Detail: "a local Bluetooth/BLE adapter is required",
		Check: func(ec EngagementCtx) (bool, string) {
			if ec.HardwarePresent == nil {
				return true, "" // unknown here; rely on the tool to fail cleanly
			}
			if ec.HardwarePresent("bluetooth") {
				return true, ""
			}
			return false, "no Bluetooth/BLE adapter is reachable from this scan; run the Bluetooth discipline on its own with an adapter selected"
		},
	}
}

// btAdapterInput is the REQUIRED HCI adapter every Bluetooth capability binds
// to. The operator picks it on the discipline page (or the model supplies it
// from the engagement context); a missing/invalid adapter fails closed at
// input validation — the capability can never fire against an unnamed adapter.
func btAdapterInput() Input {
	return Input{
		Name:        "adapter",
		Description: "HCI adapter to use (hci0, hci1, …) — the operator-selected Bluetooth adapter",
		Required:    true,
		Validate:    validateBTHCI,
	}
}

func btAddrInput() []Input {
	return []Input{btAdapterInput(), {
		Name:        "mac",
		Description: "Target Bluetooth device address (AA:BB:CC:DD:EE:FF)",
		Required:    true,
		Validate:    validateBTAddr,
	}}
}

// BLEScanSeconds bounds the BLE advertising scan.
const BLEScanSeconds = 10

// BluetoothCapabilities returns the Category D capabilities.
func BluetoothCapabilities() []*Capability {
	return []*Capability{
		{
			ID: "bluetooth.hci_scan", ToolName: "bt_hci_scan", Discipline: "bluetooth", Category: "D",
			Title:       "Bluetooth Classic device discovery",
			Description: "Discover in-range, discoverable Bluetooth Classic devices via an inquiry scan (hcitool -i <hci> scan) on the operator-selected HCI adapter. Does not see BLE-only devices. Attended; needs a local adapter.",
			Inputs:      []Input{btAdapterInput()}, TargetInput: "", Effect: ReadOnly, Mode: Attended,
			Prereqs: []Prereq{btAdapterPrereq()},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"hcitool", "-i", in["adapter"], "scan"}, nil
			},
			Normalize: normalizeBTScan,
		},
		{
			ID: "bluetooth.le_scan", ToolName: "bt_le_scan", Discipline: "bluetooth", Category: "D",
			Title:       "BLE device discovery",
			Description: "Discover in-range Bluetooth Low Energy devices that are advertising (hcitool -i <hci> lescan, time-bounded) on the operator-selected HCI adapter. No connection is made. Attended; needs a local adapter.",
			Inputs:      []Input{btAdapterInput()}, TargetInput: "", Effect: ReadOnly, Mode: Attended,
			Prereqs: []Prereq{btAdapterPrereq()},
			Adapter: func(in map[string]string) ([]string, error) {
				// lescan runs until interrupted. It must get SIGINT: the default
				// SIGTERM kills it before it flushes, which loses every result.
				return []string{"timeout", "--signal=INT", strconv.Itoa(BLEScanSeconds), "hcitool", "-i", in["adapter"], "lescan"}, nil
			},
			Normalize: normalizeBLEScan,
		},
		{
			ID: "bluetooth.gatt_enum", ToolName: "bt_gatt_enum", Discipline: "bluetooth", Category: "D",
			Title:       "GATT service & characteristic enumeration",
			Description: "List a BLE device's GATT primary services and characteristics with the sidecar's built-in read-only client (ble-gatt) on the operator-selected HCI adapter. Connects without pairing; never writes. Attended; needs a local adapter and a device the operator confirmed as owned.",
			Inputs:      btAddrInput(), TargetInput: "", DeviceInput: "mac", Effect: ReadOnly, Mode: Attended,
			Prereqs: []Prereq{btAdapterPrereq(), {Kind: PrereqDevice, Detail: "a reachable BLE device the operator confirmed as owned"}},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{wireless.GATTCommand, "-i", in["adapter"], "-b", in["mac"]}, nil
			},
			Normalize: normalizeGATT,
		},
		{
			ID: "bluetooth.pairing_assess", ToolName: "bt_pairing_assess", Discipline: "bluetooth", Category: "D",
			Title:       "Pairing & encryption assessment",
			Description: "Assess a Bluetooth Classic device's pairing posture by establishing a baseband connection and reading its features (hcitool -i <hci> info <mac>) on the operator-selected HCI adapter. INTRUSIVE: attended, approval-gated and limited to a device the operator confirmed as owned; never auto-fires.",
			Inputs:      btAddrInput(), TargetInput: "", DeviceInput: "mac", Effect: Intrusive, Mode: Approval,
			Prereqs: []Prereq{btAdapterPrereq(), {Kind: PrereqDevice, Detail: "a reachable device the operator confirmed as owned, authorised for an active pairing probe"}},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"hcitool", "-i", in["adapter"], "info", in["mac"]}, nil
			},
			Normalize: normalizePairing,
		},
	}
}

// btNotAssessable is the outcome of a run that did not actually complete. Every
// normalizer below requires POSITIVE evidence of completion (the tool's own
// header or end marker) before it may return a clean result, so an unknown
// failure text can never read as "no issues".
func btNotAssessable(title, detail, cmd string) []Finding {
	return []Finding{{
		Severity: "info", Status: StatusNotAssessable, Confidence: "needs-review",
		Title: title, Detail: detail,
		Evidence: []Evidence{{Kind: "command", Detail: cmd}},
	}}
}

// btFirstLine condenses tool output to one short line for a failure reason.
func btFirstLine(raw ExecResult) string {
	for _, l := range strings.Split(raw.Output+"\n"+raw.Stderr, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			if r := []rune(l); len(r) > 200 {
				l = string(r[:200])
			}
			return l
		}
	}
	return "no output"
}

func btAdapterFailed(raw ExecResult, in map[string]string, cmd string) []Finding {
	return btNotAssessable("Bluetooth adapter "+in["adapter"]+" not usable",
		"the scan did not run to completion ("+btFirstLine(raw)+"); check that the adapter is UP and not busy, or pick another one", cmd)
}

func btDeviceFailed(raw ExecResult, in map[string]string, cmd string) []Finding {
	return btNotAssessable("Could not assess Bluetooth device "+in["mac"],
		"the check did not run to completion ("+btFirstLine(raw)+"); the device may be off, out of range, refusing connections or of another Bluetooth type", cmd)
}

// normalizeBTScan parses "hcitool scan" output ("<MAC>\t<name>" lines).
func normalizeBTScan(raw ExecResult, in map[string]string) ([]Finding, error) {
	cmd := "hcitool -i " + in["adapter"] + " scan"
	if raw.ExitCode != 0 || !strings.Contains(raw.Output, "Scanning") || wireless.BTHCIDown(raw.Output+" "+raw.Stderr) {
		return btAdapterFailed(raw, in, cmd), nil
	}
	return btDeviceFindings(wireless.ParseHCIScan(raw.Output), "Bluetooth device discovered: ", cmd), nil
}

// normalizeBLEScan parses "hcitool lescan" output. The scan is ended by
// `timeout`, so exit 124 is the normal outcome, and hcitool may print "Disable
// scan failed" while stopping; the "LE Scan" header is what proves it started.
func normalizeBLEScan(raw ExecResult, in map[string]string) ([]Finding, error) {
	cmd := "hcitool -i " + in["adapter"] + " lescan"
	if (raw.ExitCode != 0 && raw.ExitCode != 124) || !strings.Contains(raw.Output, "LE Scan") {
		return btAdapterFailed(raw, in, cmd), nil
	}
	return btDeviceFindings(wireless.ParseLEScan(raw.Output), "BLE device advertising: ", cmd), nil
}

func btDeviceFindings(devs []wireless.BTDevice, prefix, cmd string) []Finding {
	var fs []Finding
	for _, d := range devs {
		fs = append(fs, Finding{
			Severity: "info", Status: StatusFound, Confidence: "tool-asserted",
			Title: prefix + d.MAC, Detail: d.Name,
			Evidence: []Evidence{{Kind: "command", Detail: cmd}},
		})
	}
	return fs
}

// normalizeGATT summarises the services and characteristics ble-gatt listed.
func normalizeGATT(raw ExecResult, in map[string]string) ([]Finding, error) {
	cmd := wireless.GATTCommand + " -i " + in["adapter"] + " -b " + in["mac"]
	if raw.ExitCode != 0 || !strings.Contains(raw.Output, wireless.GATTComplete) {
		return btDeviceFailed(raw, in, cmd), nil
	}
	services, chars, writable := wireless.CountGATT(raw.Output)
	if services == 0 {
		return nil, nil
	}
	return []Finding{{
		Severity: "info", Status: StatusFound, Confidence: "tool-asserted",
		Title: fmt.Sprintf("Enumerated %d GATT service(s) and %d characteristic(s) on %s", services, chars, in["mac"]),
		Detail: fmt.Sprintf("The device lists its GATT table to an unpaired client. %d characteristic(s) declare a write property; "+
			"whether a write needs pairing was not tested, because this check never writes.", writable),
		Evidence: []Evidence{{Kind: "command", Detail: cmd}, {Kind: "output-excerpt", Detail: raw.Output}},
	}}, nil
}

// normalizePairing reads the pairing posture from hcitool info. hcitool prints
// the Secure Simple Pairing feature bit as "<simple pairing>". Absence only
// means something when the feature list was actually printed.
func normalizePairing(raw ExecResult, in map[string]string) ([]Finding, error) {
	cmd := "hcitool -i " + in["adapter"] + " info " + in["mac"]
	low := strings.ToLower(raw.Output)
	if raw.ExitCode != 0 || !strings.Contains(low, "lmp version") || !strings.Contains(low, "features") {
		return btDeviceFailed(raw, in, cmd), nil
	}
	f := Finding{
		Severity: "info", Status: StatusFound, Confidence: "tool-asserted",
		Title:    "Bluetooth pairing features read from " + in["mac"],
		Detail:   "The device supports Secure Simple Pairing. Whether it enforces it was not tested.",
		Evidence: []Evidence{{Kind: "command", Detail: cmd}, {Kind: "output-excerpt", Detail: raw.Output}},
	}
	if !strings.Contains(low, "simple pairing") {
		f.Severity = "medium"
		f.Title = "Weak Bluetooth pairing posture on " + in["mac"]
		f.Detail = "The device's feature list does not include Secure Simple Pairing, so it can only use legacy PIN pairing."
	}
	return []Finding{f}, nil
}
