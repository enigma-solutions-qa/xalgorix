package capability

import (
	"fmt"
	"regexp"
	"strings"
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
			return false, "no Bluetooth/BLE adapter present on the host"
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

// BluetoothCapabilities returns the Category D capabilities.
func BluetoothCapabilities() []*Capability {
	return []*Capability{
		{
			ID: "bluetooth.hci_scan", ToolName: "bt_hci_scan", Discipline: "bluetooth", Category: "D",
			Title:       "Bluetooth device discovery",
			Description: "Discover in-range Bluetooth Classic devices via an inquiry scan (hcitool -i <hci> scan) on the operator-selected HCI adapter. Attended; needs a local adapter.",
			Inputs:      []Input{btAdapterInput()}, TargetInput: "", Effect: ReadOnly, Mode: Attended,
			Prereqs: []Prereq{btAdapterPrereq()},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"hcitool", "-i", in["adapter"], "scan"}, nil
			},
			Normalize: normalizeBTScan,
		},
		{
			ID: "bluetooth.gatt_enum", ToolName: "bt_gatt_enum", Discipline: "bluetooth", Category: "D",
			Title:       "GATT service & characteristic enumeration",
			Description: "Enumerate a BLE device's GATT primary services (gatttool -i <hci> -b <mac> --primary) on the operator-selected HCI adapter. Attended; needs a local adapter and a target device.",
			Inputs:      btAddrInput(), TargetInput: "", Effect: ReadOnly, Mode: Attended,
			Prereqs: []Prereq{btAdapterPrereq(), {Kind: PrereqDevice, Detail: "a reachable target BLE device"}},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"gatttool", "-i", in["adapter"], "-b", in["mac"], "--primary"}, nil
			},
			Normalize: normalizeGATT,
		},
		{
			ID: "bluetooth.pairing_assess", ToolName: "bt_pairing_assess", Discipline: "bluetooth", Category: "D",
			Title:       "Pairing & encryption assessment",
			Description: "Assess a device's pairing/bonding and encryption posture by establishing a baseband connection (hcitool -i <hci> info <mac>) on the operator-selected HCI adapter. INTRUSIVE: attended and approval-gated; never auto-fires.",
			Inputs:      btAddrInput(), TargetInput: "", Effect: Intrusive, Mode: Approval,
			Prereqs: []Prereq{btAdapterPrereq(), {Kind: PrereqDevice, Detail: "a reachable target device, authorised for an active pairing probe"}},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"hcitool", "-i", in["adapter"], "info", in["mac"]}, nil
			},
			Normalize: normalizePairing,
		},
	}
}

// btHCIUnusable reports whether tool output indicates the selected HCI adapter
// is DOWN/absent/blocked rather than a completed run. Such a run is reported
// not_assessable — never a false "clean".
func btHCIUnusable(raw ExecResult) bool {
	if raw.Err != nil {
		return false // execution errors are handled as StatusError by Run
	}
	l := strings.ToLower(raw.Output + " " + raw.Stderr)
	for _, sig := range []string{
		"can't open device", "device is not available", "no such device",
		"network is down", "input/output error", "operation not possible due to rf-kill",
		"device or resource busy", "not powered", "host is down",
	} {
		if strings.Contains(l, sig) {
			return true
		}
	}
	return false
}

func btNotAssessable(in map[string]string, cmd string) Finding {
	return Finding{
		Severity: "info", Status: StatusNotAssessable, Confidence: "needs-review",
		Title:    "Bluetooth adapter " + in["adapter"] + " not usable",
		Detail:   "the selected HCI adapter is DOWN, absent or blocked — bring it UP (hciconfig " + in["adapter"] + " up) or pick another adapter; the test did not run",
		Evidence: []Evidence{{Kind: "command", Detail: cmd}},
	}
}

// normalizeBTScan parses "hcitool scan" output ("<MAC>\t<name>" lines).
func normalizeBTScan(raw ExecResult, in map[string]string) ([]Finding, error) {
	if btHCIUnusable(raw) {
		return []Finding{btNotAssessable(in, "hcitool -i "+in["adapter"]+" scan")}, nil
	}
	var fs []Finding
	for _, line := range strings.Split(raw.Output, "\n") {
		l := strings.TrimSpace(line)
		fields := strings.Fields(l)
		if len(fields) == 0 || !btAddrRe.MatchString(fields[0]) {
			continue
		}
		mac := strings.ToUpper(fields[0])
		name := strings.TrimSpace(strings.TrimPrefix(l, fields[0]))
		fs = append(fs, Finding{
			Severity: "info", Status: StatusFound, Confidence: "tool-asserted",
			Title:    "Bluetooth device discovered: " + mac,
			Detail:   name,
			Evidence: []Evidence{{Kind: "command", Detail: "hcitool -i " + in["adapter"] + " scan"}},
		})
	}
	return fs, nil
}

// normalizeGATT counts enumerated GATT primary services and flags that the
// device exposes an attack surface.
func normalizeGATT(raw ExecResult, in map[string]string) ([]Finding, error) {
	if btHCIUnusable(raw) {
		return []Finding{btNotAssessable(in, "gatttool --primary")}, nil
	}
	n := 0
	for _, line := range strings.Split(raw.Output, "\n") {
		if strings.Contains(strings.ToLower(line), "attr handle") || strings.Contains(strings.ToLower(line), "uuid:") {
			n++
		}
	}
	if n == 0 {
		return nil, nil
	}
	return []Finding{{
		Severity: "info", Status: StatusFound, Confidence: "tool-asserted",
		Title:    fmt.Sprintf("Enumerated %d GATT primary service(s) on %s", n, in["mac"]),
		Detail:   "BLE GATT attack surface present; review characteristic read/write permissions",
		Evidence: []Evidence{{Kind: "command", Detail: "gatttool --primary"}},
	}}, nil
}

// normalizePairing flags weak pairing/encryption posture from an hcitool info
// baseband connection (e.g. a device advertising no Secure Simple Pairing).
func normalizePairing(raw ExecResult, in map[string]string) ([]Finding, error) {
	if btHCIUnusable(raw) {
		return []Finding{btNotAssessable(in, "hcitool info")}, nil
	}
	low := strings.ToLower(raw.Output)
	if strings.TrimSpace(raw.Output) == "" {
		return nil, nil
	}
	sev := "info"
	title := "Bluetooth pairing/encryption posture assessed for " + in["mac"]
	detail := "baseband connection established; review remote features for SSP/encryption support"
	// A device lacking Secure Simple Pairing in its LMP features is a weak posture.
	if strings.Contains(low, "lmp") && !strings.Contains(low, "secure simple pairing") {
		sev = "medium"
		title = "Weak Bluetooth pairing posture on " + in["mac"]
		detail = "remote LMP features do not advertise Secure Simple Pairing (legacy pairing / MITM-exposed)"
	}
	return []Finding{{
		Severity: sev, Status: StatusFound, Confidence: "tool-asserted",
		Title: title, Detail: detail,
		Evidence: []Evidence{{Kind: "command", Detail: "hcitool info"}},
	}}, nil
}
