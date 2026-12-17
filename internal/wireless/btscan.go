package wireless

import (
	"fmt"
	"regexp"
	"strings"
)

// btscan.go parses and assesses Bluetooth Classic inquiry-scan output for the
// Bluetooth/BLE discipline (D) deterministic discovery pass. Read-only
// derivation over what the radio observed — no pairing, no connection.

// btMACRe matches a Bluetooth device address AA:BB:CC:DD:EE:FF.
var btMACRe = regexp.MustCompile(`(?i)^([0-9a-f]{2}:){5}[0-9a-f]{2}$`)

// BTDevice is one device that answered a Bluetooth inquiry scan.
type BTDevice struct {
	MAC  string
	Name string
}

// ParseHCIScan parses `hcitool [-i hciX] scan` output ("<MAC>\t<name>" lines
// after the "Scanning ..." header). Devices with empty names are kept (a blank
// name is itself a posture signal).
func ParseHCIScan(out string) []BTDevice {
	var devs []BTDevice
	seen := map[string]bool{}
	for _, d := range parseBTLines(out) {
		if !seen[d.MAC] {
			seen[d.MAC] = true
			devs = append(devs, d)
		}
	}
	return devs
}

// ParseLEScan parses `hcitool lescan` output. hcitool prints one line per
// advertising report, so a device usually appears twice: once as "(unknown)"
// and once with its name. The named line wins.
func ParseLEScan(out string) []BTDevice {
	var devs []BTDevice
	index := map[string]int{}
	for _, d := range parseBTLines(out) {
		if d.Name == "(unknown)" {
			d.Name = ""
		}
		if i, ok := index[d.MAC]; ok {
			if devs[i].Name == "" {
				devs[i].Name = d.Name
			}
			continue
		}
		index[d.MAC] = len(devs)
		devs = append(devs, d)
	}
	return devs
}

// parseBTLines returns every "<MAC> <name>" line in order, duplicates included.
func parseBTLines(out string) []BTDevice {
	var devs []BTDevice
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || !btMACRe.MatchString(fields[0]) {
			continue
		}
		devs = append(devs, BTDevice{MAC: strings.ToUpper(fields[0]), Name: strings.Join(fields[1:], " ")})
	}
	return devs
}

// BTHCIDown reports whether hcitool/hcitool-class output indicates the adapter
// is unusable (DOWN, absent, or blocked) rather than a completed scan that
// found nothing. Such a run is not assessable, never "clean".
func BTHCIDown(out string) bool {
	l := strings.ToLower(out)
	for _, sig := range []string{
		"can't open device", "can't open hci socket", "device is not available", "no such device",
		"network is down", "input/output error", "operation not possible due to rf-kill",
		"device or resource busy", "not powered",
	} {
		if strings.Contains(l, sig) {
			return true
		}
	}
	return false
}

// AssessBT derives posture findings from the devices an inquiry scan observed.
// A device answering a Classic inquiry is in DISCOVERABLE mode — an exposure
// worth recording; an unnamed device is noted separately. Everything here is a
// direct observation (verified by the scan itself), never an exploit claim.
func AssessBT(devs []BTDevice) []Finding {
	var out []Finding
	for _, d := range devs {
		sev := "info"
		title := "Bluetooth device in discoverable mode"
		detail := fmt.Sprintf("Device %s answered a Bluetooth Classic inquiry scan, i.e. it is in discoverable mode and visible to any in-range observer.", d.MAC)
		if d.Name == "" {
			sev = "low"
			title = "Discoverable Bluetooth device with no friendly name"
			detail += " The device does not advertise a friendly name, which hampers inventory and can indicate an unconfigured or embedded device."
		} else {
			detail += fmt.Sprintf(" Friendly name: %q.", d.Name)
		}
		out = append(out, Finding{
			Code:     "bt-discoverable",
			Severity: sev,
			Title:    title,
			Detail:   detail + " Pairing/encryption posture was NOT probed (attended + approval-gated).",
			SSID:     d.Name,
			BSSID:    d.MAC,
			Recommendation: "Disable discoverable mode when not pairing; verify the device is owned and expected in this area; " +
				"assess pairing/encryption attended against owned devices only.",
		})
	}
	return out
}

// AssessLE records BLE exposure as ONE finding. Advertising is how BLE normally
// works and most devices in range belong to someone else, so a finding per
// device would be noise; the inventory lists them.
func AssessLE(devs []BTDevice) []Finding {
	if len(devs) == 0 {
		return nil
	}
	named := 0
	for _, d := range devs {
		if d.Name != "" {
			named++
		}
	}
	return []Finding{{
		Code:     "ble-advertising",
		Severity: "info",
		Title:    "BLE devices advertising in range",
		Detail: fmt.Sprintf("%d BLE device(s) were advertising during the scan, %d of them with a readable name. "+
			"Services and pairing were not tested by discovery.", len(devs), named),
		Recommendation: "Check the inventory for devices you own, then assess those by address.",
	}}
}

// SummaryBT is the one-line human summary of a Bluetooth discovery pass.
func SummaryBT(devs []BTDevice, findings []Finding) string {
	named := 0
	for _, d := range devs {
		if d.Name != "" {
			named++
		}
	}
	return fmt.Sprintf("%d device(s) answered inquiry (%d named), %d posture finding(s)", len(devs), named, len(findings))
}
