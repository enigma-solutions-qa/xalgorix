package web

import (
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/specialist"
)

// scanRunsWirelessMethodology reports whether a scan should be assessed with the
// Wi-Fi/Bluetooth W1-W7 wireless methodology instead of the 22-phase web
// methodology.
//
// The decision is driven by the SELECTED DISCIPLINE, not by the presence of a
// live radio adapter. Historically everything "wireless" was gated on a picked
// adapter (wirelessIface != ""), so in a radio-less environment (e.g. a
// containerized Kali with no radio) a Wi-Fi/Bluetooth scan silently degraded to
// the web methodology and ran web pentest phases. Keying off the discipline
// fixes that: the passive posture pass (W1-W3) runs with no hardware, and the
// active RF phases (W4-W6) are reported as requiring an adapter rather than
// skipped or replaced by web phases.
//
// A picked adapter still forces the wireless methodology on. Selection is matched
// by slug (see specialist.HasWirelessDiscipline), so it holds whether the
// discipline ships combined ("wifi-bluetooth-security") or post-split
// ("wifi-security" / "bluetooth-security") — never hardcoding a catalog letter.
//
// Only EXPLICITLY selected disciplines are consulted, deliberately: the wireless
// path replaces the entire autonomous agent loop, so a scan must not be flipped
// to a passive RF pass by an auto-classifier reacting to the word "wireless" in
// a web target's instruction.
func scanRunsWirelessMethodology(specialists []string, wirelessIface string) bool {
	if strings.TrimSpace(wirelessIface) != "" {
		return true
	}
	if len(specialists) == 0 {
		return false
	}
	cat, err := specialist.Builtin()
	if err != nil || cat == nil {
		return false
	}
	// A pure Bluetooth (D) selection runs the BLUETOOTH methodology instead
	// (bluetooth_scan.go) — it must not fall into the Wi-Fi assessor.
	if cat.HasBluetoothOnlyDiscipline(specialists) {
		return false
	}
	return cat.HasWirelessDiscipline(specialists)
}

// scanRunsBluetoothMethodology reports whether a scan should be assessed with
// the Bluetooth/BLE discipline's (D) deterministic discovery pass instead of
// the web or Wi-Fi methodology. Mirrors scanRunsWirelessMethodology: the
// decision keys off the SELECTED discipline (or a picked HCI adapter), never
// the auto-classifier, so a D scan with no adapter still runs — and honestly
// dispositions — the Bluetooth phases rather than degrading to web phases.
func scanRunsBluetoothMethodology(specialists []string, bluetoothAdapter string) bool {
	if strings.TrimSpace(bluetoothAdapter) != "" {
		return true
	}
	if len(specialists) == 0 {
		return false
	}
	cat, err := specialist.Builtin()
	if err != nil || cat == nil {
		return false
	}
	return cat.HasBluetoothOnlyDiscipline(specialists)
}
