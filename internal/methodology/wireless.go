package methodology

// WirelessPhases is the Wi-Fi/Bluetooth discipline's assessment methodology. It
// REPLACES the 22-phase web methodology for discipline C (wifi-bluetooth-security):
// the web phases (recon, injection, SSRF, …) do not apply to an RF environment.
//
//	W1-W3  passive posture pass — read-only, run automatically
//	W4-W5  active validation    — attended, only on explicit per-BSSID approval
//	W6     Bluetooth            — where a radio is present
//	W7     reporting
//
// IDs are 1-based and local to this list (a wireless scan's current_phase and
// phase_status map into W1-W7, never the web 1-22).
var WirelessPhases = []PhaseDefinition{
	{ID: 1, Name: "RF Environment Discovery", Description: "Passive scan of nearby access points and clients: SSID/BSSID, channel, band, signal strength"},
	{ID: 2, Name: "Wi-Fi Security Posture", Description: "Per-AP encryption, cipher and authentication: open/WEP/WPA/WPA2/WPA3, CCMP/TKIP, PSK/SAE/Enterprise, PMF, WPS"},
	{ID: 3, Name: "Client & Exposure Analysis", Description: "Deauth/handshake-capture exposure (PMF off), hidden SSIDs, probe leakage, evil-twin surface — read-only"},
	{ID: 4, Name: "Active Validation (attended)", Description: "Operator-approved active tests per BSSID: WPS PIN, handshake/PMKID capture, deauthentication"},
	{ID: 5, Name: "Credential Recovery (attended)", Description: "Operator-approved offline cracking of captured material against a supplied wordlist"},
	{ID: 6, Name: "Bluetooth Assessment", Description: "Bluetooth/BLE discovery and device/service posture where a radio is present"},
	{ID: 7, Name: "Reporting", Description: "Findings, posture summary and remediation guidance"},
}

// WirelessPhaseCount is the fixed number of wireless methodology phases.
const WirelessPhaseCount = 7

// WirelessPhaseName returns the W-phase name for id, or "" if out of range.
func WirelessPhaseName(id int) string {
	if id < 1 || id > len(WirelessPhases) {
		return ""
	}
	return WirelessPhases[id-1].Name
}
