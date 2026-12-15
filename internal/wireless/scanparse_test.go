package wireless

import "testing"

// Synthetic `iw dev scan` output (no real networks) covering the posture cases.
const iwScanFixture = `BSS 00:11:22:33:44:01(on wlan0)
	freq: 2412.0
	signal: -40.00 dBm
	capability: ESS (0x0411)
	SSID: OpenGuest
	DS Parameter set: channel 1
BSS 00:11:22:33:44:02(on wlan0)
	freq: 2437.0
	signal: -55.00 dBm
	capability: ESS Privacy (0x0411)
	SSID: OldWEPNet
	DS Parameter set: channel 6
BSS 00:11:22:33:44:03(on wlan0) -- associated
	freq: 2462.0
	signal: -47.00 dBm
	capability: ESS Privacy (0x1411)
	SSID: HomeWPA2
	DS Parameter set: channel 11
	RSN:	 * Version: 1
		 * Group cipher: CCMP
		 * Pairwise ciphers: CCMP
		 * Authentication suites: PSK
		 * Capabilities: 1-PTKSA-RC 1-GTKSA-RC (0x0000)
	WPS:	 * Version: 1.0
		 * Wi-Fi Protected Setup State: 2 (Configured)
BSS 00:11:22:33:44:04(on wlan0)
	freq: 5180.0
	signal: -60.00 dBm
	capability: ESS Privacy (0x1511)
	SSID: SecureWPA3
	RSN:	 * Version: 1
		 * Group cipher: CCMP
		 * Pairwise ciphers: CCMP
		 * Authentication suites: SAE
		 * Capabilities: MFP-required (0x00c0)
BSS 00:11:22:33:44:05(on wlan0)
	freq: 2412.0
	signal: -66.00 dBm
	capability: ESS Privacy (0x0411)
	SSID: LegacyWPA
	DS Parameter set: channel 1
	WPA:	 * Version: 1
		 * Group cipher: TKIP
		 * Pairwise ciphers: TKIP
		 * Authentication suites: PSK
BSS 00:11:22:33:44:06(on wlan0)
	freq: 2412.0
	signal: -70.00 dBm
	capability: ESS Privacy (0x0411)
	SSID:
	DS Parameter set: channel 1
	RSN:	 * Version: 1
		 * Group cipher: CCMP
		 * Pairwise ciphers: CCMP
		 * Authentication suites: PSK SAE
		 * Capabilities: MFP-capable (0x0080)
`

func apByBSSID(aps []AP, bssid string) *AP {
	for i := range aps {
		if aps[i].BSSID == bssid {
			return &aps[i]
		}
	}
	return nil
}

func TestParseIWScan(t *testing.T) {
	aps := ParseIWScan(iwScanFixture)
	if len(aps) != 6 {
		t.Fatalf("expected 6 APs, got %d", len(aps))
	}

	checks := []struct {
		bssid    string
		security string
		band     string
		channel  int
		pmf      string
		wps      bool
		hidden   bool
	}{
		{"00:11:22:33:44:01", "Open", "2.4GHz", 1, "none", false, false},
		{"00:11:22:33:44:02", "WEP", "2.4GHz", 6, "none", false, false},
		{"00:11:22:33:44:03", "WPA2", "2.4GHz", 11, "none", true, false},
		{"00:11:22:33:44:04", "WPA3", "5GHz", 36, "required", false, false},
		{"00:11:22:33:44:05", "WPA", "2.4GHz", 1, "none", false, false},
		{"00:11:22:33:44:06", "WPA2/WPA3", "2.4GHz", 1, "capable", false, true},
	}
	for _, c := range checks {
		ap := apByBSSID(aps, c.bssid)
		if ap == nil {
			t.Errorf("%s: not parsed", c.bssid)
			continue
		}
		if ap.Security != c.security {
			t.Errorf("%s security = %q, want %q", c.bssid, ap.Security, c.security)
		}
		if ap.Band != c.band {
			t.Errorf("%s band = %q, want %q", c.bssid, ap.Band, c.band)
		}
		if ap.Channel != c.channel {
			t.Errorf("%s channel = %d, want %d", c.bssid, ap.Channel, c.channel)
		}
		if ap.PMF != c.pmf {
			t.Errorf("%s pmf = %q, want %q", c.bssid, ap.PMF, c.pmf)
		}
		if ap.WPS != c.wps {
			t.Errorf("%s wps = %v, want %v", c.bssid, ap.WPS, c.wps)
		}
		if ap.Hidden != c.hidden {
			t.Errorf("%s hidden = %v, want %v", c.bssid, ap.Hidden, c.hidden)
		}
	}
}

func TestAssess(t *testing.T) {
	aps := ParseIWScan(iwScanFixture)
	fs := Assess(aps)

	// Index findings by bssid+code for assertions.
	has := func(bssid, code, sev string) bool {
		for _, f := range fs {
			if f.BSSID == bssid && f.Code == code {
				if sev != "" && f.Severity != sev {
					t.Errorf("%s/%s severity = %q, want %q", bssid, code, f.Severity, sev)
				}
				return true
			}
		}
		return false
	}

	if !has("00:11:22:33:44:01", "wifi-open", "medium") {
		t.Error("open network not flagged")
	}
	if !has("00:11:22:33:44:02", "wifi-wep", "critical") {
		t.Error("WEP not flagged critical")
	}
	if !has("00:11:22:33:44:03", "wifi-wps", "high") {
		t.Error("unlocked WPS not flagged high")
	}
	if !has("00:11:22:33:44:03", "wifi-no-pmf", "medium") {
		t.Error("WPA2 PSK without PMF not flagged")
	}
	if !has("00:11:22:33:44:05", "wifi-wpa1", "high") {
		t.Error("legacy WPA not flagged high")
	}
	if !has("00:11:22:33:44:05", "wifi-tkip", "medium") {
		t.Error("TKIP not flagged")
	}
	if !has("00:11:22:33:44:06", "wifi-hidden", "info") {
		t.Error("hidden SSID not flagged")
	}

	// WPA3-SAE with PMF required should produce NO posture weakness findings.
	for _, f := range fs {
		if f.BSSID == "00:11:22:33:44:04" && f.Severity != "info" {
			t.Errorf("secure WPA3 AP got a weakness finding: %s/%s (%s)", f.Code, f.Severity, f.Title)
		}
	}
}
