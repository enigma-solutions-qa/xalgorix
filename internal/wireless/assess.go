package wireless

import (
	"fmt"
	"strings"
)

// assess.go derives Wi-Fi posture findings (methodology phases W2 security
// posture, W3 client/exposure) from parsed APs. Everything here is read-only
// and factual — it reports what the radio observed, never an active-attack
// result. Severities follow common engagement conventions.

// Finding is one posture observation about an AP.
type Finding struct {
	BSSID          string `json:"bssid"`
	SSID           string `json:"ssid"`
	Severity       string `json:"severity"` // critical|high|medium|low|info
	Code           string `json:"code"`     // stable short id, e.g. "wifi-wep"
	Title          string `json:"title"`
	Detail         string `json:"detail"`
	Recommendation string `json:"recommendation"`
}

// Assess returns the posture findings for a set of APs, plus a one-line summary.
func Assess(aps []AP) []Finding {
	var fs []Finding
	for _, ap := range aps {
		label := apLabel(ap)
		base := func(sev, code, title, detail, rec string) Finding {
			return Finding{BSSID: ap.BSSID, SSID: ap.SSID, Severity: sev, Code: code, Title: title, Detail: detail, Recommendation: rec}
		}

		switch {
		case ap.Security == "Open":
			fs = append(fs, base("medium", "wifi-open",
				"Open (unencrypted) network",
				fmt.Sprintf("%s broadcasts with no link-layer encryption; all traffic is in the clear and any client can be passively captured.", label),
				"Require WPA2-PSK (CCMP) at minimum, or WPA3-SAE. If a captive-portal guest network is intended, isolate it and still prefer WPA3/OWE."))
		case ap.Security == "WEP":
			fs = append(fs, base("critical", "wifi-wep",
				"WEP encryption (trivially broken)",
				fmt.Sprintf("%s uses WEP, which is recoverable in minutes with passive capture + statistical attacks.", label),
				"Replace with WPA2-CCMP or WPA3-SAE immediately. WEP provides no meaningful protection."))
		case strings.HasPrefix(ap.Security, "WPA") && !strings.Contains(ap.Security, "WPA2") && !strings.Contains(ap.Security, "WPA3"):
			fs = append(fs, base("high", "wifi-wpa1",
				"Legacy WPA/TKIP (deprecated)",
				fmt.Sprintf("%s offers only the original WPA (TKIP), which is deprecated and susceptible to known attacks.", label),
				"Move to WPA2-CCMP or WPA3-SAE and disable TKIP."))
		}

		if ap.Group == "TKIP" || containsStr(ap.Pairwise, "TKIP") {
			fs = append(fs, base("medium", "wifi-tkip",
				"TKIP cipher in use",
				fmt.Sprintf("%s negotiates the deprecated TKIP cipher.", label),
				"Configure CCMP (AES) only; remove TKIP from allowed ciphers."))
		}

		if ap.WPS {
			if ap.WPSLocked {
				fs = append(fs, base("low", "wifi-wps-locked",
					"WPS enabled (locked)",
					fmt.Sprintf("%s advertises WPS; it reports a locked state, which slows but does not categorically prevent PIN attacks.", label),
					"Disable WPS entirely unless actively needed."))
			} else {
				fs = append(fs, base("high", "wifi-wps",
					"WPS PIN enabled",
					fmt.Sprintf("%s advertises WPS with no lock; the 8-digit PIN is brute-forceable (Pixie-Dust / online PIN) to recover the PSK.", label),
					"Disable WPS. It is the most common way a strong WPA2 PSK is bypassed."))
			}
		}

		// PMF off on a protected PSK network → deauth + handshake capture are possible.
		if (strings.Contains(ap.Security, "WPA2") || strings.Contains(ap.Security, "WPA3")) &&
			containsStr(ap.AKM, "PSK") && ap.PMF == "none" {
			fs = append(fs, base("medium", "wifi-no-pmf",
				"Management frames unprotected (PMF off)",
				fmt.Sprintf("%s does not enforce 802.11w; clients can be deauthenticated to force a 4-way-handshake capture for offline cracking.", label),
				"Enable PMF (802.11w) as required. WPA3-SAE mandates it."))
		}

		// WPA2-only recommendation (no WPA3 offered).
		if ap.Security == "WPA2" || ap.Security == "WPA2-Enterprise" {
			fs = append(fs, base("info", "wifi-no-wpa3",
				"WPA2 without WPA3",
				fmt.Sprintf("%s offers WPA2 but not WPA3.", label),
				"Where clients support it, enable WPA3-SAE (transition mode) for forward secrecy and PMF."))
		}

		if ap.Hidden {
			fs = append(fs, base("info", "wifi-hidden",
				"Hidden SSID",
				fmt.Sprintf("BSSID %s does not broadcast its SSID.", ap.BSSID),
				"Treat hiding the SSID as obscurity, not a control; clients still leak it in probe requests."))
		}
	}
	return fs
}

func apLabel(ap AP) string {
	if ap.SSID != "" {
		return fmt.Sprintf("SSID %q (%s)", ap.SSID, ap.BSSID)
	}
	return fmt.Sprintf("BSSID %s (hidden)", ap.BSSID)
}

// Summary returns a one-line rollup of the scan for the report/UI header.
func Summary(aps []AP, fs []Finding) string {
	sev := map[string]int{}
	for _, f := range fs {
		sev[f.Severity]++
	}
	bands := map[string]int{}
	for _, ap := range aps {
		if ap.Band != "" {
			bands[ap.Band]++
		}
	}
	return fmt.Sprintf("%d APs (%s); findings: %d critical, %d high, %d medium, %d low, %d info",
		len(aps), bandBreakdown(bands), sev["critical"], sev["high"], sev["medium"], sev["low"], sev["info"])
}

func bandBreakdown(b map[string]int) string {
	var parts []string
	for _, band := range []string{"2.4GHz", "5GHz", "6GHz"} {
		if n := b[band]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d×%s", n, band))
		}
	}
	if len(parts) == 0 {
		return "no band data"
	}
	return strings.Join(parts, ", ")
}
