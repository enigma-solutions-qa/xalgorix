package wireless

import (
	"strconv"
	"strings"
)

// scanparse.go turns `iw dev <iface> scan` output into structured access
// points. The facts of a Wi-Fi posture assessment (encryption, cipher, auth,
// WPS, PMF) come from here — deterministically from the radio — not from the
// model. The model later narrates and recommends; it never invents posture.

// AP is one access point seen in an RF scan, with the fields a posture
// assessment needs.
type AP struct {
	BSSID     string   `json:"bssid"`
	SSID      string   `json:"ssid"`   // "" when hidden
	Hidden    bool     `json:"hidden"` // SSID not broadcast
	Channel   int      `json:"channel"`
	Band      string   `json:"band"` // "2.4GHz" | "5GHz" | "6GHz"
	FreqMHz   float64  `json:"freq_mhz"`
	SignalDBm float64  `json:"signal_dbm"`
	Privacy   bool     `json:"privacy"`  // Privacy capability bit set
	Security  string   `json:"security"` // Open|WEP|WPA|WPA2|WPA3|WPA2/WPA3|...-Enterprise
	Group     string   `json:"group_cipher,omitempty"`
	Pairwise  []string `json:"pairwise_ciphers,omitempty"`
	AKM       []string `json:"akm,omitempty"` // PSK, SAE, EAP, ...
	WPS       bool     `json:"wps"`
	WPSLocked bool     `json:"wps_locked"`
	PMF       string   `json:"pmf"` // none|capable|required
}

// ParseIWScan parses `iw dev <iface> scan` output into APs.
func ParseIWScan(out string) []AP {
	var aps []AP
	var cur *AP
	section := "" // current one-tab IE section: rsn|wpa|wps|""
	hasRSN, hasWPA := false, false

	flush := func() {
		if cur == nil {
			return
		}
		cur.Security = deriveSecurity(cur, hasRSN, hasWPA)
		cur.Hidden = cur.SSID == ""
		aps = append(aps, *cur)
	}

	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)

		if strings.HasPrefix(line, "BSS ") {
			flush()
			cur = &AP{}
			section, hasRSN, hasWPA = "", false, false
			// "BSS aa:bb:cc:dd:ee:ff(on wlan0) -- associated"
			rest := strings.TrimPrefix(line, "BSS ")
			if i := strings.IndexAny(rest, "( \t"); i >= 0 {
				rest = rest[:i]
			}
			cur.BSSID = strings.ToLower(strings.TrimSpace(rest))
			continue
		}
		if cur == nil {
			continue
		}

		// One-tab IE section headers switch context; deeper lines belong to it.
		indent := len(line) - len(strings.TrimLeft(line, "\t"))
		if indent == 1 {
			switch {
			case strings.HasPrefix(trimmed, "RSN:"):
				section, hasRSN = "rsn", true
				continue
			case strings.HasPrefix(trimmed, "WPA:"):
				section, hasWPA = "wpa", true
				continue
			case strings.HasPrefix(trimmed, "WPS:"):
				section = "wps"
				continue
			default:
				section = ""
				// fall through to parse one-tab scalar fields below
			}
		}

		switch {
		case strings.HasPrefix(trimmed, "freq:"):
			cur.FreqMHz = parseFloat(afterColon(trimmed))
			cur.Band, cur.Channel = bandAndChannel(cur.FreqMHz, cur.Channel)
		case strings.HasPrefix(trimmed, "signal:"):
			cur.SignalDBm = parseFloat(strings.TrimSpace(strings.TrimSuffix(afterColon(trimmed), "dBm")))
		case strings.HasPrefix(trimmed, "capability:"):
			cur.Privacy = strings.Contains(trimmed, "Privacy")
		case strings.HasPrefix(trimmed, "SSID:"):
			cur.SSID = cleanSSID(afterColon(trimmed))
		case strings.HasPrefix(trimmed, "DS Parameter set: channel"):
			cur.Channel = parseInt(strings.TrimSpace(strings.TrimPrefix(trimmed, "DS Parameter set: channel")))
		case section == "rsn" || section == "wpa":
			parseCipherAuth(cur, trimmed)
		case section == "wps":
			if strings.Contains(trimmed, "Wi-Fi Protected Setup State") {
				cur.WPS = true
			}
			if strings.Contains(strings.ToLower(trimmed), "ap setup locked") &&
				(strings.Contains(trimmed, "0x01") || strings.Contains(strings.ToLower(trimmed), "true")) {
				cur.WPSLocked = true
			}
		}
	}
	flush()
	return aps
}

func parseCipherAuth(ap *AP, trimmed string) {
	switch {
	case strings.HasPrefix(trimmed, "* Group cipher:"):
		ap.Group = strings.TrimSpace(afterColon(trimmed))
	case strings.HasPrefix(trimmed, "* Pairwise ciphers:"):
		for _, c := range strings.Fields(afterColon(trimmed)) {
			ap.Pairwise = appendUnique(ap.Pairwise, c)
		}
	case strings.HasPrefix(trimmed, "* Authentication suites:"):
		for _, a := range strings.Fields(afterColon(trimmed)) {
			ap.AKM = appendUnique(ap.AKM, normalizeAKM(a))
		}
	case strings.HasPrefix(trimmed, "* Capabilities:"):
		if strings.Contains(trimmed, "MFP-required") {
			ap.PMF = "required"
		} else if strings.Contains(trimmed, "MFP-capable") && ap.PMF == "" {
			ap.PMF = "capable"
		}
	}
}

// deriveSecurity classifies the AP's encryption from its IEs + privacy bit.
func deriveSecurity(ap *AP, hasRSN, hasWPA bool) string {
	if ap.PMF == "" {
		ap.PMF = "none"
	}
	sae := containsStr(ap.AKM, "SAE")
	psk := containsStr(ap.AKM, "PSK")
	eap := containsStr(ap.AKM, "EAP")

	ent := ""
	if eap {
		ent = "-Enterprise"
	}
	switch {
	case hasRSN && sae && psk:
		return "WPA2/WPA3" + ent // transition mode
	case hasRSN && sae:
		return "WPA3" + ent
	case hasRSN && hasWPA:
		return "WPA/WPA2" + ent
	case hasRSN:
		return "WPA2" + ent
	case hasWPA:
		return "WPA" + ent
	case ap.Privacy:
		return "WEP"
	default:
		return "Open"
	}
}

func bandAndChannel(freq float64, existing int) (string, int) {
	ch := existing
	switch {
	case freq >= 2400 && freq < 2500:
		if ch == 0 {
			ch = int((freq - 2407) / 5)
			if freq == 2484 {
				ch = 14
			}
		}
		return "2.4GHz", ch
	case freq >= 5000 && freq < 5900:
		if ch == 0 {
			ch = int((freq - 5000) / 5)
		}
		return "5GHz", ch
	case freq >= 5925 && freq < 7125:
		if ch == 0 {
			ch = int((freq-5950)/5) + 1
		}
		return "6GHz", ch
	}
	return "", ch
}

func normalizeAKM(a string) string {
	up := strings.ToUpper(a)
	switch {
	case strings.Contains(up, "SAE"):
		return "SAE"
	case strings.Contains(up, "PSK"):
		return "PSK"
	case strings.Contains(up, "EAP") || strings.Contains(up, "802.1X") || strings.Contains(up, "1X"):
		return "EAP"
	}
	return a
}

func afterColon(s string) string {
	if i := strings.Index(s, ":"); i >= 0 {
		return strings.TrimSpace(s[i+1:])
	}
	return ""
}

func cleanSSID(s string) string {
	// iw escapes non-printables as \xNN; keep the raw-ish text, trim nothing
	// meaningful. An all-blank SSID means hidden.
	return strings.TrimSpace(s)
}

func parseFloat(s string) float64 {
	f, _ := strconv.ParseFloat(strings.TrimSpace(s), 64)
	return f
}

func parseInt(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

func appendUnique(xs []string, v string) []string {
	v = strings.TrimSpace(v)
	if v == "" || containsStr(xs, v) {
		return xs
	}
	return append(xs, v)
}

func containsStr(xs []string, v string) bool {
	for _, x := range xs {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}
