package capability

import (
	"fmt"
	"regexp"
	"strings"
)

// wifi.go implements Category C (Wi-Fi Security). Every capability is
// hardware-dependent (an 802.11 monitor-mode adapter) and ATTENDED-ONLY: the
// survey and WPS checks are read-only/attended; the deauth-assisted handshake
// capture is intrusive/approval (it disrupts clients). A missing monitor-mode
// adapter makes a capability not_assessable via the HardwarePresent seam — the
// profile's rule, "never claim a hardware-dependent test ran when it did not,"
// enforced structurally. No live network host is targeted (it is a radio
// survey), so TargetInput is empty.

var ifaceRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

func validIface(v string) (string, error) {
	if !ifaceRe.MatchString(v) {
		return "", fmt.Errorf("not a valid interface name %q", v)
	}
	return v, nil
}

func ifaceInput() []Input {
	return []Input{{
		Name:        "iface",
		Description: "Monitor-mode wireless interface (e.g. wlan0mon)",
		Required:    true,
		Validate:    validIface,
	}}
}

// wifiAdapterPrereq makes a capability not_assessable when no monitor-mode radio
// is present. Mirrors btAdapterPrereq.
func wifiAdapterPrereq() Prereq {
	return Prereq{
		Kind:   PrereqHardware,
		Detail: "an 802.11 monitor-mode adapter must be attached and usable",
		Check: func(ec EngagementCtx) (bool, string) {
			if ec.HardwarePresent == nil {
				return true, "" // unknown here; the tool fails cleanly if absent
			}
			if ec.HardwarePresent("wifi-monitor") {
				return true, ""
			}
			return false, "no 802.11 monitor-mode adapter present: Wi-Fi assessment not_assessable (never a fake pass)"
		},
	}
}

// WifiCapabilities returns the Category C capabilities.
func WifiCapabilities() []*Capability {
	return []*Capability{
		{
			ID: "wifi.survey", ToolName: "wifi_survey", Discipline: "wifi", Category: "C",
			Title:       "Wireless environment survey",
			Description: "Discover APs/clients and read encryption posture (airodump-ng). Read-only, attended, hardware-dependent.",
			Inputs:      ifaceInput(), TargetInput: "", Effect: ReadOnly, Mode: Attended,
			Prereqs: []Prereq{wifiAdapterPrereq()},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"airodump-ng", in["iface"]}, nil
			},
			Normalize: normalizeWifiSurvey,
		},
		{
			ID: "wifi.wps_assess", ToolName: "wifi_wps_assess", Discipline: "wifi", Category: "C",
			Title:       "WPS exposure check",
			Description: "Identify WPS-enabled access points and lock state (wash). Read-only, attended, hardware-dependent.",
			Inputs:      ifaceInput(), TargetInput: "", Effect: ReadOnly, Mode: Attended,
			Prereqs: []Prereq{wifiAdapterPrereq()},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"wash", "-i", in["iface"]}, nil
			},
			Normalize: normalizeWPS,
		},
		{
			ID: "wifi.deauth_handshake", ToolName: "wifi_deauth_handshake", Discipline: "wifi", Category: "C",
			Title:       "Deauth-assisted handshake capture",
			Description: "Capture a WPA handshake, forcing a reauth with a targeted deauth. INTRUSIVE (disrupts clients): attended + approval, authorised scope only; a captured handshake offers an offline-cracking pivot.",
			Inputs: []Input{
				{Name: "iface", Description: "Monitor-mode interface", Required: true, Validate: validIface},
				{Name: "bssid", Description: "Target AP BSSID (authorised)", Required: true, Validate: validateBTAddr},
			},
			TargetInput: "", Effect: Intrusive, Mode: Approval,
			Prereqs: []Prereq{wifiAdapterPrereq(), {Kind: PrereqDevice, Detail: "an authorised target AP in scope"}},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"airodump-ng", "--bssid", in["bssid"], "-w", "/tmp/hs", in["iface"]}, nil
			},
			Normalize: normalizeHandshake,
		},
	}
}

var bssidRe = regexp.MustCompile(`([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}`)

// normalizeWifiSurvey flags weak-encryption APs from an airodump survey.
func normalizeWifiSurvey(raw ExecResult, in map[string]string) ([]Finding, error) {
	var fs []Finding
	for _, line := range strings.Split(raw.Output, "\n") {
		if !bssidRe.MatchString(line) {
			continue
		}
		up := strings.ToUpper(line)
		switch {
		case strings.Contains(up, "OPN"):
			fs = append(fs, Finding{Severity: "high", Status: StatusFound, Confidence: "tool-asserted",
				Title: "Open (unencrypted) Wi-Fi network", Detail: strings.TrimSpace(line),
				Evidence: []Evidence{{Kind: "output-excerpt", Detail: strings.TrimSpace(line)}}})
		case strings.Contains(up, "WEP"):
			fs = append(fs, Finding{Severity: "high", Status: StatusFound, Confidence: "tool-asserted",
				Title: "WEP Wi-Fi network (broken encryption)", Detail: strings.TrimSpace(line),
				Evidence: []Evidence{{Kind: "output-excerpt", Detail: strings.TrimSpace(line)}}})
		}
	}
	if len(fs) == 0 {
		return []Finding{{Severity: "info", Status: StatusClean, Confidence: "tool-asserted",
			Title: "No open/WEP networks observed in survey"}}, nil
	}
	return fs, nil
}

// normalizeWPS flags WPS-enabled, unlocked APs (wash output).
func normalizeWPS(raw ExecResult, in map[string]string) ([]Finding, error) {
	var fs []Finding
	for _, line := range strings.Split(raw.Output, "\n") {
		if !bssidRe.MatchString(line) {
			continue
		}
		// wash lists WPS-enabled APs; the lock column is a standalone Yes/No.
		locked := false
		for _, f := range strings.Fields(line) {
			if strings.EqualFold(f, "Yes") {
				locked = true
				break
			}
		}
		if locked {
			continue // WPS present but locked — not readily attackable
		}
		fs = append(fs, Finding{Severity: "medium", Status: StatusFound, Confidence: "tool-asserted",
			Title: "WPS-enabled access point (unlocked)", Detail: strings.TrimSpace(line),
			Evidence: []Evidence{{Kind: "output-excerpt", Detail: strings.TrimSpace(line)}}})
	}
	return fs, nil
}

// normalizeHandshake reports a captured WPA handshake and offers a cracking pivot.
func normalizeHandshake(raw ExecResult, in map[string]string) ([]Finding, error) {
	out := raw.Output + "\n" + raw.Stderr
	if !strings.Contains(strings.ToLower(out), "wpa handshake") {
		return []Finding{{Severity: "info", Status: StatusClean, Confidence: "validated",
			Title: "No WPA handshake captured"}}, nil
	}
	return []Finding{{
		Severity: "medium", Status: StatusFound, Confidence: "validated",
		Title:    "WPA handshake captured",
		Detail:   "a 4-way handshake was captured for offline analysis",
		Evidence: []Evidence{{Kind: "command", Detail: "airodump-ng (handshake)"}},
		Pivots:   exploitationPivot("captured handshake — offline cracking is a separate, approved step (offer only)"),
	}}, nil
}
