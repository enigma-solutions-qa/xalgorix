package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/tools/reporting"
	"github.com/xalgord/xalgorix/v4/internal/wireless"
)

// wireless_scan.go runs the Wi-Fi/Bluetooth discipline's assessment (methodology
// phases W1-W3, passive). It REPLACES the autonomous web agent loop for a scan
// whose operator picked a radio adapter: the engine's 22-phase methodology is
// web-only, so pointing it at an RF environment produced a web pentest against a
// placeholder target. Instead this runs a deterministic posture assessment:
//
//	W1  RF discovery      — `iw dev <iface> scan` through the wireless sidecar
//	W2  security posture  — encryption / cipher / AKM / WPS / PMF, parsed from IEs
//	W3  client/exposure   — open, WEP, legacy WPA, WPS-PIN, PMF-off, hidden SSID
//
// Everything here is read-only and factual — it reports what the radio observed.
// Active validation (W4-W5: deauth, handshake capture, WPS/PSK cracking) is
// attended and gated separately; it is never run from here.

// runWirelessAssessment performs the passive wireless assessment for sess and
// records its findings on sess.record (and the reporting context) so the shared
// finalize + report path renders them. It broadcasts progress to the live view.
func (s *Server) runWirelessAssessment(sess *scanSession) {
	iface := strings.TrimSpace(sess.wirelessIface)
	agent := strings.TrimSpace(os.Getenv(envWirelessAgent))
	token := os.Getenv(envWirelessToken)

	emit := func(phase int, content string) {
		evt := WSEvent{Type: "message", Content: content, Timestamp: time.Now().Format(time.RFC3339)}
		if phase > 0 {
			evt.CurrentPhase = phase
		}
		if sess.instanceID != "" {
			s.broadcastToInstance(sess.instanceID, evt)
		} else {
			s.broadcast(evt)
		}
	}

	emit(1, fmt.Sprintf("📡 Wireless RF posture assessment (W1–W3, passive) on %s", iface))

	if agent == "" {
		emit(1, "[WIRELESS] No wireless sidecar configured (XALGORIX_WIRELESS_AGENT unset) — no radio reachable from this container. Nothing was scanned; deploy the sidecar with host radio access and retry.")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 70*time.Second)
	defer cancel()
	out, code, err := brokerExec(ctx, agent, token, iface, "iw dev "+iface+" scan", 55)
	if err != nil {
		emit(1, fmt.Sprintf("[WIRELESS] RF scan failed on %s: %v", iface, err))
		return
	}
	if code != 0 {
		emit(1, fmt.Sprintf("[WIRELESS] `iw dev %s scan` exited %d: %s", iface, code, firstLines(out, 4)))
		return
	}

	aps := wireless.ParseIWScan(out)
	findings := wireless.Assess(aps)
	emit(1, "W1 — RF discovery complete: "+wireless.Summary(aps, findings))
	if inv := apInventoryLines(aps); inv != "" {
		emit(1, "Observed access points:\n"+inv)
	}

	// Build vulnerabilities from the posture findings and persist them so the
	// report, the record and the scan-detail API all reflect what was found.
	var vulns []reporting.Vulnerability
	for i, f := range findings {
		vulns = append(vulns, wirelessFindingToVuln(i+1, f, iface))
	}
	if len(vulns) > 0 {
		reporting.SeedVulnsForContext(sess.sctx.ID, vulns)
	}
	for _, v := range vulns {
		vs := vulnToSummary(v)
		vs.SourceScanID = sess.id
		if appendVulnSummaryUnique(&sess.record.Vulns, vs) {
			evt := WSEvent{Type: "vulnerability", Timestamp: time.Now().Format(time.RFC3339), Vulns: []VulnSummary{vs}, CurrentPhase: 2}
			if sess.instanceID != "" {
				s.broadcastToInstance(sess.instanceID, evt)
			} else {
				s.broadcast(evt)
			}
		}
	}

	if len(vulns) == 0 {
		emit(3, "W2–W3 — posture assessment complete: no weaknesses derived from the observed networks.")
	} else {
		emit(3, fmt.Sprintf("W2–W3 — posture assessment complete: %d finding(s) recorded.", len(vulns)))
	}
	emit(3, "W4–W5 (active validation: deauth, handshake/PMKID capture, WPS/PSK cracking) are attended-only and run solely on explicit per-BSSID operator approval — not performed in this passive pass.")

	// Record the wireless methodology disposition (W1-W7) so the UI phase strip
	// and the report render the wireless phases, not the web 22. W1-W3 ran;
	// W4-W5 (active) and W6 (Bluetooth) were not performed in this passive pass.
	sess.record.PhaseStatus = map[string]string{
		"1": "completed",
		"2": "completed",
		"3": "completed",
		"4": "not_selected",
		"5": "not_selected",
		"6": "not_selected",
		"7": "completed",
	}
	sess.record.PhasesWorked = []int{1, 2, 3, 7}
	sess.record.CurrentPhase = 7
	s.saveScanRecordTo(sess.record, sess.scanDir)
}

// wirelessFindingToVuln maps a posture Finding to the reporting Vulnerability
// shape the report/UI consume. The finding is a direct passive observation, so
// it is marked Verified with an observation-based verification method — never an
// exploit claim.
func wirelessFindingToVuln(n int, f wireless.Finding, iface string) reporting.Vulnerability {
	target := f.SSID
	if target == "" {
		target = f.BSSID
	}
	title := f.Title
	if f.SSID != "" {
		title = fmt.Sprintf("%s — %q", f.Title, f.SSID)
	} else if f.BSSID != "" {
		title = fmt.Sprintf("%s — %s", f.Title, f.BSSID)
	}
	return reporting.Vulnerability{
		ID:                 fmt.Sprintf("XALG-%d", n),
		Title:              title,
		Severity:           f.Severity,
		Description:        f.Detail,
		Target:             target,
		Endpoint:           f.BSSID,
		CWE:                wirelessCWE(f.Code),
		Remediation:        f.Recommendation,
		VerificationMethod: fmt.Sprintf("Passive RF observation (iw scan on %s)", iface),
		ExploitationProof:  "Observed in the beacon/probe-response information elements during a passive scan; no active attack performed.",
		Verified:           true,
		Tags:               []string{"wireless", "passive-observation"},
		AgentName:          "WirelessAssessor",
		Timestamp:          time.Now().Format(time.RFC3339),
	}
}

func wirelessCWE(code string) string {
	switch code {
	case "wifi-open":
		return "CWE-319" // cleartext transmission
	case "wifi-wep", "wifi-wpa1", "wifi-tkip":
		return "CWE-327" // broken/risky crypto
	case "wifi-wps":
		return "CWE-307" // improper restriction of excessive auth attempts
	case "wifi-no-pmf":
		return "CWE-306" // missing authentication for critical function (mgmt frames)
	}
	return ""
}

func apInventoryLines(aps []wireless.AP) string {
	var b strings.Builder
	max := len(aps)
	if max > 24 {
		max = 24
	}
	for i := 0; i < max; i++ {
		ap := aps[i]
		ssid := ap.SSID
		if ssid == "" {
			ssid = "<hidden>"
		}
		pmf := ap.PMF
		wps := ""
		if ap.WPS {
			wps = " WPS"
			if ap.WPSLocked {
				wps = " WPS(locked)"
			}
		}
		fmt.Fprintf(&b, "  • %-24s %-17s ch%-3d %-7s %-10s PMF:%s%s  %.0fdBm\n",
			truncate(ssid, 24), ap.BSSID, ap.Channel, ap.Band, ap.Security, pmf, wps, ap.SignalDBm)
	}
	if len(aps) > max {
		fmt.Fprintf(&b, "  … and %d more\n", len(aps)-max)
	}
	return b.String()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func firstLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, " / ")
}

// brokerExec runs one command on the wireless sidecar and returns its output,
// exit code, and any transport error. The sidecar independently re-validates
// the command against its radio-tool allowlist and rejects shell metacharacters.
func brokerExec(ctx context.Context, agent, token, iface, command string, timeoutSec int) (string, int, error) {
	body, _ := json.Marshal(wireless.ExecRequest{Command: command, Iface: iface, TimeoutSec: timeoutSec})
	url := strings.TrimRight(agent, "/") + "/api/wireless/exec"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", -1, err
	}
	req.Header.Set("Content-Type", "application/json")
	if t := strings.TrimSpace(token); t != "" {
		req.Header.Set("Authorization", "Bearer "+t)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", -1, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return "", -1, fmt.Errorf("sidecar returned %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var er wireless.ExecResponse
	if err := json.Unmarshal(raw, &er); err != nil {
		return "", -1, fmt.Errorf("decode sidecar response: %w", err)
	}
	if er.Error != "" {
		return er.Output, er.ExitCode, fmt.Errorf("%s", er.Error)
	}
	return er.Output, er.ExitCode, nil
}
