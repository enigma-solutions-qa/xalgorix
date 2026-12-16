package web

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/methodology"
	"github.com/xalgord/xalgorix/v4/internal/tools/reporting"
	"github.com/xalgord/xalgorix/v4/internal/wireless"
)

// bluetooth_scan.go runs the Bluetooth/BLE discipline's (D) deterministic
// assessment, mirroring wireless_scan.go for discipline C. It REPLACES the
// autonomous web agent loop for a pure-D scan: the web 22-phase methodology is
// web-only, and the Wi-Fi assessor speaks 802.11, not Bluetooth. This runs a
// bounded, discovery-only pass through the wireless sidecar on the
// OPERATOR-SELECTED HCI adapter:
//
//	B1  adapter check    — the operator's selected HCI must be present/usable
//	B2  device discovery — `hcitool -i <hci> scan` (Classic inquiry, bounded)
//	B5  posture analysis — derive exposure findings from what answered
//	B6  verification     — findings recorded with their observation method
//	B7  reporting
//
// Discovery is read-only (no pairing, no connection, no GATT). GATT
// enumeration (B3) needs an asserted OWNED device; pairing/encryption
// assessment (B4) is intrusive — both stay attended + approval-gated and are
// never run from here. A scan with no adapter selected, a DOWN HCI, or no
// sidecar is dispositioned NOT ASSESSABLE with the exact reason — never
// silently clean, never degraded to web phases.

// btPhaseIDs resolves the scan's Bluetooth methodology phase ids: the session's
// own phase selection (D's block, set at scan creation) when present, else D's
// registered block. Indices: 0 adapter, 1 discovery, 2 GATT, 3 pairing,
// 4 protocol-weakness, 5 verification, 6 reporting.
func btPhaseIDs(sess *scanSession) []int {
	if len(sess.phases) == 7 {
		return sess.phases
	}
	if m, ok := methodology.Methodologies["D"]; ok && len(m.Phases) == 7 {
		ids := make([]int, 7)
		for i, p := range m.Phases {
			ids[i] = p.ID
		}
		return ids
	}
	return []int{1801, 1802, 1803, 1804, 1805, 1806, 1807}
}

func (s *Server) runBluetoothAssessment(sess *scanSession) {
	hci := strings.TrimSpace(sess.bluetoothAdapter)
	agent := strings.TrimSpace(os.Getenv(envWirelessAgent))
	token := os.Getenv(envWirelessToken)
	ph := btPhaseIDs(sess)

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

	// Fail closed: no adapter selected or no sidecar reachable -> the hardware
	// phases are not assessable with the exact reason (never a silent pass).
	if hci == "" || agent == "" {
		s.recordBluetoothNoAdapterDisposition(sess, emit, ph, hci, agent)
		return
	}

	emit(ph[0], fmt.Sprintf("🔵 Bluetooth discovery assessment (B1–B2, discovery-only) on %s", hci))

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, code, err := brokerExec(ctx, agent, token, hci, "hcitool -i "+hci+" scan", 40)
	if err != nil {
		s.recordBluetoothPhaseDisposition(sess, ph, map[int]string{
			0: "not_applicable", 1: "not_applicable",
		}, map[int]string{
			0: fmt.Sprintf("HCI %s unreachable via the wireless sidecar: %v", hci, err),
			1: "Discovery could not run — the adapter did not answer through the sidecar.",
		})
		emit(ph[0], fmt.Sprintf("[BLUETOOTH] inquiry scan on %s failed: %v", hci, err))
		emit(ph[6], "B7 — reporting: Bluetooth methodology recorded; discovery not assessable (adapter/sidecar error).")
		s.finishBluetoothRecord(sess, ph)
		return
	}
	if code != 0 || wireless.BTHCIDown(out) {
		reason := fmt.Sprintf("HCI %s is not usable (exit %d): %s", hci, code, firstLines(out, 3))
		if code == 0 {
			reason = fmt.Sprintf("HCI %s is DOWN or blocked: %s", hci, firstLines(out, 3))
		}
		s.recordBluetoothPhaseDisposition(sess, ph, map[int]string{
			0: "not_applicable", 1: "not_applicable",
		}, map[int]string{
			0: reason,
			1: "Discovery could not run — the adapter is not UP.",
		})
		emit(ph[0], "[BLUETOOTH] "+reason)
		emit(ph[6], "B7 — reporting: Bluetooth methodology recorded; discovery not assessable (HCI not usable).")
		s.finishBluetoothRecord(sess, ph)
		return
	}

	devs := wireless.ParseHCIScan(out)
	findings := wireless.AssessBT(devs)
	emit(ph[0], fmt.Sprintf("B1 — adapter %s answered; inquiry scan complete.", hci))
	emit(ph[1], "B2 — device discovery complete: "+wireless.SummaryBT(devs, findings))
	if len(devs) > 0 {
		var b strings.Builder
		for _, d := range devs {
			name := d.Name
			if name == "" {
				name = "<no name>"
			}
			fmt.Fprintf(&b, "  • %s  %s\n", d.MAC, name)
		}
		emit(ph[1], "Observed Bluetooth devices:\n"+b.String())
	}

	// Persist findings so the report, the record and the scan-detail API all
	// reflect what the radio observed.
	var vulns []reporting.Vulnerability
	for i, f := range findings {
		vulns = append(vulns, bluetoothFindingToVuln(i+1, f, hci))
	}
	if len(vulns) > 0 {
		reporting.SeedVulnsForContext(sess.sctx.ID, vulns)
	}
	for _, v := range vulns {
		vs := vulnToSummary(v)
		vs.SourceScanID = sess.id
		if appendVulnSummaryUnique(&sess.record.Vulns, vs) {
			evt := WSEvent{Type: "vulnerability", Timestamp: time.Now().Format(time.RFC3339), Vulns: []VulnSummary{vs}, CurrentPhase: ph[4]}
			if sess.instanceID != "" {
				s.broadcastToInstance(sess.instanceID, evt)
			} else {
				s.broadcast(evt)
			}
		}
	}

	emit(ph[4], fmt.Sprintf("B5 — posture analysis complete: %d finding(s) recorded.", len(vulns)))
	emit(ph[2], "B3 — GATT/service enumeration needs an asserted OWNED device (scope note MAC/name) and runs attended — not performed in this discovery pass.")
	emit(ph[3], "B4 — pairing/encryption assessment is intrusive (attended + approval + owned device) — not performed in this discovery pass.")

	status := map[int]string{0: "completed", 1: "completed", 4: "completed", 5: "completed"}
	reasons := map[int]string{
		2: "Requires an asserted OWNED BLE device; attended-only.",
		3: "Intrusive: attended + operator approval + owned device required.",
	}
	if len(devs) == 0 {
		reasons[5] = "No devices answered inquiry — nothing to verify; the empty result is recorded honestly."
	}
	s.recordBluetoothPhaseDisposition(sess, ph, status, reasons)
	emit(ph[6], "B7 — reporting: Bluetooth discovery pass recorded (see findings + methodology disposition).")
	s.finishBluetoothRecord(sess, ph)
}

// recordBluetoothNoAdapterDisposition dispositions a D scan that cannot reach
// a radio: no HCI selected, or no sidecar configured. Hardware phases are not
// assessable with the exact cause; GATT/pairing stay attended-gated; reporting
// completes. Never falls back to web phases.
func (s *Server) recordBluetoothNoAdapterDisposition(sess *scanSession, emit func(int, string), ph []int, hci, agent string) {
	cause := "No Bluetooth adapter (HCI) was selected for this scan"
	if hci != "" && agent == "" {
		cause = "No wireless sidecar configured (XALGORIX_WIRELESS_AGENT unset) — no radio reachable from this container"
	}
	emit(ph[0], "🔵 Bluetooth/BLE discipline selected — running the Bluetooth methodology (B1–B7).")
	emit(ph[0], "[BLUETOOTH] "+cause+". Discovery (B1–B2) needs an HCI adapter reached through the wireless sidecar, so it is reported as not assessable; GATT (B3) and pairing (B4) stay attended/approval-gated. Select an adapter on the discipline page (and run the sidecar with host radio access) to execute them.")
	emit(ph[6], "B7 — reporting: Bluetooth methodology recorded; no devices observed (no radio).")

	na := cause + "; Bluetooth discovery requires a usable HCI adapter."
	s.recordBluetoothPhaseDisposition(sess, ph, map[int]string{
		0: "not_applicable", 1: "not_applicable",
	}, map[int]string{
		0: na,
		1: na,
		2: "Requires an asserted OWNED BLE device; attended-only.",
		3: "Intrusive: attended + operator approval + owned device required.",
		4: "Nothing observed to analyse (no radio).",
		5: "Nothing observed to verify (no radio).",
	})
	s.finishBluetoothRecord(sess, ph)
}

// recordBluetoothPhaseDisposition writes the per-phase status/reasons onto the
// record (B3/B4 default to not_selected gated phases unless overridden) and
// persists. Status values are the record's lowercase disposition vocabulary.
func (s *Server) recordBluetoothPhaseDisposition(sess *scanSession, ph []int, status map[int]string, reasons map[int]string) {
	if sess.record == nil {
		return
	}
	ps := map[string]string{}
	pr := map[string]string{}
	for i := 0; i < 7; i++ {
			st := status[i]
			if st == "" {
				if i == 2 || i == 3 {
					st = "not_selected" // GATT / pairing: gated, not run here
				} else {
					st = "not_applicable"
				}
			}
			ps[strconv.Itoa(ph[i])] = st
			if r := reasons[i]; r != "" {
				pr[strconv.Itoa(ph[i])] = r
			}
	}
	// Reporting always completes once we get here.
	ps[strconv.Itoa(ph[6])] = "completed"
	sess.record.PhaseStatus = ps
	if sess.record.PhaseReasons == nil {
		sess.record.PhaseReasons = map[string]string{}
	}
	for k, v := range pr {
		sess.record.PhaseReasons[k] = v
	}
	worked := []int{}
	for i := 0; i < 7; i++ {
		if ps[strconv.Itoa(ph[i])] == "completed" {
			worked = append(worked, ph[i])
		}
	}
	sess.record.PhasesWorked = worked
	sess.record.CurrentPhase = ph[6]
	s.saveScanRecordTo(sess.record, sess.scanDir)
}

// finishBluetoothRecord marks the record as a completed Bluetooth-methodology
// scan and persists (idempotent; called after each disposition path).
func (s *Server) finishBluetoothRecord(sess *scanSession, ph []int) {
	if sess.record == nil {
		return
	}
	sess.record.BluetoothMethodology = true
	if sess.record.CurrentPhase != ph[6] {
		sess.record.CurrentPhase = ph[6]
	}
	s.saveScanRecordTo(sess.record, sess.scanDir)
}

// bluetoothFindingToVuln maps a discovery Finding to the reporting shape. The
// finding is a direct observation (the device answered OUR inquiry), so it is
// Verified with an observation-based method — never an exploit claim.
func bluetoothFindingToVuln(n int, f wireless.Finding, hci string) reporting.Vulnerability {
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
		CWE:                "CWE-200", // exposure of sensitive information (device presence/metadata)
		Remediation:        f.Recommendation,
		VerificationMethod: fmt.Sprintf("Bluetooth Classic inquiry discovery (hcitool -i %s scan)", hci),
		ExploitationProof:  "The device answered a discovery inquiry during a bounded scan; no pairing, connection or GATT access was performed.",
		Verified:           true,
		Tags:               []string{"bluetooth", "discovery-observation"},
		AgentName:          "BluetoothAssessor",
		Timestamp:          time.Now().Format(time.RFC3339),
	}
}
