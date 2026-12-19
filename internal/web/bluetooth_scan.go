package web

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/capability"
	"github.com/xalgord/xalgorix/v4/internal/methodology"
	"github.com/xalgord/xalgorix/v4/internal/specialist"
	"github.com/xalgord/xalgorix/v4/internal/tools/reporting"
	"github.com/xalgord/xalgorix/v4/internal/wireless"
)

// bluetooth_scan.go runs the Bluetooth/BLE discipline's (D) deterministic
// assessment, mirroring wireless_scan.go for discipline C. It REPLACES the
// autonomous web agent loop for a D scan. Every radio action goes through the
// typed Category D capabilities, so the shared policy gate decides what may run,
// and executes on the wireless sidecar with the OPERATOR-SELECTED HCI adapter:
//
//	B1  adapter check    — the selected HCI must complete a scan
//	B2  device discovery — Classic inquiry plus a BLE advertising scan
//	B3  GATT             — only for the one device the operator confirmed as owned
//	B4  pairing          — as B3, and only with approval given for this scan
//	B5  posture analysis — derive findings from what was observed
//	B6  verification     — findings recorded with their observation method
//	B7  reporting
//
// A step that could not run is NOT ASSESSABLE with the exact reason: never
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

// btCapTimeouts bounds each capability on the sidecar, in seconds. GATT tries
// two address types before it reads the table.
var btCapTimeouts = map[string]int{
	"bluetooth.hci_scan":       40,
	"bluetooth.le_scan":        capability.BLEScanSeconds + 10,
	"bluetooth.gatt_enum":      75,
	"bluetooth.pairing_assess": 30,
}

// btResetTimeoutSec bounds the pre-flight adapter reset on the sidecar. A USB
// HCI adapter can take a few seconds to re-initialise after a reset.
const btResetTimeoutSec = 15

// btArgRe limits what may appear in a sidecar command. The sidecar takes one
// string, so an argument must never be able to split or extend it.
var btArgRe = regexp.MustCompile(`^[A-Za-z0-9:=._-]+$`)

// btExec runs one command on the sidecar. It is a seam for tests.
type btExec func(command string, timeoutSec int) (out string, code int, err error)

// btRunner runs Category D capabilities for one scan.
type btRunner struct {
	hci  string
	ec   capability.EngagementCtx
	exec btExec
}

// newBTRunner builds the engagement from what the operator chose for this scan.
// Scans started by a machine token have no operator present, so every
// attended-only Bluetooth capability is refused for them.
func newBTRunner(sess *scanSession, exec btExec) btRunner {
	policy := capability.EngagementPolicy{}.WithExploitation(map[string]string{"bluetooth": "attended"})
	if cat, err := specialist.Builtin(); err == nil && cat != nil {
		policy = capability.NewEngagementPolicy(cat.EngagementPolicy.ReadOnlyHosts, cat.EngagementPolicy.LabSubstitutes).
			WithExploitation(cat.EngagementPolicy.ExploitationRules())
	}
	device, owned, approved := sess.bluetoothDevice, sess.bluetoothDeviceOwned, sess.bluetoothPairingApproved
	return btRunner{
		hci:  strings.TrimSpace(sess.bluetoothAdapter),
		exec: exec,
		ec: capability.EngagementCtx{
			ContextID:       sess.id,
			Policy:          policy,
			HumanPresent:    !sess.machineOrigin && (sess.specialistMode == "" || sess.specialistMode == string(specialist.ModeAttended)),
			HardwarePresent: func(string) bool { return true }, // the operator picked it; the tool proves it
			DeviceOwned: func(_, addr string) bool {
				return owned && device != "" && strings.EqualFold(addr, device)
			},
			ApprovalGranted: func(capID, _ string) bool {
				return approved && capID == "bluetooth.pairing_assess"
			},
		},
	}
}

// run executes one capability and also returns the raw tool output.
func (r btRunner) run(id string, args map[string]string) (capability.RunResult, string) {
	c, ok := capability.ByID(id)
	if !ok {
		return capability.RunResult{Status: capability.StatusError}, ""
	}
	in := map[string]string{"adapter": r.hci}
	for k, v := range args {
		in[k] = v
	}
	raw := ""
	res := capability.Run(c, in, r.ec, func(_ string, argv []string) (capability.ExecResult, error) {
		for _, a := range argv {
			if !btArgRe.MatchString(a) {
				return capability.ExecResult{}, fmt.Errorf("unsafe argument %q", a)
			}
		}
		out, code, err := r.exec(strings.Join(argv, " "), btCapTimeouts[id])
		raw = out
		return capability.ExecResult{Output: out, ExitCode: code}, err
	})
	return res, raw
}

// resetAdapter brings the HCI adapter to a known-good state before discovery.
// A previous scan can leave the adapter stuck (for example in INQUIRY) so the
// next scan's discovery fails with an I/O error; cycling it clears that. It
// runs through the same allowlisted sidecar path as every other radio command
// (hciconfig is allowlisted) and is best-effort: the reset is followed by an
// explicit "up" because a reset can leave the adapter down, and any failure is
// reported but never stops the scan — the discovery phase still surfaces a real
// adapter fault with its own precise reason. It returns a human-readable note
// and whether the adapter was confirmed up.
func (r btRunner) resetAdapter() (note string, ok bool) {
	if r.hci == "" {
		return "", false
	}
	r.exec("hciconfig "+r.hci+" reset", btResetTimeoutSec) // best-effort cycle
	out, code, err := r.exec("hciconfig "+r.hci+" up", btResetTimeoutSec)
	if err == nil && code == 0 {
		return fmt.Sprintf("🔧 Reset adapter %s to clear any stuck state from a previous scan.", r.hci), true
	}
	detail := strings.TrimSpace(firstLines(out, 1))
	if err != nil {
		detail = err.Error()
	}
	if detail == "" {
		detail = fmt.Sprintf("hciconfig up exited %d", code)
	}
	return fmt.Sprintf("Could not confirm adapter %s is ready (%s); continuing — discovery will report its state.", r.hci, detail), false
}

// btReason is the explanation a capability gave for not completing.
func btReason(r capability.RunResult) string {
	if len(r.Findings) == 0 {
		return "The check did not run."
	}
	return r.Findings[0].Title + ": " + r.Findings[0].Detail
}

func btCompleted(r capability.RunResult) bool {
	return r.Status == capability.StatusFound || r.Status == capability.StatusClean
}

func (s *Server) runBluetoothAssessment(sess *scanSession) {
	agent := strings.TrimSpace(os.Getenv(envWirelessAgent))
	token := os.Getenv(envWirelessToken)
	parent := context.Background()
	if sess.sctx != nil && sess.sctx.Ctx != nil {
		parent = sess.sctx.Ctx // stopping the scan stops the radio command
	}
	hci := strings.TrimSpace(sess.bluetoothAdapter)
	s.runBluetoothAssessmentWith(sess, agent != "", func(command string, timeoutSec int) (string, int, error) {
		ctx, cancel := context.WithTimeout(parent, time.Duration(timeoutSec+10)*time.Second)
		defer cancel()
		out, code, err := brokerExec(ctx, agent, token, hci, command, timeoutSec)
		if err != nil && wireless.IsGATTCommand(command) && strings.Contains(err.Error(), "sidecar returned 403") {
			err = errors.New("the running wireless sidecar is older than the GATT client; recreate it from the current image")
		}
		return out, code, err
	})
}

func (s *Server) runBluetoothAssessmentWith(sess *scanSession, sidecar bool, exec btExec) {
	hci := strings.TrimSpace(sess.bluetoothAdapter)
	ph := btPhaseIDs(sess)
	broadcast := func(evt WSEvent) {
		evt.Timestamp = time.Now().Format(time.RFC3339)
		if sess.instanceID != "" {
			s.broadcastToInstance(sess.instanceID, evt)
		} else {
			s.broadcast(evt)
		}
	}
	emit := func(phase int, content string) {
		broadcast(WSEvent{Type: "message", Content: content, CurrentPhase: phase})
	}

	// Fail closed: no adapter selected or no sidecar reachable -> the hardware
	// phases are not assessable with the exact reason (never a silent pass).
	if hci == "" || !sidecar {
		s.recordBluetoothNoAdapterDisposition(sess, emit, ph, hci, sidecar)
		return
	}

	r := newBTRunner(sess, exec)

	// Pre-flight: cycle the adapter so a state left by a previous scan (such as
	// a stuck INQUIRY that makes discovery fail with an I/O error) does not
	// carry over. Best-effort — a failure is noted and discovery still runs.
	if note, ok := r.resetAdapter(); note != "" {
		if ok {
			emit(ph[0], note)
		} else {
			emit(ph[0], "[BLUETOOTH] "+note)
		}
	}

	status := map[int]string{}
	reasons := map[int]string{}
	var vulns []reporting.Vulnerability

	// B1-B2: discovery. Classic and BLE are separate radio modes; one working
	// is enough to continue, but a gap is always reported.
	emit(ph[0], fmt.Sprintf("🔵 Bluetooth assessment on %s: Classic inquiry, then a BLE scan.", hci))
	classic, classicRaw := r.run("bluetooth.hci_scan", nil)
	le, leRaw := r.run("bluetooth.le_scan", nil)
	discovered := btCompleted(classic) || btCompleted(le)
	var gaps []string
	if !btCompleted(classic) {
		gaps = append(gaps, "Classic discovery did not complete. "+btReason(classic))
	}
	if !btCompleted(le) {
		gaps = append(gaps, "BLE discovery did not complete. "+btReason(le))
	}
	for _, g := range gaps {
		emit(ph[1], "[BLUETOOTH] "+g)
	}
	var classicDevs, leDevs []wireless.BTDevice
	if discovered {
		status[0], status[1] = "completed", "completed"
		if btCompleted(classic) {
			classicDevs = wireless.ParseHCIScan(classicRaw)
		}
		if btCompleted(le) {
			leDevs = wireless.ParseLEScan(leRaw)
		}
		reasons[1] = strings.Join(append([]string{fmt.Sprintf("%d Classic and %d BLE device(s) observed.", len(classicDevs), len(leDevs))}, gaps...), " ")
		emit(ph[1], "B2 — device discovery: "+reasons[1])
		if inv := btInventory("Classic", classicDevs) + btInventory("BLE", leDevs); inv != "" {
			emit(ph[1], "Observed Bluetooth devices:\n"+inv)
		}
	} else {
		status[0], status[1] = "not_applicable", "not_applicable"
		reasons[0] = strings.Join(gaps, " ")
		reasons[1] = "Discovery could not run on " + hci + "."
	}
	findings := append(wireless.AssessBT(classicDevs), wireless.AssessLE(leDevs)...)
	for _, f := range findings {
		vulns = append(vulns, bluetoothFindingToVuln(len(vulns)+1, f, hci))
	}

	// B3-B4: one device, named and confirmed by the operator. They do not depend
	// on discovery, because an owned device need not be discoverable.
	deviceRan := false
	for _, step := range []struct {
		phase     int
		id, label string
		requested bool
		skipped   string
	}{
		{2, "bluetooth.gatt_enum", "B3 — GATT enumeration", sess.bluetoothDevice != "", "Needs the address of a BLE device you confirm as owned; attended-only."},
		{3, "bluetooth.pairing_assess", "B4 — pairing assessment", sess.bluetoothDevice != "" && sess.bluetoothPairingApproved, "Intrusive: needs a device you confirm as owned and your approval for this scan."},
	} {
		if !step.requested {
			reasons[step.phase] = step.skipped
			emit(ph[step.phase], step.label+" not run. "+step.skipped)
			continue
		}
		res, raw := r.run(step.id, map[string]string{"mac": sess.bluetoothDevice})
		if !btCompleted(res) {
			status[step.phase] = "not_applicable"
			if res.Status == capability.StatusRefused {
				status[step.phase] = "blocked"
			}
			reasons[step.phase] = btReason(res)
			emit(ph[step.phase], step.label+" not assessed. "+reasons[step.phase])
			continue
		}
		deviceRan = true
		status[step.phase] = "completed"
		emit(ph[step.phase], fmt.Sprintf("%s complete on %s:\n%s", step.label, sess.bluetoothDevice, firstNLines(raw, 60)))
		for _, f := range res.Findings {
			if f.Status == capability.StatusFound {
				vulns = append(vulns, bluetoothCapFindingToVuln(len(vulns)+1, f, sess.bluetoothDevice, hci))
			}
		}
	}

	// B5-B6: persist findings so the report, the record and the scan-detail API
	// all reflect what was observed.
	if discovered || deviceRan {
		status[4], status[5] = "completed", "completed"
		if len(vulns) > 0 && sess.sctx != nil {
			reporting.SeedVulnsForContext(sess.sctx.ID, vulns)
		}
		for _, v := range vulns {
			vs := vulnToSummary(v)
			vs.SourceScanID = sess.id
			if sess.record != nil && appendVulnSummaryUnique(&sess.record.Vulns, vs) {
				broadcast(WSEvent{Type: "vulnerability", Vulns: []VulnSummary{vs}, CurrentPhase: ph[4]})
			}
		}
		if len(vulns) == 0 {
			reasons[5] = "Nothing was observed, so there was nothing to verify."
		}
		emit(ph[4], fmt.Sprintf("B5 — posture analysis complete: %d finding(s) recorded.", len(vulns)))
	} else {
		reasons[4] = "Nothing observed to analyse."
		reasons[5] = "Nothing observed to verify."
	}
	s.recordBluetoothPhaseDisposition(sess, ph, status, reasons)
	emit(ph[6], "B7 — reporting: Bluetooth assessment recorded (see findings and phase results).")
	s.finishBluetoothRecord(sess, ph)
}

func btInventory(kind string, devs []wireless.BTDevice) string {
	var b strings.Builder
	for i, d := range devs {
		if i == 50 {
			fmt.Fprintf(&b, "  … and %d more %s device(s)\n", len(devs)-i, kind)
			break
		}
		name := d.Name
		if name == "" {
			name = "<no name>"
		}
		fmt.Fprintf(&b, "  • %-7s %s  %s\n", kind, d.MAC, name)
	}
	return b.String()
}

func firstNLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = append(lines[:n], fmt.Sprintf("… %d more line(s)", len(lines)-n))
	}
	return strings.Join(lines, "\n")
}

// bluetoothCapFindingToVuln maps a device check's finding to the report shape.
func bluetoothCapFindingToVuln(n int, f capability.Finding, device, hci string) reporting.Vulnerability {
	v := reporting.Vulnerability{
		ID:                 fmt.Sprintf("XALG-%d", n),
		Title:              f.Title,
		Severity:           f.Severity,
		Description:        f.Detail,
		Target:             device,
		Endpoint:           device,
		CWE:                "CWE-200",
		Remediation:        "Confirm that every exposed service is needed, and require an encrypted, authenticated link for sensitive characteristics.",
		VerificationMethod: "Read-only GATT listing from " + hci,
		ExploitationProof:  "Read from the device over an unpaired connection; nothing was written.",
		Verified:           true,
		Tags:               []string{"bluetooth", "device-check"},
		AgentName:          "BluetoothAssessor",
		Timestamp:          time.Now().Format(time.RFC3339),
	}
	if f.CapabilityID == "bluetooth.pairing_assess" {
		v.CWE = "CWE-287"
		v.Remediation = "Use Secure Simple Pairing with authentication, and retire devices that only support legacy PIN pairing."
		v.VerificationMethod = "Feature list read with hcitool info from " + hci
		v.ExploitationProof = "Read from the device's own feature list; no pairing was attempted."
	}
	return v
}

// recordBluetoothNoAdapterDisposition dispositions a D scan that cannot reach
// a radio: no HCI selected, or no sidecar configured. Hardware phases are not
// assessable with the exact cause; GATT/pairing stay attended-gated; reporting
// completes. Never falls back to web phases.
func (s *Server) recordBluetoothNoAdapterDisposition(sess *scanSession, emit func(int, string), ph []int, hci string, sidecar bool) {
	cause := "No Bluetooth adapter (HCI) was selected for this scan"
	if hci != "" && !sidecar {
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
		VerificationMethod: fmt.Sprintf("Bluetooth discovery scan on %s", hci),
		ExploitationProof:  "Observed during a time-limited discovery scan; discovery itself makes no connection and does not pair.",
		Verified:           true,
		Tags:               []string{"bluetooth", "discovery-observation"},
		AgentName:          "BluetoothAssessor",
		Timestamp:          time.Now().Format(time.RFC3339),
	}
}
