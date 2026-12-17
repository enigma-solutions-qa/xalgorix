package web

import "testing"

// A Wi-Fi scan whose RF scan fails must not be finalized as a complete
// assessment. Before slice 2, the failure paths returned without setting any
// disposition, so finalizeScanSessionRecord (a wireless scan sets no sess.agent
// and no abortReason) recorded Completion="full" — a failed scan read as clean.
func TestWirelessScanFailureFinalizesPartial(t *testing.T) {
	s := newTestServer(t, nil)
	inst := &ScanInstance{ID: "wifi-fail-instance", Status: "running", ScanMode: "single"}
	s.instances[inst.ID] = inst
	sess := &scanSession{
		instanceID: inst.ID,
		scanDir:    s.makeScanDir("example.invalid"),
		record:     &ScanRecord{ID: "wifi-fail-record", InstanceID: inst.ID, ScanMode: "single", Status: "running"},
	}

	s.recordWirelessScanFailureDisposition(sess, "wlan0", "scan command exited 1")

	if sess.abortReason == "" {
		t.Fatal("failure disposition must set abortReason so finalize records partial")
	}
	for _, p := range []string{"1", "2", "3"} {
		if sess.record.PhaseStatus[p] != "failed" {
			t.Fatalf("phase %s = %q, want failed", p, sess.record.PhaseStatus[p])
		}
	}

	// sess.agent is nil (wireless scans use no agent). Finalize must still mark
	// the record partial because abortReason is set.
	s.finalizeScanSessionRecord(sess)
	if sess.record.Completion != "partial" {
		t.Fatalf("Completion = %q, want partial (a failed Wi-Fi scan is not full coverage)", sess.record.Completion)
	}
	if sess.record.StopReason == "" {
		t.Fatal("StopReason must carry the failure cause")
	}
}

// Regression: a successful passive pass (no abortReason, no agent) still
// finalizes as a full assessment.
func TestWirelessSuccessFinalizesFull(t *testing.T) {
	s := newTestServer(t, nil)
	inst := &ScanInstance{ID: "wifi-ok-instance", Status: "running", ScanMode: "single"}
	s.instances[inst.ID] = inst
	sess := &scanSession{
		instanceID: inst.ID,
		scanDir:    s.makeScanDir("example.invalid"),
		record:     &ScanRecord{ID: "wifi-ok-record", InstanceID: inst.ID, ScanMode: "single", Status: "running"},
	}
	s.finalizeScanSessionRecord(sess)
	if sess.record.Completion != "full" {
		t.Fatalf("clean wireless pass Completion = %q, want full", sess.record.Completion)
	}
}
