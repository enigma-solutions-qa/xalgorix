package agent

import "testing"

// cutoverReason builds a block reason carrying the shell-cutover guard prefix,
// exactly as firstToolBlockReason does (prefix + guard text).
func cutoverReason() string {
	return shellCutoverBlockPrefix + "the free-form shell is disabled for this specialist engagement (capability cutover); use the typed capabilities"
}

// A non-cutover block (e.g. the out-of-scope guard) must never arm the breaker.
const otherBlockReason = "⛔ OUTSIDE SCAN BOUNDARY — target is not in scope"

func TestCutoverShellRefusal_StopsAtThreshold(t *testing.T) {
	st := &ScanState{ShellDisabled: true}
	for i := 1; i < CutoverShellRefusalKillThreshold; i++ {
		if noteCutoverShellRefusal(st, cutoverReason()) {
			t.Fatalf("stopped early at refusal %d (threshold %d)", i, CutoverShellRefusalKillThreshold)
		}
	}
	if !noteCutoverShellRefusal(st, cutoverReason()) {
		t.Fatalf("did not stop at threshold %d", CutoverShellRefusalKillThreshold)
	}
	if st.CutoverShellRefusals != CutoverShellRefusalKillThreshold {
		t.Fatalf("CutoverShellRefusals=%d, want %d", st.CutoverShellRefusals, CutoverShellRefusalKillThreshold)
	}
}

func TestCutoverShellRefusal_IgnoresNonCutoverBlock(t *testing.T) {
	st := &ScanState{ShellDisabled: true}
	for i := 0; i < CutoverShellRefusalKillThreshold*3; i++ {
		if noteCutoverShellRefusal(st, otherBlockReason) {
			t.Fatalf("non-cutover block armed the cutover breaker")
		}
	}
	if st.CutoverShellRefusals != 0 {
		t.Fatalf("non-cutover block incremented the counter: %d", st.CutoverShellRefusals)
	}
}

func TestCutoverShellRefusal_ShellEnabledUnaffected(t *testing.T) {
	st := &ScanState{ShellDisabled: false} // shell-enabled engagement
	for i := 0; i < CutoverShellRefusalKillThreshold*3; i++ {
		if noteCutoverShellRefusal(st, cutoverReason()) {
			t.Fatalf("breaker fired on a shell-enabled engagement")
		}
	}
	if st.CutoverShellRefusals != 0 {
		t.Fatalf("shell-enabled engagement incremented the counter: %d", st.CutoverShellRefusals)
	}
}

// The runaway interleaved blocked shell attempts with ALLOWED capability calls,
// which reset ConsecutiveBlockedCalls every time and defeated the per-call
// nudges. The cutover counter is cumulative and must trip regardless.
func TestCutoverShellRefusal_CumulativeNotResetByInterleaving(t *testing.T) {
	st := &ScanState{ShellDisabled: true}
	stopped := false
	for i := 0; i < CutoverShellRefusalKillThreshold; i++ {
		if noteCutoverShellRefusal(st, cutoverReason()) {
			stopped = true
			break
		}
		// Simulate an allowed capability call landing in between (the dispatch
		// loop clears the consecutive-block counter here — the cutover counter
		// must NOT be touched).
		st.ConsecutiveBlockedCalls = 0
	}
	if !stopped {
		t.Fatalf("breaker never tripped despite %d cumulative refusals (threshold %d)", st.CutoverShellRefusals, CutoverShellRefusalKillThreshold)
	}
}

func TestCutoverShellRefusal_NilStateSafe(t *testing.T) {
	if noteCutoverShellRefusal(nil, cutoverReason()) {
		t.Fatalf("nil state must return false")
	}
}
