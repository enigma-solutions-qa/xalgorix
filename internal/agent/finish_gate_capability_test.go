package agent

import (
	"strings"
	"testing"
)

// finish_gate_capability_test.go covers the capability-first (shell-cutover)
// finish contract: a specialist whose only reach into the target is the typed,
// gated capabilities must be able to finish once it has exercised them — it must
// NOT be told it ran "0 commands" and loop until the rejection ceiling — while a
// genuine vacuous finish (no testing) is still rejected, and the shell-enabled
// path is unchanged.

func capFirstState(capCalls, iter int) *ScanState {
	s := NewScanState()
	s.ShellDisabled = true
	s.CapabilityToolNames = map[string]bool{"net_port_scan": true, "net_host_discovery": true}
	s.CapabilityCalls = capCalls
	s.Iteration = iter
	s.ProfessionalAssessment = true
	return s
}

// A capability-first specialist that ran its typed capabilities (and reached the
// iteration floor) is allowed to finish — the shell-command and web-recon floors
// do not apply.
func TestFinishGate_CapabilityFirst_Allowed(t *testing.T) {
	s := capFirstState(5, 6) // 5 capability calls, 6 iterations, zero shell commands
	if r := finishGatekeeperChecks(s, 15); r.Block {
		t.Fatalf("capability-first finish should be allowed, blocked with: %q", r.BlockReason)
	}
}

// A vacuous capability-first finish (almost no capability work) is still rejected
// — the guard is preserved.
func TestFinishGate_CapabilityFirst_VacuousRejected(t *testing.T) {
	s := capFirstState(1, 6) // only 1 capability call
	r := finishGatekeeperChecks(s, 15)
	if !r.Block {
		t.Fatal("a capability-first finish with ~no testing must be rejected")
	}
	if !strings.Contains(strings.ToLower(r.BlockReason), "capability action") {
		t.Errorf("block reason should name capability actions, got %q", r.BlockReason)
	}
	// It must NOT be the misleading shell-command message.
	if strings.Contains(r.BlockReason, "commands executed") {
		t.Errorf("capability-first rejection must not claim shell commands, got %q", r.BlockReason)
	}
}

// The iteration sanity floor still applies in capability-first mode.
func TestFinishGate_CapabilityFirst_IterationFloor(t *testing.T) {
	s := capFirstState(5, 1) // enough capability calls but too few iterations
	if r := finishGatekeeperChecks(s, 15); !r.Block {
		t.Fatal("capability-first finish below the iteration floor must be rejected")
	}
}

// Regression: the shell-enabled path is unchanged — a normal scan with too few
// shell commands is still rejected with the shell-command message.
func TestFinishGate_ShellEnabled_Unchanged(t *testing.T) {
	s := NewScanState()
	s.ShellDisabled = false
	s.ProfessionalAssessment = true
	s.Iteration = 5
	s.TerminalCalls = 2 // < 5
	r := finishGatekeeperChecks(s, 15)
	if !r.Block {
		t.Fatal("shell-enabled under-worked scan must still be rejected")
	}
	if !strings.Contains(r.BlockReason, "commands executed") {
		t.Errorf("shell path should keep its command-count message, got %q", r.BlockReason)
	}
}

// Recon completeness switches to a capability basis under the cutover: one typed
// recon capability call settles it; zero demands the typed recon capabilities
// (never the web dimensions).
func TestComprehensiveRecon_CapabilityFirst(t *testing.T) {
	s := NewScanState()
	s.ShellDisabled = true

	s.CapabilityCalls = 0
	miss := ComprehensiveReconMissing(s)
	if len(miss) == 0 {
		t.Fatal("capability-first with zero capability calls should still owe recon")
	}
	for _, m := range miss {
		if strings.Contains(strings.ToLower(m), "http") || strings.Contains(strings.ToLower(m), "content discovery") {
			t.Errorf("capability-first recon must not demand web dimensions, got %q", m)
		}
	}

	s.CapabilityCalls = 2
	if miss := ComprehensiveReconMissing(s); len(miss) != 0 {
		t.Errorf("capability-first recon with capability calls should be complete, still missing: %v", miss)
	}
	if !ComprehensiveReconComplete(s) {
		t.Error("ComprehensiveReconComplete should be true once a capability recon call ran")
	}
}

// hookWorkTracker counts a typed-capability tool call as a capability action.
func TestHookWorkTracker_CountsCapabilityCalls(t *testing.T) {
	s := NewScanState()
	s.CapabilityToolNames = map[string]bool{"net_port_scan": true}
	hookWorkTracker(s, map[string]string{"tool_name": "net_port_scan"})
	if s.CapabilityCalls != 1 {
		t.Fatalf("expected CapabilityCalls=1 after a capability call, got %d", s.CapabilityCalls)
	}
	// A non-capability, non-meaningful tool does not increment it.
	hookWorkTracker(s, map[string]string{"tool_name": "add_note", "key": "k", "value": "v"})
	if s.CapabilityCalls != 1 {
		t.Fatalf("non-capability tool must not increment CapabilityCalls, got %d", s.CapabilityCalls)
	}
}

// A delegated capability-first specialist is not stalled for "no security test"
// once it has made a capability call.
func TestFinishGate_DelegatedCapabilityFirst(t *testing.T) {
	s := NewScanState()
	s.ShellDisabled = true
	s.DelegatedAgent = true
	s.CapabilityCalls = 1
	s.MeaningfulTestCalls = 0
	s.Iteration = 5
	// Should pass the "has not performed a security test" check and fall through to
	// planFinishGate (which, with no plan, does not hard-block on the test floor).
	r := finishGatekeeperChecks(s, 15)
	if r.Block && strings.Contains(r.BlockReason, "has not performed a security test") {
		t.Errorf("delegated capability-first specialist must not be stalled for no shell test: %q", r.BlockReason)
	}
}
