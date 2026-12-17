package capability

import (
	"errors"
	"testing"
)

var errFake = errors.New("fake executor failure")

// The completion gate (slice 2) guarantees that a command which was blocked,
// timed out, was canceled, or whose tool was missing is never normalized into a
// clean security result. These tests pin that behaviour using container.
// image_scan, an ungated capability whose parser reports StatusClean for a
// "Total: 0" line — so a clean-looking output is available to prove the gate
// overrides it when the run did not actually complete.

const cleanTrivyOutput = "Total: 0 (CRITICAL: 0, HIGH: 0)"

func imageScanWith(t *testing.T, raw ExecResult) RunResult {
	t.Helper()
	c, ok := ByID("container.image_scan")
	if !ok {
		t.Fatal("container.image_scan not registered")
	}
	fake := func(string, []string) (ExecResult, error) { return raw, nil }
	return Run(c, map[string]string{"image": "alpine:3.19"}, EngagementCtx{}, fake)
}

func TestCompletedCleanStaysClean(t *testing.T) {
	rr := imageScanWith(t, ExecResult{Output: cleanTrivyOutput})
	if rr.Status != StatusClean {
		t.Fatalf("completed clean run = %v, want clean", rr.Status)
	}
}

func TestTimedOutCleanLookingOutputIsNotClean(t *testing.T) {
	// Even though the partial output parses as clean, a timeout means the scan
	// did not finish — reporting it clean would be a false pass.
	rr := imageScanWith(t, ExecResult{Output: cleanTrivyOutput, TimedOut: true})
	if rr.Status != StatusNotAssessable {
		t.Fatalf("timed-out run = %v, want not_assessable (never clean)", rr.Status)
	}
	if len(rr.Findings) == 0 || rr.Findings[0].Status != StatusNotAssessable {
		t.Fatalf("timed-out finding = %+v, want a not_assessable record", rr.Findings)
	}
}

func TestCanceledRunIsNotClean(t *testing.T) {
	rr := imageScanWith(t, ExecResult{Output: cleanTrivyOutput, Canceled: true})
	if rr.Status != StatusNotAssessable {
		t.Fatalf("canceled run = %v, want not_assessable", rr.Status)
	}
}

func TestCommandNotFoundIsNotClean(t *testing.T) {
	rr := imageScanWith(t, ExecResult{Output: "trivy: command not found", CommandNotFound: true})
	if rr.Status != StatusNotAssessable {
		t.Fatalf("missing-tool run = %v, want not_assessable", rr.Status)
	}
}

func TestBlockedRunIsRefusedNotClean(t *testing.T) {
	rr := imageScanWith(t, ExecResult{Output: "[BLOCKED] ...", Blocked: true, BlockReason: "recursive delete of root filesystem"})
	if rr.Status != StatusRefused {
		t.Fatalf("blocked run = %v, want refused", rr.Status)
	}
	if len(rr.Findings) == 0 || rr.Findings[0].Detail == "" {
		t.Fatalf("blocked finding should carry the block reason, got %+v", rr.Findings)
	}
}

func TestExecutorErrorIsNotClean(t *testing.T) {
	// An executor-level error is already StatusError (handled before the gate);
	// confirm it does not slip through to clean.
	c, _ := ByID("container.image_scan")
	fake := func(string, []string) (ExecResult, error) {
		return ExecResult{}, errFake
	}
	rr := Run(c, map[string]string{"image": "alpine:3.19"}, EngagementCtx{}, fake)
	if rr.Status != StatusError {
		t.Fatalf("executor error = %v, want error", rr.Status)
	}
}

func TestIncompleteHelper(t *testing.T) {
	cases := []struct {
		name string
		r    ExecResult
		want bool
	}{
		{"completed", ExecResult{ExitCode: 0}, false},
		{"nonzero-exit-alone-not-incomplete", ExecResult{ExitCode: 1}, false},
		{"timeout", ExecResult{TimedOut: true}, true},
		{"canceled", ExecResult{Canceled: true}, true},
		{"not-found", ExecResult{CommandNotFound: true}, true},
	}
	for _, tc := range cases {
		if got, _ := tc.r.Incomplete(); got != tc.want {
			t.Errorf("%s: Incomplete()=%v, want %v", tc.name, got, tc.want)
		}
	}
}
