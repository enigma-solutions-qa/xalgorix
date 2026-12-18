package web

import (
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/agent"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
)

// A scan the agent ended for want of an authorization tested nothing. Unless it
// saved findings, it is recorded as failed with that stop reason, however many
// calls it made. Every other abort keeps the rule it had.
func TestAbortedScanProducedResults(t *testing.T) {
	noAuth := agent.StopReasonAuthorizationRequired
	cases := []struct {
		name                    string
		reason                  string
		findings, phase, toolCs int
		want                    bool
	}{
		{"another abort, nothing done", "llm_no_tool_calls", 0, 0, 0, false},
		{"another abort, four calls", "llm_no_tool_calls", 0, 3, 4, false},
		{"another abort, five calls", "llm_no_tool_calls", 0, 3, 5, true},
		{"another abort, reporting phase reached", "target_unresponsive", 0, 20, 1, true},
		{"another abort, findings saved", "target_unresponsive", 1, 0, 0, true},
		{"the cutover breaker, five calls", "capability_action_unavailable", 0, 0, 5, true},

		{"no authorization, three refused calls", noAuth, 0, 0, 3, false},
		{"no authorization, many calls", noAuth, 0, 2, 40, false},
		{"no authorization, a late phase named", noAuth, 0, 25, 2, false},
		{"no authorization, findings saved by passive lookups", noAuth, 2, 0, 1, true},
	}
	for _, tc := range cases {
		if got := abortedScanProducedResults(tc.reason, tc.findings, tc.phase, tc.toolCs); got != tc.want {
			t.Errorf("%s: produced results = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The agent's two terminal events reach the session and the scan record: the
// typed reason becomes the session's abort reason (and so the record's stop
// reason), and the explanation is kept in the record's event stream, which is
// what the dashboard shows.
func TestProcessEvent_AuthorizationStopReachesTheRecord(t *testing.T) {
	s := newTestServer(t, nil)
	sctx := scanctx.New("authorization-stop", t.TempDir())
	defer sctx.Close()

	sess := &scanSession{
		id:      "authorization-stop",
		target:  "https://example.com",
		scanDir: t.TempDir(),
		record:  &ScanRecord{ID: "authorization-stop", Target: "https://example.com", Status: "running"},
		sctx:    sctx,
		server:  s,
	}
	const summary = "Scan stopped: it needs an authorization. To run this scan with an authorization, start it from New Scan"
	s.processEvent(agent.Event{Type: "error", Content: "⛔ AUTHORIZATION REQUIRED: " + summary}, sess)
	s.processEvent(agent.Event{
		Type: "finished", Content: summary,
		Aborted: true, AbortReason: agent.StopReasonAuthorizationRequired,
	}, sess)

	if sess.abortReason != agent.StopReasonAuthorizationRequired {
		t.Fatalf("abortReason = %q, want %q", sess.abortReason, agent.StopReasonAuthorizationRequired)
	}
	var kept []string
	for _, e := range sess.record.Events {
		if strings.Contains(e.Content, summary) {
			kept = append(kept, e.Type)
		}
	}
	if len(kept) != 2 || kept[0] != "error" || kept[1] != "finished" {
		t.Fatalf("events carrying the explanation in the record = %v, want [error finished]", kept)
	}

	// A delegated agent stopped by the same rule does not end the scan's session.
	child := &scanSession{
		id: "authorization-stop-child", target: "https://example.com", scanDir: t.TempDir(),
		record: &ScanRecord{ID: "authorization-stop-child", Target: "https://example.com", Status: "running"},
		sctx:   sctx, server: s,
	}
	s.processEvent(agent.Event{
		Type: "finished", Content: "Delegated agent stopped: the scan needs an authorization.", AgentID: "sub_1",
		Aborted: true, AbortReason: agent.StopReasonAuthorizationRequired,
	}, child)
	if child.abortReason != "" {
		t.Fatalf("a delegated agent's stop set the session's abort reason: %q", child.abortReason)
	}
}
