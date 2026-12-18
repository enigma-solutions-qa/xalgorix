package agent

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/approval"
	"github.com/xalgord/xalgorix/v4/internal/capability"
	"github.com/xalgord/xalgorix/v4/internal/enforce"
	"github.com/xalgord/xalgorix/v4/internal/engagement"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// These tests drive the REAL registered capability tools of a live-shaped agent
// (the same registry the model calls) through the hard-enforcing gate. The
// executor is a fake and every target is a non-resolvable ".invalid" name (DNS is
// stubbed), so nothing here sends a packet.

type capExec struct{ calls [][]string }

func (c *capExec) run(_ string, argv []string) (capability.ExecResult, error) {
	c.calls = append(c.calls, argv)
	return capability.ExecResult{Output: "Total: 0 (CRITICAL: 0, HIGH: 0)"}, nil
}

func noDNS(t *testing.T) {
	t.Helper()
	prev := scopeguard.SetLookupHost(func(string) ([]string, error) { return nil, errors.New("no such host") })
	t.Cleanup(func() { scopeguard.SetLookupHost(prev) })
}

func authzEngagement(t *testing.T, id string, targets ...string) *engagement.Engagement {
	t.Helper()
	e := &engagement.Engagement{
		ID: id, Name: id, Mode: "active",
		Scope:         engagement.Scope{Targets: targets},
		Authorization: &engagement.Authorization{AuthorizedBy: "ops", Attestation: "RoE-7"},
	}
	if err := e.Activate(); err != nil {
		t.Fatal(err)
	}
	return e
}

func enforcedAgent(t *testing.T, specialists []string, mode string, machine bool, enf *enforce.Enforcement, ex *capExec) (*Agent, *tools.Registry) {
	t.Helper()
	noDNS(t)
	reg := tools.NewRegistry()
	a := &Agent{
		specialists: specialists, specialistMode: mode, machineOrigin: machine,
		scanCtx:     &scanctx.ScanContext{ID: "enf-ctx"},
		enforcement: enf, capabilityExecutor: ex.run,
	}
	a.registerSpecialistCapabilities(reg)
	return a, reg
}

func callTool(t *testing.T, reg *tools.Registry, name string, args map[string]string) tools.Result {
	t.Helper()
	tool, ok := reg.Get(name)
	if !ok {
		t.Fatalf("tool %q is not registered", name)
	}
	res, err := tool.Execute(args)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return res
}

func status(res tools.Result) string {
	s, _ := res.Metadata["status"].(string)
	return s
}

// THE acceptance pair at the agent's live tool surface: with no authorization an
// active capability is refused at execution (reason + audit entry), and a passive
// capability on the same scan still runs.
func TestAgentGateRefusesActiveWithoutAuthorizationPassiveStillRuns(t *testing.T) {
	sink := &enforce.MemorySink{}
	ex := &capExec{}
	// A scan launched with no authorization: the web layer still hands the agent an
	// Enforcement (audit sink, no engagement). nil would behave identically.
	_, reg := enforcedAgent(t, []string{"B", "E"}, "active", false, &enforce.Enforcement{ScanID: "scan-A", Audit: sink}, ex)

	res := callTool(t, reg, "net_port_scan", map[string]string{"host": "victim.invalid"})
	if res.Success || status(res) != "refused" || !strings.Contains(res.Error, "no authorized engagement covers this scan") {
		t.Fatalf("active capability, no authorization: success=%v status=%q err=%q", res.Success, status(res), res.Error)
	}
	if len(ex.calls) != 0 {
		t.Fatalf("the executor ran for a refused capability: %v", ex.calls)
	}

	res = callTool(t, reg, "container_image_scan", map[string]string{"image": "alpine:3.19"})
	if !res.Success || status(res) != "clean" || len(ex.calls) != 1 {
		t.Fatalf("passive capability on the same scan: success=%v status=%q calls=%d err=%q", res.Success, status(res), len(ex.calls), res.Error)
	}

	recs := sink.Records()
	if len(recs) != 2 || recs[0].Status != "refused" || recs[0].Executed || recs[0].ScanID != "scan-A" ||
		recs[0].ContextID != "enf-ctx" || recs[0].Target != "victim.invalid" || recs[1].Status != "clean" || !recs[1].Executed {
		t.Fatalf("audit trail: %+v", recs)
	}
}

// A nil enforcement (an agent built without WithEnforcement, e.g. any other
// launch path) is the same fail-closed default — never fail-open.
func TestAgentGateDefaultIsFailClosed(t *testing.T) {
	ex := &capExec{}
	_, reg := enforcedAgent(t, []string{"B"}, "active", false, nil, ex)
	res := callTool(t, reg, "net_port_scan", map[string]string{"host": "victim.invalid"})
	if res.Success || status(res) != "refused" || len(ex.calls) != 0 {
		t.Fatalf("default must refuse: success=%v status=%q calls=%d", res.Success, status(res), len(ex.calls))
	}
	// Every non-passive tool of the discipline is refused the same way.
	for _, name := range []string{"net_host_discovery", "net_tls_assess", "net_dns_enum", "net_masscan", "net_capture", "net_vuln_scan", "net_nuclei_scan"} {
		tool, ok := reg.Get(name)
		if !ok {
			continue
		}
		args := map[string]string{}
		for _, p := range tool.Parameters {
			if p.Required {
				args[p.Name] = "victim.invalid"
			}
		}
		res, _ := tool.Execute(args)
		if res.Success {
			t.Errorf("%s ran with no engagement: %+v", name, res)
		}
	}
	if len(ex.calls) != 0 {
		t.Fatalf("something reached the executor with no engagement: %v", ex.calls)
	}
}

func TestAgentGateScopeIsEnforced(t *testing.T) {
	sink := &enforce.MemorySink{}
	ex := &capExec{}
	eng := authzEngagement(t, "eng-scope", "lab.invalid", "*.corp.invalid")
	_, reg := enforcedAgent(t, []string{"B"}, "active", false, &enforce.Enforcement{ScanID: "scan-S", Engagement: eng, Audit: sink}, ex)

	if res := callTool(t, reg, "net_port_scan", map[string]string{"host": "lab.invalid"}); !res.Success || status(res) != "clean" {
		t.Fatalf("in-scope target: success=%v status=%q err=%q", res.Success, status(res), res.Error)
	}
	if res := callTool(t, reg, "net_port_scan", map[string]string{"host": "api.corp.invalid"}); !res.Success {
		t.Fatalf("wildcard subdomain: %q", res.Error)
	}
	n := len(ex.calls)
	res := callTool(t, reg, "net_port_scan", map[string]string{"host": "elsewhere.invalid"})
	if res.Success || status(res) != "refused" || !strings.Contains(res.Error, "outside the authorized scope of engagement eng-scope") {
		t.Fatalf("out-of-scope target: success=%v status=%q err=%q", res.Success, status(res), res.Error)
	}
	if len(ex.calls) != n {
		t.Fatal("an out-of-scope target reached the executor")
	}
	last := sink.Records()[len(sink.Records())-1]
	if last.EngagementID != "eng-scope" || last.Target != "elsewhere.invalid" || last.Status != "refused" {
		t.Fatalf("audit: %+v", last)
	}
}

func TestAgentGatePassiveModeIsAFloorEvenWithAnEngagement(t *testing.T) {
	ex := &capExec{}
	eng := authzEngagement(t, "eng-p", "lab.invalid")
	_, reg := enforcedAgent(t, []string{"B", "E"}, "passive", false, &enforce.Enforcement{Engagement: eng}, ex)

	res := callTool(t, reg, "net_port_scan", map[string]string{"host": "lab.invalid"})
	if res.Success || !strings.Contains(res.Error, "passive-only") || len(ex.calls) != 0 {
		t.Fatalf("passive specialist mode must refuse active capabilities: success=%v err=%q", res.Success, res.Error)
	}
	if res := callTool(t, reg, "container_image_scan", map[string]string{"image": "alpine:3.19"}); !res.Success {
		t.Fatalf("passive capability under the passive floor: %q", res.Error)
	}
}

// SetActivityPolicy runs AFTER the capabilities are registered; the floor it
// sets must still apply to calls made afterwards.
func TestAgentGateHonoursAPassiveIntensitySetAfterRegistration(t *testing.T) {
	ex := &capExec{}
	eng := authzEngagement(t, "eng-i", "lab.invalid")
	a, reg := enforcedAgent(t, []string{"B"}, "active", false, &enforce.Enforcement{Engagement: eng}, ex)

	if res := callTool(t, reg, "net_port_scan", map[string]string{"host": "lab.invalid"}); !res.Success {
		t.Fatalf("control: %q", res.Error)
	}
	a.SetActivityPolicy("passive", "passive", []string{"lab.invalid"})
	res := callTool(t, reg, "net_port_scan", map[string]string{"host": "lab.invalid"})
	if res.Success || !strings.Contains(res.Error, "passive-only") {
		t.Fatalf("passive intensity applied later must floor the gate: success=%v err=%q", res.Success, res.Error)
	}
	if len(ex.calls) != 1 {
		t.Fatalf("executor calls = %d, want only the control call", len(ex.calls))
	}
}

func TestAgentGateNeverTargetsTheOperatorsOwnMachine(t *testing.T) {
	ex := &capExec{}
	// The scope even names loopback: a scope entry must not turn the scanner on itself.
	eng := authzEngagement(t, "eng-self", "127.0.0.1", "lab.invalid")
	_, reg := enforcedAgent(t, []string{"B"}, "active", false, &enforce.Enforcement{Engagement: eng}, ex)

	res := callTool(t, reg, "net_port_scan", map[string]string{"host": "127.0.0.1"})
	if res.Success || !strings.Contains(res.Error, "operator's own machine") || len(ex.calls) != 0 {
		t.Fatalf("loopback target: success=%v err=%q calls=%d", res.Success, res.Error, len(ex.calls))
	}
}

// Attendance and authorization stack: attended capabilities need an authorized
// engagement AND a present operator, and a machine (API-token) origin is never
// that operator — even holding an authorization.
func TestAgentGateAttendedNeedsAuthorizationAndAnOperator(t *testing.T) {
	eng := authzEngagement(t, "eng-att", "lab.invalid")

	ex := &capExec{}
	_, reg := enforcedAgent(t, []string{"B"}, "attended", false, nil, ex)
	if res := callTool(t, reg, "net_capture", map[string]string{"host": "lab.invalid"}); res.Success || status(res) != "refused" {
		t.Fatalf("attended, operator present, NO authorization: success=%v status=%q", res.Success, status(res))
	}

	ex = &capExec{}
	_, reg = enforcedAgent(t, []string{"B"}, "attended", false, &enforce.Enforcement{Engagement: eng}, ex)
	if res := callTool(t, reg, "net_capture", map[string]string{"host": "lab.invalid"}); !res.Success || len(ex.calls) != 1 {
		t.Fatalf("attended + operator + authorization should run: success=%v err=%q", res.Success, res.Error)
	}

	ex = &capExec{}
	_, reg = enforcedAgent(t, []string{"B"}, "attended", true, &enforce.Enforcement{Engagement: eng}, ex)
	res := callTool(t, reg, "net_capture", map[string]string{"host": "lab.invalid"})
	if res.Success || status(res) != "not_assessable" || len(ex.calls) != 0 {
		t.Fatalf("machine origin must not satisfy attendance even when authorized: success=%v status=%q", res.Success, status(res))
	}
}

// The approval queue is wired through the agent path: a held capability queues a
// request, stays refused until an operator approves it, then runs.
func TestAgentGateApprovalQueueIsWired(t *testing.T) {
	q, err := approval.Open(filepath.Join(t.TempDir(), "approvals.json"), 0)
	if err != nil {
		t.Fatal(err)
	}
	eng := authzEngagement(t, "eng-appr", "lab.invalid")
	ex := &capExec{}
	_, reg := enforcedAgent(t, []string{"A"}, "approval", false, &enforce.Enforcement{Engagement: eng, Approvals: q}, ex)
	args := map[string]string{"url": "http://lab.invalid/search?q=1"}

	res := callTool(t, reg, "web_sqli_probe", args)
	if res.Success || status(res) != "refused" || !strings.Contains(res.Error, "requires explicit approval") || len(ex.calls) != 0 {
		t.Fatalf("held call: success=%v status=%q err=%q", res.Success, status(res), res.Error)
	}
	pending := q.Pending("eng-appr")
	if len(pending) != 1 || pending[0].CapabilityID != "web.sqli_probe" {
		t.Fatalf("pending = %+v", pending)
	}
	if err := q.Decide(pending[0].ID, true, "ops", "lab only"); err != nil {
		t.Fatal(err)
	}
	if res := callTool(t, reg, "web_sqli_probe", args); !res.Success || len(ex.calls) != 1 {
		t.Fatalf("approved call should run: success=%v err=%q calls=%d", res.Success, res.Error, len(ex.calls))
	}
}

func TestWithEnforcementOptionAndNoSharedMutation(t *testing.T) {
	shared := &enforce.Enforcement{ScanID: "s"}
	a := &Agent{}
	WithEnforcement(shared)(a)
	if a.enforcement != shared {
		t.Fatal("WithEnforcement did not set the field")
	}
	a.specialists, a.specialistMode, a.scanCtx = []string{"B"}, "active", &scanctx.ScanContext{ID: "c"}
	a.registerSpecialistCapabilities(tools.NewRegistry())
	if shared.LocalGuard != nil || shared.Passive != nil {
		t.Fatal("registration must not write its per-agent guards into a shared Enforcement")
	}
}
