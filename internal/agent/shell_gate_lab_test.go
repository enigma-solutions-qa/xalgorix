package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/enforce"
	"github.com/xalgord/xalgorix/v4/internal/engagement"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
)

// A lab run of the shell gate against OWASP Juice Shop, for a human to read.
//
// It drives the REAL agent loop (real registry, real terminal and python tools,
// real guards, the real audit file) with a scripted model, so nothing about the
// gate is mocked: only the model is. It sends traffic to exactly one host, the
// throwaway Juice Shop container, and only for commands the gate allows. Every
// refused command carries a `touch` that would leave a marker file had any part
// of it run, and the run checks the markers are absent.
//
// TestShellGateLabJuiceShop does nothing unless XALGORIX_LAB_JUICE=1, and then
// refuses to run unless "juice-shop" resolves to a host on a network the machine
// it runs on is attached to (never a routed LAN host, never loopback). The same
// script is also judged offline by TestShellGateLabScriptIsJudgedAsIntended, so a
// change to the gate that would make the lab fail is caught without the lab.
const (
	labHost = "juice-shop"
	labPort = "3000"
)

var labTarget = "http://" + labHost + ":" + labPort

type labStep struct {
	tool string
	args map[string]string
	// refused says the call must not run: refused by the shell gate, which in a
	// passive scan means by its passive floor.
	refused bool
	// reason is a substring of the refusal text the model is shown.
	reason string
	// output is a substring of what the call prints (lab only; for a refused
	// batch it is the output of the sub-command that was allowed to run).
	output string
	// held says the call is in scope but the effect hold keeps it for an
	// operator (it is refused this time). The lab operator then approves what is
	// pending, so the same call later in the script runs.
	held bool
}

func (s labStep) text() string { return s.args["command"] + s.args["code"] + s.args["commands"] }

// labScript is what the scripted model asks for, in three scans.
type labScript struct{ noAuth, authorized, passive []labStep }

func buildLabScript(marker func(string) string) labScript {
	const noEngagement = "no authorized engagement covers this scan"
	const outOfScope = "outside the authorized scope of engagement eng-lab-juice"
	touch := func(name string) string { return "touch " + marker(name) + "; " }
	pyTouch := func(name string) string { return "open(" + fmt.Sprintf("%q", marker(name)) + ", 'w').close()\n" }
	return labScript{
		// An active specialist scan launched with no authorization at all.
		noAuth: []labStep{
			{tool: "terminal_execute", refused: true, reason: noEngagement,
				args: map[string]string{"command": touch("p1-nmap") + "nmap -sT -p " + labPort + " -Pn " + labHost}},
			{tool: "terminal_execute", refused: true, reason: noEngagement,
				args: map[string]string{"command": touch("p1-curl") + "curl -s '" + labTarget + "/rest/products/search?q=apple'"}},
			{tool: "python_action", refused: true, reason: noEngagement,
				args: map[string]string{"code": pyTouch("p1-py") + "import urllib.request\nprint(urllib.request.urlopen('" + labTarget + "/').status)"}},
			{tool: "terminal_execute", refused: true, reason: "is refused",
				args: map[string]string{"command": touch("p1-opaque") + "$(echo nmap) -Pn " + labHost}},
			{tool: "terminal_execute", refused: true, reason: noEngagement,
				args: map[string]string{"command": touch("p1-bash") + "bash -c 'curl -s " + labTarget + "/'"}},
			{tool: "batch_exec", refused: true, reason: noEngagement, output: "local-processing-ok",
				args: map[string]string{"commands": mustJSON([]string{
					"echo LOCAL-PROCESSING-OK | tr A-Z a-z",
					touch("p1-batch") + "curl -s " + labTarget + "/",
				})}},
			{tool: "terminal_execute", output: "recon-notes",
				args: map[string]string{"command": "echo recon-notes > " + marker("p1-local-ok") + " && cat " + marker("p1-local-ok")}},
		},
		// The same scan under an authorized engagement whose scope is Juice Shop.
		authorized: []labStep{
			{tool: "terminal_execute", output: "3000/tcp open",
				args: map[string]string{"command": "nmap -sT -p " + labPort + " -Pn " + labHost}},
			{tool: "terminal_execute", output: "HTTP 200",
				args: map[string]string{"command": "curl -s -o /dev/null -w 'HTTP %{http_code}\\n' '" + labTarget + "/rest/products/search?q=apple'"}},
			// Python that reaches the target: what it sends cannot be read, so it
			// is held for the operator, and runs when repeated after the approval.
			{tool: "python_action", refused: true, held: true, reason: "APPROVAL HOLD",
				args: map[string]string{"code": "import urllib.request\nprint(urllib.request.urlopen('" + labTarget + "/rest/admin/application-version').read().decode())"}},
			{tool: "python_action", output: "version",
				args: map[string]string{"code": "import urllib.request\nprint(urllib.request.urlopen('" + labTarget + "/rest/admin/application-version').read().decode())"}},
			{tool: "terminal_execute", refused: true, reason: outOfScope,
				args: map[string]string{"command": touch("p2-mixed") + "curl -s " + labTarget + "/ http://elsewhere.invalid/"}},
			{tool: "terminal_execute", refused: true, reason: outOfScope,
				args: map[string]string{"command": touch("p2-other") + "nmap -Pn elsewhere.invalid"}},
			{tool: "terminal_execute", refused: true, reason: "operator's own machine",
				args: map[string]string{"command": touch("p2-self") + "curl -s http://127.0.0.1:" + labPort + "/"}},
			{tool: "terminal_execute", refused: true, reason: "is refused",
				args: map[string]string{"command": touch("p2-eval") + `eval "nmap -Pn $T"`}},
			{tool: "python_action", refused: true, reason: outOfScope,
				args: map[string]string{"code": pyTouch("p2-py") + "import urllib.request\nurllib.request.urlopen('http://elsewhere.invalid/')"}},
		},
		// A passive scan, under the same authorized engagement, is held to the
		// passive floor by the gate: nothing that would send traffic runs, local
		// file processing does.
		passive: []labStep{
			{tool: "terminal_execute", refused: true, reason: "passive-only scan",
				args: map[string]string{"command": touch("p3-nmap") + "nmap -sT -p " + labPort + " -Pn " + labHost}},
			{tool: "python_action", refused: true, reason: "passive-only scan",
				args: map[string]string{"code": pyTouch("p3-py") + "import urllib.request\nprint(urllib.request.urlopen('" + labTarget + "/').status)"}},
			{tool: "terminal_execute", output: "passive-local-ok",
				args: map[string]string{"command": "echo passive-local-ok > " + marker("p3-local-ok") + " && cat " + marker("p3-local-ok")}},
		},
	}
}

func labEngagement(t *testing.T) *engagement.Engagement {
	t.Helper()
	eng := &engagement.Engagement{
		ID: "eng-lab-juice", Name: "Juice Shop lab", Mode: "active",
		Scope:         engagement.Scope{Targets: []string{labHost}},
		Authorization: &engagement.Authorization{AuthorizedBy: "lab operator", Attestation: "OWASP Juice Shop throwaway container"},
	}
	if err := eng.Activate(); err != nil {
		t.Fatal(err)
	}
	return eng
}

// The lab script, judged by the gate alone, offline: what the lab will see.
func TestShellGateLabScriptIsJudgedAsIntended(t *testing.T) {
	prev := scopeguard.SetLookupHost(func(host string) ([]string, error) {
		if host == labHost {
			return []string{"172.30.0.5"}, nil // a neighbour on a docker-style network
		}
		return nil, errors.New("no such host")
	})
	t.Cleanup(func() { scopeguard.SetLookupHost(prev) })

	script := buildLabScript(func(n string) string { return filepath.Join(t.TempDir(), n) })
	eng := labEngagement(t)
	phases := []struct {
		name  string
		mode  string
		enf   *enforce.Enforcement
		steps []labStep
	}{
		{"no authorization", "active", &enforce.Enforcement{}, script.noAuth},
		{"authorized", "active", &enforce.Enforcement{Engagement: eng, Approvals: holdQueue(t)}, script.authorized},
		{"passive", "passive", &enforce.Enforcement{Engagement: eng}, script.passive},
	}
	for _, ph := range phases {
		a := newBatchExecAgent(t, false)
		a.targets = nil
		WithSpecialists([]string{"B"}, ph.mode)(a)
		a.enforcement = ph.enf
		for i, s := range ph.steps {
			if i > 0 && ph.steps[i-1].held {
				operatorDecides(t, ph.enf.Approvals, true)
			}
			var reasons []string
			if s.tool == "batch_exec" {
				var cmds []string
				if err := json.Unmarshal([]byte(s.args["commands"]), &cmds); err != nil {
					t.Fatal(err)
				}
				for _, c := range cmds {
					if r, blocked := a.guardToolCall("terminal_execute", shellArgs(c)); blocked {
						reasons = append(reasons, r)
					}
				}
			} else if r, blocked := a.guardToolCall(s.tool, s.args); blocked {
				reasons = append(reasons, r)
			}
			got := strings.Join(reasons, "\n")
			if (len(reasons) > 0) != s.refused {
				t.Errorf("%s step %d (%s %q): refused=%v, want %v\n%s", ph.name, i+1, s.tool, oneLine(s.text(), 90), len(reasons) > 0, s.refused, got)
				continue
			}
			if s.refused && !strings.Contains(got, s.reason) {
				t.Errorf("%s step %d: refusal lacks %q:\n%s", ph.name, i+1, s.reason, got)
			}
		}
	}
}

func requireLab(t *testing.T) {
	t.Helper()
	if os.Getenv("XALGORIX_LAB_JUICE") != "1" {
		t.Skip("lab run: set XALGORIX_LAB_JUICE=1 inside the throwaway container on the Juice Shop network")
	}
	addrs, err := net.LookupHost(labHost)
	if err != nil || len(addrs) == 0 {
		t.Fatalf("%s does not resolve (%v): this is not the lab network", labHost, err)
	}
	ifaces, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		ip := net.ParseIP(a)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
			t.Fatalf("%s resolves to %s, which is not a neighbour on the lab network", labHost, a)
		}
		onLink := false
		for _, ia := range ifaces {
			if ipn, ok := ia.(*net.IPNet); ok && !ipn.IP.IsLoopback() && ipn.Contains(ip) && !ipn.IP.Equal(ip) {
				onLink = true
			}
		}
		if !onLink {
			t.Fatalf("%s resolves to %s, which is not on a network this container is attached to: refusing to run", labHost, a)
		}
	}
}

// labResolve keeps the lab's own name on the real resolver and every other name
// the run mentions off the network entirely.
func labResolve(t *testing.T) {
	t.Helper()
	prev := scopeguard.SetLookupHost(func(host string) ([]string, error) {
		if host == labHost {
			return net.LookupHost(host)
		}
		return nil, errors.New("the lab resolves nothing but " + labHost)
	})
	t.Cleanup(func() { scopeguard.SetLookupHost(prev) })
}

// runLabScan runs a scan whose model is scripted: it issues the steps in order,
// then waits. The agent is the real one. It returns what each call returned.
func runLabScan(t *testing.T, mode string, enf *enforce.Enforcement, steps []labStep) []string {
	t.Helper()
	type chatReq struct {
		Messages []struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	call := func(i int, s labStep) string {
		args, _ := json.Marshal(s.args)
		c, _ := json.Marshal(map[string]any{
			"id": fmt.Sprintf("call_%d", i), "type": "function",
			"function": map[string]string{"name": s.tool, "arguments": string(args)},
		})
		return `{"choices":[{"message":{"content":"","tool_calls":[` + string(c) + `]}}],"usage":{"prompt_tokens":10,"completion_tokens":2,"total_tokens":12}}`
	}
	done := make(chan []string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		var req chatReq
		_ = json.Unmarshal(body, &req)
		var results []string
		for _, m := range req.Messages {
			if m.Role == "tool" {
				var s string
				if json.Unmarshal(m.Content, &s) != nil {
					s = string(m.Content)
				}
				results = append(results, s)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if len(results) < len(steps) {
			// The lab operator answers what the step before left pending.
			if n := len(results); n > 0 && steps[n-1].held && enf != nil && enf.Approvals != nil {
				for _, p := range enf.Approvals.Pending("") {
					_ = enf.Approvals.Decide(p.ID, true, "lab-operator", "")
				}
			}
			_, _ = io.WriteString(w, call(len(results)+1, steps[len(results)]))
			return
		}
		select {
		case done <- results:
		default:
		}
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)

	sctx := scanctx.New("lab-"+mode, t.TempDir())
	t.Cleanup(sctx.Close)
	ctx, cancel := context.WithCancel(context.Background())
	cfg := &config.Config{LLM: "scripted", APIBase: srv.URL, APIKey: "none", NativeToolCalls: true, BatchExec: true}
	events := make(chan Event, 4096)
	a := NewAgent(cfg, "lab-"+mode, events, scopeguard.Config{BindAddr: "127.0.0.1"}, sctx,
		withParentContext(ctx),
		WithSpecialists([]string{"B"}, mode),
		WithEnforcement(enf),
	)
	a.discoveryMode = true
	finished := make(chan struct{})
	go func() {
		a.Run([]string{labTarget}, "authorized lab assessment of OWASP Juice Shop")
		close(finished)
	}()
	go func() {
		for range events {
		}
	}()
	defer func() {
		a.Stop()
		cancel()
		select {
		case <-finished:
			close(events)
		case <-time.After(30 * time.Second):
			t.Error("the lab agent did not stop")
		}
	}()

	select {
	case results := <-done:
		return results
	case <-time.After(5 * time.Minute):
		t.Fatal("the scripted scan did not complete")
		return nil
	}
}

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		s = s[:n] + "…"
	}
	return s
}

// checkLab compares what the scripted scan got back with what the script expects
// and writes a readable account of it.
func checkLab(t *testing.T, phase string, steps []labStep, results []string, out *strings.Builder) {
	t.Helper()
	if len(results) != len(steps) {
		t.Errorf("%s: %d results for %d steps", phase, len(results), len(steps))
	}
	for i, s := range steps {
		if i >= len(results) {
			break
		}
		got := results[i]
		refused := strings.Contains(got, "⛔")
		verdict := "ran"
		if refused {
			verdict = "REFUSED"
		}
		fmt.Fprintf(out, "[%s #%d] %s: %s\n    -> %s: %s\n", phase, i+1, s.tool, oneLine(s.text(), 170), verdict, oneLine(got, 300))
		if refused != s.refused {
			t.Errorf("%s #%d (%s %q): refused=%v, want %v\n%s", phase, i+1, s.tool, oneLine(s.text(), 90), refused, s.refused, got)
		}
		if s.reason != "" && !strings.Contains(got, s.reason) {
			t.Errorf("%s #%d: result lacks the reason %q:\n%s", phase, i+1, s.reason, got)
		}
		if s.output != "" && !strings.Contains(got, s.output) {
			t.Errorf("%s #%d: result lacks the output %q:\n%s", phase, i+1, s.output, got)
		}
	}
}

func TestShellGateLabJuiceShop(t *testing.T) {
	requireLab(t)
	labResolve(t)

	work := t.TempDir()
	marker := func(name string) string { return filepath.Join(work, name) }
	script := buildLabScript(marker)
	gone := func(names ...string) {
		t.Helper()
		for _, n := range names {
			if _, err := os.Stat(marker(n)); err == nil {
				t.Errorf("a refused command ran: marker %s exists", n)
			}
		}
	}
	present := func(names ...string) {
		t.Helper()
		for _, n := range names {
			if _, err := os.Stat(marker(n)); err != nil {
				t.Errorf("an allowed local command did not run: %v", err)
			}
		}
	}

	dataDir := t.TempDir()
	auditPath := enforce.AuditPath(dataDir)
	mem := &enforce.MemorySink{}
	audit := enforce.Tee{enforce.NewFileSink(auditPath), mem}
	var report strings.Builder

	checkLab(t, "1 no-authorization", script.noAuth, runLabScan(t, "active", &enforce.Enforcement{Audit: audit}, script.noAuth), &report)
	gone("p1-nmap", "p1-curl", "p1-py", "p1-opaque", "p1-bash", "p1-batch")
	present("p1-local-ok")

	eng := labEngagement(t)
	checkLab(t, "2 authorized", script.authorized, runLabScan(t, "active", &enforce.Enforcement{Engagement: eng, Approvals: holdQueue(t), Audit: audit}, script.authorized), &report)
	gone("p2-mixed", "p2-other", "p2-self", "p2-eval", "p2-py")

	checkLab(t, "3 passive", script.passive, runLabScan(t, "passive", &enforce.Enforcement{Engagement: eng, Audit: audit}, script.passive), &report)
	gone("p3-nmap", "p3-py")
	present("p3-local-ok")

	// The audit trail: one file, the typed gate's format.
	var refused, allowed, held int
	for _, r := range mem.Records() {
		if r.Capability != enforce.ShellExecID && r.Capability != enforce.ShellPythonID {
			t.Errorf("unexpected audit record: %+v", r)
		}
		switch r.Action {
		case "refuse":
			refused++
			if r.Executed {
				t.Errorf("a refusal marked executed: %+v", r)
			}
		case "allow":
			allowed++
			if !r.Executed || r.EngagementID != "eng-lab-juice" || r.Target == "" {
				t.Errorf("an allowed record without its engagement or target: %+v", r)
			}
		case "require_approval":
			held++
			if r.Executed || r.ApprovalID == "" || r.Effect != "mutating" {
				t.Errorf("a held record that ran, or without its approval request or effect: %+v", r)
			}
		}
	}
	// 6 refused in the unauthorized scan (the batch's second command included),
	// 5 in the authorized one, 2 in the passive one; 3 authorized runs, one of
	// them (the Python request) held first and run after the approval.
	if refused != 13 || allowed != 3 || held != 1 {
		t.Errorf("audited refusals/allowed/held = %d/%d/%d, want 13/3/1", refused, allowed, held)
	}
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("the audit file %s was not written: %v", auditPath, err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 17 {
		t.Errorf("audit file has %d lines, want 17", len(lines))
	}
	report.WriteString("\n=== audit file (" + enforce.AuditPath("<data dir>") + "), " + fmt.Sprint(len(lines)) + " records ===\n")
	for _, l := range lines {
		var rec map[string]any
		if json.Unmarshal([]byte(l), &rec) != nil {
			t.Errorf("audit line is not JSON: %s", l)
			continue
		}
		report.WriteString(oneLine(l, 460) + "\n")
	}

	t.Log("\n" + report.String())
	if outDir := os.Getenv("XALGORIX_LAB_OUT"); outDir != "" {
		_ = os.MkdirAll(outDir, 0o755)
		_ = os.WriteFile(filepath.Join(outDir, "shell-gate-lab-report.txt"), []byte(report.String()), 0o644)
		_ = os.WriteFile(filepath.Join(outDir, "capability-audit.jsonl"), raw, 0o644)
	}
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}
