package enforce

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/engagement"
	"github.com/xalgord/xalgorix/v4/internal/shellgate"
)

// Every destination is a non-resolvable ".invalid" name and nothing here runs a
// command: the shell gate decides from the text alone.

func shellJudge(enf *Enforcement, tool, text string) ShellVerdict {
	var r shellgate.Result
	if tool == "python_action" {
		r = shellgate.AnalyzePython(text)
	} else {
		r = shellgate.Analyze(text)
	}
	v := enf.JudgeShell(tool, r)
	enf.AuditShell(tool, text, "ctx-1", v)
	return v
}

func shellEnf(eng *engagement.Engagement) (*Enforcement, *MemorySink) {
	sink := &MemorySink{}
	return &Enforcement{ScanID: "scan-1", Engagement: eng, Audit: sink}, sink
}

// The acceptance pair for the shell: with no authorized engagement a command that
// reaches a target is refused with a reason and an audit entry, while local file
// processing and the passive lookups still run on the same scan.
func TestShellNoEngagementRefusesTargetsKeepsLocalAndPassive(t *testing.T) {
	enf, sink := shellEnf(nil)

	v := shellJudge(enf, "terminal_execute", "nmap -sV -p 80 victim.invalid")
	if v.Allowed || !strings.Contains(v.Reason, "no authorized engagement covers this scan") {
		t.Fatalf("nmap with no engagement: allowed=%v reason=%q", v.Allowed, v.Reason)
	}
	if !strings.Contains(v.Reason, "victim.invalid") {
		t.Fatalf("the refusal does not say what it refused: %q", v.Reason)
	}
	recs := sink.Records()
	if len(recs) != 1 {
		t.Fatalf("audit records = %d, want 1: %+v", len(recs), recs)
	}
	r := recs[0]
	if r.Capability != "shell.exec" || r.Tool != "terminal_execute" || r.Discipline != "shell" || r.Action != "refuse" ||
		r.Status != "refused" || r.Executed || r.Target != "victim.invalid" || r.ScanID != "scan-1" || r.EngagementID != "" ||
		r.ContextID != "ctx-1" || r.Mode != "active" || !strings.Contains(r.Reason, "no authorized engagement") ||
		len(r.Argv) != 1 || r.Argv[0] != "nmap -sV -p 80 victim.invalid" || r.Time.IsZero() {
		t.Fatalf("refusal audit record: %+v", r)
	}

	// Local processing: allowed, and not written to the audit trail.
	for _, cmd := range []string{
		"grep -i open scan.txt | sort -u > open.txt",
		"jq -r '.[].name_value' crt.json | sort -u",
		"cat urls.txt | wc -l",
		"echo 'nmap victim.invalid' > notes.txt",
	} {
		if v := shellJudge(enf, "terminal_execute", cmd); !v.Allowed {
			t.Fatalf("local command refused: %q: %s", cmd, v.Reason)
		}
	}
	if n := len(sink.Records()); n != 1 {
		t.Fatalf("local commands were audited: %d records", n)
	}

	// Passive recon: allowed with no engagement, audited as passive.
	v = shellJudge(enf, "terminal_execute", `curl -s "https://crt.sh/?q=%25.example.com&output=json" | jq -r '.[].name_value' | sort -u > passive_crt.txt`)
	if !v.Allowed || v.Class != "passive" {
		t.Fatalf("passive lookup: allowed=%v class=%s reason=%q", v.Allowed, v.Class, v.Reason)
	}
	recs = sink.Records()
	if len(recs) != 2 || recs[1].Action != "allow" || recs[1].Status != "allowed" || !recs[1].Executed || recs[1].Mode != "passive" {
		t.Fatalf("passive audit record: %+v", recs)
	}
}

func TestShellInScopeAllowedOutOfScopeAndExcludedRefused(t *testing.T) {
	eng := activeEngagement(t, "eng-1", []string{"victim.invalid", "10.9.0.0/24"}, "admin.victim.invalid")
	enf, sink := shellEnf(eng)

	for _, cmd := range []string{
		"nmap -sV victim.invalid",
		"curl -s http://victim.invalid/rest/products | jq .",
		"nmap -p 22 10.9.0.5",
		"T=victim.invalid; nmap -p 80 $T",
		"bash -c 'nmap victim.invalid'",
	} {
		if v := shellJudge(enf, "terminal_execute", cmd); !v.Allowed {
			t.Fatalf("in-scope command refused: %q: %s", cmd, v.Reason)
		}
	}
	recs := sink.Records()
	if len(recs) != 5 {
		t.Fatalf("audit records = %d, want 5", len(recs))
	}
	if r := recs[0]; r.Action != "allow" || r.Status != "allowed" || !r.Executed || r.Target != "victim.invalid" ||
		r.EngagementID != "eng-1" || r.ScanID != "scan-1" || !strings.Contains(r.Reason, "eng-1") {
		t.Fatalf("allow audit record: %+v", r)
	}

	for _, tc := range []struct{ cmd, want string }{
		{"curl -s http://other.invalid/", "outside the authorized scope"},
		{"nmap victim.invalid other.invalid", "other.invalid"},
		{"nmap 10.8.0.5", "outside the authorized scope"},
		{"nmap admin.victim.invalid", "outside the authorized scope"},
		{"nmap victim.invalid && curl http://other.invalid/", "other.invalid"},
	} {
		v := shellJudge(enf, "terminal_execute", tc.cmd)
		if v.Allowed || !strings.Contains(v.Reason, tc.want) {
			t.Fatalf("%q: allowed=%v reason=%q, want a refusal naming %q", tc.cmd, v.Allowed, v.Reason, tc.want)
		}
	}
	last := sink.Records()[len(sink.Records())-1]
	if last.Action != "refuse" || last.Executed || last.EngagementID != "eng-1" {
		t.Fatalf("refusal audit record: %+v", last)
	}
}

func TestShellOwnMachineGuardBeatsScope(t *testing.T) {
	eng := activeEngagement(t, "eng-1", []string{"10.9.9.9", "lab.invalid"})
	enf, _ := shellEnf(eng)
	enf.LocalGuard = func(target string) bool { return strings.Contains(target, "10.9.9.9") }

	v := shellJudge(enf, "terminal_execute", "curl http://10.9.9.9:9137/api/status")
	if v.Allowed || !strings.Contains(v.Reason, "operator's own machine") {
		t.Fatalf("own machine: allowed=%v reason=%q", v.Allowed, v.Reason)
	}
	if v := shellJudge(enf, "terminal_execute", "nmap lab.invalid 10.9.9.9"); v.Allowed {
		t.Fatalf("a command naming the own machine among others must be refused")
	}
	if v := shellJudge(enf, "terminal_execute", "nmap lab.invalid"); !v.Allowed {
		t.Fatalf("a non-local in-scope host must still run: %s", v.Reason)
	}
}

func TestShellPassiveFloor(t *testing.T) {
	eng := activeEngagement(t, "eng-1", []string{"victim.invalid"})
	enf, sink := shellEnf(eng)
	enf.Passive = func() bool { return true }

	v := shellJudge(enf, "terminal_execute", "nmap victim.invalid")
	if v.Allowed || !strings.Contains(v.Reason, "passive-only scan") {
		t.Fatalf("passive scan + network command: allowed=%v reason=%q", v.Allowed, v.Reason)
	}
	if v := shellJudge(enf, "terminal_execute", "grep open scan.txt"); !v.Allowed {
		t.Fatalf("local processing under the passive floor: %s", v.Reason)
	}
	if v := shellJudge(enf, "terminal_execute", "whois example.com"); !v.Allowed || v.Class != "passive" {
		t.Fatalf("passive lookup under the passive floor: %+v", v)
	}
	if n := len(sink.Records()); n != 2 {
		t.Fatalf("audit records = %d, want 2 (a refusal and a passive lookup)", n)
	}

	// An engagement that is itself passive floors the shell the same way.
	pe := activeEngagement(t, "eng-p", []string{"victim.invalid"})
	pe.Mode = "PASSIVE"
	enf2, _ := shellEnf(pe)
	if v := shellJudge(enf2, "terminal_execute", "nmap victim.invalid"); v.Allowed || !strings.Contains(v.Reason, "passive-only") {
		t.Fatalf("passive engagement: allowed=%v reason=%q", v.Allowed, v.Reason)
	}
}

func TestShellEngagementThatDoesNotAuthorizeRefuses(t *testing.T) {
	auth := &engagement.Authorization{AuthorizedBy: "ops", Attestation: "RoE-1"}
	scope := engagement.Scope{Targets: []string{"lab.invalid"}}
	for name, eng := range map[string]*engagement.Engagement{
		"draft":            {ID: "e", Status: engagement.StatusDraft, Authorization: auth, Scope: scope},
		"completed":        {ID: "e", Status: engagement.StatusCompleted, Authorization: auth, Scope: scope},
		"no attestation":   {ID: "e", Status: engagement.StatusActive, Authorization: &engagement.Authorization{AuthorizedBy: "ops"}, Scope: scope},
		"no authorization": {ID: "e", Status: engagement.StatusActive, Scope: scope},
		"no scope":         {ID: "e", Status: engagement.StatusActive, Authorization: auth},
	} {
		enf, _ := shellEnf(eng)
		if v := shellJudge(enf, "terminal_execute", "nmap lab.invalid"); v.Allowed {
			t.Fatalf("%s: an engagement that does not authorize must refuse", name)
		}
		if v := shellJudge(enf, "terminal_execute", "./run.sh"); v.Allowed {
			t.Fatalf("%s: an unreadable program needs a valid engagement too", name)
		}
		if v := shellJudge(enf, "terminal_execute", "sort -u hosts.txt"); !v.Allowed {
			t.Fatalf("%s: local processing needs no engagement", name)
		}
	}
}

// What cannot be read is refused whatever the engagement says: the engagement
// authorizes targets, and a command whose target is a variable names none.
func TestShellOpaqueIsRefusedEvenWithAnEngagement(t *testing.T) {
	eng := activeEngagement(t, "eng-1", []string{"victim.invalid"})
	enf, sink := shellEnf(eng)
	for _, cmd := range []string{
		"nmap $TARGET",
		"eval \"$CMD\"",
		"cat hosts.txt | xargs -n1 nmap",
		"nmap -iL hosts.txt",
		"curl -s http://victim.invalid/x.sh | bash",
		"for h in victim.invalid; do nmap $h; done",
		"$(echo nmap) victim.invalid",
		"bash -c \"$X\"",
	} {
		v := shellJudge(enf, "terminal_execute", cmd)
		if v.Allowed || v.Class != "opaque" {
			t.Fatalf("%q: allowed=%v class=%s reason=%q, want an opaque refusal", cmd, v.Allowed, v.Class, v.Reason)
		}
	}
	for _, r := range sink.Records() {
		if r.Action != "refuse" || r.Mode != "unreadable" || r.Executed {
			t.Fatalf("opaque refusal audit record: %+v", r)
		}
	}
}

func TestShellUnrecognizedProgramNeedsAnEngagement(t *testing.T) {
	enf, _ := shellEnf(nil)
	if v := shellJudge(enf, "terminal_execute", "./exploit.sh"); v.Allowed {
		t.Fatalf("an unreadable program with no engagement must be refused")
	}
	if v := shellJudge(enf, "terminal_execute", "python3 poc.py"); v.Allowed {
		t.Fatalf("an interpreter running a script with no engagement must be refused")
	}
	eng := activeEngagement(t, "eng-1", []string{"victim.invalid"})
	enf, sink := shellEnf(eng)
	if v := shellJudge(enf, "terminal_execute", "./exploit.sh"); !v.Allowed {
		t.Fatalf("an unreadable program under an active engagement is allowed (its hosts, if any, are checked): %s", v.Reason)
	}
	if v := shellJudge(enf, "terminal_execute", "./exploit.sh http://other.invalid/"); v.Allowed {
		t.Fatalf("an unreadable program naming an out-of-scope host must be refused")
	}
	recs := sink.Records()
	if len(recs) != 2 || recs[0].Action != "allow" || !strings.Contains(recs[0].Reason, "runs a program the gate cannot read") {
		t.Fatalf("audit of the unreadable program: %+v", recs)
	}
}

func TestShellPython(t *testing.T) {
	get := `import requests
print(requests.get("http://victim.invalid/rest/products").text)`
	enf, sink := shellEnf(nil)
	if v := shellJudge(enf, "python_action", get); v.Allowed {
		t.Fatalf("python reaching a target with no engagement must be refused")
	}
	if v := shellJudge(enf, "python_action", `print(sum(range(10)))`); v.Allowed {
		t.Fatalf("python with no engagement cannot be shown to stay local, so it is refused")
	}
	if r := sink.Records()[0]; r.Capability != "shell.python" || r.Tool != "python_action" || r.Action != "refuse" {
		t.Fatalf("python audit record: %+v", r)
	}

	eng := activeEngagement(t, "eng-1", []string{"victim.invalid"})
	enf, _ = shellEnf(eng)
	if v := shellJudge(enf, "python_action", get); !v.Allowed {
		t.Fatalf("python naming an in-scope host: %s", v.Reason)
	}
	if v := shellJudge(enf, "python_action", strings.ReplaceAll(get, "victim.invalid", "other.invalid")); v.Allowed {
		t.Fatalf("python naming an out-of-scope host must be refused")
	}
	for _, code := range []string{
		"import subprocess\nsubprocess.run(['nmap', 'victim.invalid'])",
		"import os\nos.system('nmap victim.invalid')",
		"import requests, sys\nrequests.get(sys.argv[1])",
		"__import__('os').system('id')",
	} {
		if v := shellJudge(enf, "python_action", code); v.Allowed || v.Class != "opaque" {
			t.Fatalf("%q: allowed=%v class=%s, want an opaque refusal even with an engagement", code, v.Allowed, v.Class)
		}
	}
}

func TestShellNilEnforcementIsDenyAll(t *testing.T) {
	var enf *Enforcement
	v := enf.JudgeShell("terminal_execute", shellgate.Analyze("nmap victim.invalid"))
	if v.Allowed {
		t.Fatalf("a nil enforcement must refuse a command that reaches a target")
	}
	if v := enf.JudgeShell("terminal_execute", shellgate.Analyze("ls -la")); !v.Allowed {
		t.Fatalf("a nil enforcement still lets local commands run")
	}
	enf.AuditShell("terminal_execute", "nmap victim.invalid", "c", v) // must not panic
}

func TestShellAuditGoesToTheSameJSONLFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit", "capability-audit.jsonl")
	eng := activeEngagement(t, "eng-1", []string{"victim.invalid"})
	enf := &Enforcement{ScanID: "scan-9", Engagement: eng, Audit: NewFileSink(path)}
	shellJudge(enf, "terminal_execute", "nmap victim.invalid")
	shellJudge(enf, "terminal_execute", "nmap other.invalid")

	fh, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	var lines []map[string]any
	sc := bufio.NewScanner(fh)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("not JSON: %q", sc.Text())
		}
		lines = append(lines, m)
	}
	if len(lines) != 2 {
		t.Fatalf("lines = %d, want 2", len(lines))
	}
	if lines[0]["capability"] != "shell.exec" || lines[0]["action"] != "allow" || lines[0]["scan_id"] != "scan-9" || lines[0]["engagement_id"] != "eng-1" || lines[0]["executed"] != true {
		t.Fatalf("allow line: %v", lines[0])
	}
	if lines[1]["action"] != "refuse" || lines[1]["executed"] != false {
		t.Fatalf("refuse line: %v", lines[1])
	}
}

func TestRedactCommand(t *testing.T) {
	for _, tc := range []struct{ in, mustNot, must string }{
		{`curl -H "Authorization: Bearer abc.def.ghi" http://x.invalid/`, "abc.def.ghi", "Authorization: Bearer [redacted]"},
		{`curl -H 'Cookie: session=hunter2; id=9' http://x.invalid/`, "hunter2", "Cookie: [redacted]"},
		{`curl -u admin:hunter2 http://x.invalid/`, "hunter2", "-u admin:[redacted]"},
		{`curl --user admin:hunter2 http://x.invalid/`, "hunter2", "--user admin:[redacted]"},
		{`curl -d 'user=a&password=hunter2' http://x.invalid/`, "hunter2", "password=[redacted]"},
		{`curl http://admin:hunter2@x.invalid/`, "hunter2", "http://admin:[redacted]@x.invalid/"},
		{`sshpass -p hunter2 ssh a@x.invalid`, "hunter2", "sshpass -p [redacted]"},
		{`export API_KEY=hunter2; nmap x.invalid`, "hunter2", "API_KEY=[redacted]"},
	} {
		got := RedactCommand(tc.in)
		if strings.Contains(got, tc.mustNot) || !strings.Contains(got, tc.must) {
			t.Fatalf("RedactCommand(%q) = %q, want it to mask %q and contain %q", tc.in, got, tc.mustNot, tc.must)
		}
	}
	// A target is not a credential.
	for _, in := range []string{`nuclei -u juice-shop:3000 -t cves/`, `nmap -p 80 victim.invalid`, `curl -u http://victim.invalid/ x`} {
		if got := RedactCommand(in); got != in {
			t.Fatalf("RedactCommand(%q) = %q, want it unchanged", in, got)
		}
	}
	long := RedactCommand("echo " + strings.Repeat("a", 5000))
	if len(long) > maxAuditCommand+64 || !strings.Contains(long, "truncated") {
		t.Fatalf("long command not truncated: %d bytes", len(long))
	}
}

// Radio tools are attended-only as typed capabilities; through the shell they are
// held to the same rule: an operator present AND an authorization, never either
// alone.
func TestShellRadioToolsNeedAnOperatorAndAnAuthorization(t *testing.T) {
	eng := activeEngagement(t, "eng-radio", []string{"lab.invalid"})
	for _, cmd := range []string{
		"airodump-ng wlan0",
		"sudo aireplay-ng --deauth 5 -a 00:11:22:33:44:55 wlan0",
		"hcitool scan",
		"timeout 20 bluetoothctl scan on",
		"bettercap -iface wlan0",
	} {
		r := shellgate.Analyze(cmd)
		// No operator present: refused whatever the engagement says.
		v := (&Enforcement{Engagement: eng}).JudgeShell("terminal_execute", r)
		if v.Allowed || !strings.Contains(v.Reason, "radio tool") {
			t.Errorf("%q with an engagement but no operator: %+v", cmd, v)
		}
		v = (&Enforcement{Engagement: eng, HumanPresent: func() bool { return false }}).JudgeShell("terminal_execute", r)
		if v.Allowed {
			t.Errorf("%q with HumanPresent false: %+v", cmd, v)
		}
		// An operator is present, but nothing authorizes the scan.
		v = (&Enforcement{HumanPresent: func() bool { return true }}).JudgeShell("terminal_execute", r)
		if v.Allowed || !strings.Contains(v.Reason, "no authorized engagement") {
			t.Errorf("%q with an operator but no engagement: %+v", cmd, v)
		}
		// Both: allowed, and audited.
		v = (&Enforcement{Engagement: eng, HumanPresent: func() bool { return true }}).JudgeShell("terminal_execute", r)
		if !v.Allowed || !v.Audited {
			t.Errorf("%q with an operator and an engagement: %+v", cmd, v)
		}
	}
	// A command that only mentions a radio tool's name is not running it.
	if v := (&Enforcement{}).JudgeShell("terminal_execute", shellgate.Analyze("echo airodump-ng wlan0 > notes.txt")); !v.Allowed {
		t.Errorf("a mention is not a run: %+v", v)
	}
}

// Under the passive floor Python never runs, with or without an engagement: it
// cannot be shown to stay off the network. Code that only parses a file is
// refused for that reason and told what to use instead; code that names a
// destination, or hides one, is refused as traffic or as unreadable.
func TestShellPassiveFloorNeverRunsPython(t *testing.T) {
	for name, eng := range map[string]*engagement.Engagement{
		"no engagement":            nil,
		"an authorized engagement": activeEngagement(t, "eng-py", []string{"victim.invalid"}),
	} {
		enf, sink := shellEnf(eng)
		enf.Passive = func() bool { return true }

		v := shellJudge(enf, "python_action", "import json\nprint(len(json.load(open('crt.json'))))")
		if v.Allowed || !strings.Contains(v.Reason, "passive-only scan") || !strings.Contains(v.Reason, "cannot be shown to stay off the network") ||
			!strings.Contains(v.Reason, "jq") {
			t.Errorf("%s, data-only python: %+v", name, v)
		}
		v = shellJudge(enf, "python_action", "import urllib.request\nurllib.request.urlopen('http://victim.invalid/')")
		if v.Allowed || !strings.Contains(v.Reason, "would send traffic") || !strings.Contains(v.Reason, "http://victim.invalid/") {
			t.Errorf("%s, python that names a destination: %+v", name, v)
		}
		v = shellJudge(enf, "python_action", "import importlib\nm = importlib.import_module('socket')")
		if v.Allowed || v.Class != "opaque" {
			t.Errorf("%s, python that loads a module by name: %+v", name, v)
		}
		v = shellJudge(enf, "terminal_execute", `python3 -c "print(1)"`)
		if v.Allowed || !strings.Contains(v.Reason, "passive-only scan") {
			t.Errorf("%s, python through the shell: %+v", name, v)
		}
		if n := len(sink.Records()); n != 4 {
			t.Errorf("%s: audit records = %d, want 4 refusals", name, n)
		}
		for _, r := range sink.Records() {
			if r.Action != "refuse" || r.Executed {
				t.Errorf("%s: %+v", name, r)
			}
		}
	}
}

// The same floor while only the scan's reconnaissance is passive-only: the
// verdicts are the passive floor's, only the words differ, so that a scan whose
// testing is active is not told to relaunch in another mode.
func TestShellPassiveFloorWordsAReconOnlyFloor(t *testing.T) {
	enf, sink := shellEnf(activeEngagement(t, "eng-rc", []string{"victim.invalid"}))
	enf.Passive = func() bool { return true }
	enf.PassiveRecon = func() bool { return true }

	v := shellJudge(enf, "terminal_execute", "nmap victim.invalid")
	if v.Allowed || !strings.HasPrefix(v.Reason, PassiveReconLead) || !strings.Contains(v.Reason, "reconnaissance is passive-only") ||
		strings.Contains(v.Reason, "passive-only scan") || strings.Contains(v.Reason, "launch the scan") {
		t.Fatalf("network command: %+v", v)
	}
	v = shellJudge(enf, "python_action", "import json\nprint(len(json.load(open('crt.json'))))")
	if v.Allowed || !strings.HasPrefix(v.Reason, PassiveReconLead) || !strings.Contains(v.Reason, "cannot be shown to stay off the network") {
		t.Fatalf("data-only python: %+v", v)
	}
	if v := shellJudge(enf, "terminal_execute", "grep open scan.txt"); !v.Allowed {
		t.Fatalf("local processing: %s", v.Reason)
	}
	if v := shellJudge(enf, "terminal_execute", "whois example.com"); !v.Allowed || v.Class != "passive" {
		t.Fatalf("passive lookup: %+v", v)
	}
	if n := len(sink.Records()); n != 3 {
		t.Fatalf("audit records = %d, want 3 (two refusals and a passive lookup)", n)
	}

	// The seam only words a refusal: on its own it floors nothing.
	enf, _ = shellEnf(activeEngagement(t, "eng-rc2", []string{"victim.invalid"}))
	enf.PassiveRecon = func() bool { return true }
	if v := shellJudge(enf, "terminal_execute", "nmap victim.invalid"); !v.Allowed {
		t.Fatalf("an authorized scan that is not passive was floored by the wording seam: %s", v.Reason)
	}
}
