package capability

import (
	"strings"
	"testing"
)

// TestValidateOSClass covers the closed OS vocabulary and its synonyms.
func TestValidateOSClass(t *testing.T) {
	ok := map[string]string{
		"": "auto", "auto": "auto", "Windows": "windows", "win": "windows",
		"linux": "linux", "unix": "linux", "macOS": "macos", "osx": "macos",
		"darwin": "macos", "network": "network", "router": "network", "iot": "network",
	}
	for in, want := range ok {
		got, err := validateOSClass(in)
		if err != nil || got != want {
			t.Errorf("validateOSClass(%q) = (%q,%v), want (%q,nil)", in, got, err, want)
		}
	}
	if _, err := validateOSClass("plan9"); err == nil {
		t.Error("validateOSClass(plan9) should error")
	}
}

// TestNmapVulnArgvOSSelection checks OS-tuned script/port selection and the
// safe-vs-aggressive selector (DoS always excluded; safe excludes intrusive).
func TestNmapVulnArgvOSSelection(t *testing.T) {
	join := func(a []string) string { return strings.Join(a, " ") }

	safeAuto := join(nmapVulnArgv("10.0.0.1", "auto", false))
	if !strings.Contains(safeAuto, "(vuln or safe) and not (intrusive or dos or exploit)") {
		t.Errorf("safe selector missing/incorrect: %s", safeAuto)
	}
	if !strings.Contains(safeAuto, "vulners") || !strings.Contains(safeAuto, "--top-ports,1000") && !strings.Contains(safeAuto, "--top-ports 1000") {
		t.Errorf("auto scan should carry vulners + top-ports: %s", safeAuto)
	}

	win := join(nmapVulnArgv("10.0.0.1", "windows", false))
	for _, want := range []string{"smb-os-discovery", "rdp-ntlm-info", "445", "3389"} {
		if !strings.Contains(win, want) {
			t.Errorf("windows safe scan missing %q: %s", want, win)
		}
	}
	if strings.Contains(win, "smb-vuln-ms17-010") {
		t.Errorf("windows SAFE scan must not include intrusive ms17-010: %s", win)
	}

	winAgg := join(nmapVulnArgv("10.0.0.1", "windows", true))
	if !strings.Contains(winAgg, "smb-vuln-ms17-010") {
		t.Errorf("windows aggressive scan should include ms17-010: %s", winAgg)
	}
	if !strings.Contains(winAgg, "not dos") || strings.Contains(winAgg, "(vuln or safe)") {
		t.Errorf("aggressive selector wrong (must be intrusive set, DoS excluded): %s", winAgg)
	}

	net := join(nmapVulnArgv("10.0.0.1", "network", false))
	for _, want := range []string{"snmp-info", "ssl-enum-ciphers", "161"} {
		if !strings.Contains(net, want) {
			t.Errorf("network scan missing %q: %s", want, net)
		}
	}
	if strings.Contains(net, "snmp-brute") {
		t.Errorf("network SAFE scan must not include intrusive snmp-brute: %s", net)
	}
}

const vulnersOut = `
Nmap scan report for 10.0.0.1
22/tcp open  ssh     OpenSSH 6.9 (protocol 2.0)
| vulners:
|   cpe:/a:openbsd:openssh:6.9:
|       CVE-2015-5600   8.5     https://vulners.com/cve/CVE-2015-5600
|       CVE-2016-10009  7.5     https://vulners.com/cve/CVE-2016-10009
|_      CVE-2007-2768   1.2     https://vulners.com/cve/CVE-2007-2768
`

// TestNormalizeNmapVulnVulners maps vulners CVE+CVSS lines to version-inferred
// findings with the right severity, confidence and exploit-lookup pivot.
func TestNormalizeNmapVulnVulners(t *testing.T) {
	fs, err := normalizeNmapVuln(ExecResult{Output: vulnersOut}, map[string]string{"host": "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 3 {
		t.Fatalf("want 3 vulners findings, got %d: %+v", len(fs), fs)
	}
	bySev := map[string]int{}
	for _, f := range fs {
		bySev[f.Severity]++
		if f.Confidence != "needs-review" {
			t.Errorf("vulners finding should be needs-review, got %q", f.Confidence)
		}
		if f.Status != StatusFound {
			t.Errorf("want StatusFound, got %q", f.Status)
		}
		if len(f.Pivots) != 1 || f.Pivots[0].CapabilityID != "exploitation.exploit_lookup" {
			t.Errorf("finding should offer one exploit_lookup pivot: %+v", f.Pivots)
		}
	}
	// 8.5 -> high, 7.5 -> high, 1.2 -> low
	if bySev["high"] != 2 || bySev["low"] != 1 {
		t.Errorf("severity map wrong: %v", bySev)
	}
}

const ms17Out = `
Nmap scan report for 10.0.0.2
445/tcp open  microsoft-ds
Host script results:
| smb-vuln-ms17-010:
|   VULNERABLE:
|   Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)
|     State: VULNERABLE
|     IDs:  CVE:CVE-2017-0143
|     Risk factor: HIGH
|_    References: https://technet.microsoft.com/library/security/ms17-010.aspx
| smb2-security-mode:
|   3.1.1:
|_    Message signing enabled but not required
`

// TestNormalizeNmapVulnVulnerableBlock emits one tool-asserted finding for the
// VULNERABLE NSE block, carries its CVE into the pivot, and does NOT emit for a
// benign script block in the same output.
func TestNormalizeNmapVulnVulnerableBlock(t *testing.T) {
	fs, err := normalizeNmapVuln(ExecResult{Output: ms17Out}, map[string]string{"host": "10.0.0.2"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("want exactly 1 finding (ms17-010 only), got %d: %+v", len(fs), fs)
	}
	f := fs[0]
	if !strings.Contains(f.Title, "smb-vuln-ms17-010") {
		t.Errorf("title should name the script: %q", f.Title)
	}
	if f.Confidence != "tool-asserted" || f.Severity != "high" {
		t.Errorf("want tool-asserted/high, got %q/%q", f.Confidence, f.Severity)
	}
	if len(f.Pivots) != 1 || !strings.Contains(f.Pivots[0].Reason, "CVE-2017-0143") {
		t.Errorf("should pivot on CVE-2017-0143: %+v", f.Pivots)
	}
}

// TestNormalizeNmapVulnClean returns no findings for benign output.
func TestNormalizeNmapVulnClean(t *testing.T) {
	// A COMPLETED clean scan: benign services and the "Nmap done" trailer nmap
	// prints when it finishes. No vulns -> no findings (the runner records clean).
	clean := "Nmap scan report for 10.0.0.3\n22/tcp open ssh OpenSSH 9.6\n80/tcp open http nginx 1.25\n" +
		"Nmap done: 1 IP address (1 host up) scanned in 12.34 seconds\n"
	fs, err := normalizeNmapVuln(ExecResult{Output: clean, ExitCode: 0}, map[string]string{"host": "10.0.0.3"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("completed benign output should yield no findings, got %+v", fs)
	}
}

// TestNormalizeNmapVulnTruncated is the §14.13 fail-closed regression: a scan
// killed by the executor timeout (no "Nmap done" trailer, negative exit) with no
// findings must be not_assessable, NEVER clean.
func TestNormalizeNmapVulnTruncated(t *testing.T) {
	// Only a partial banner, no completion marker, killed (exit -1).
	partial := "Starting Nmap 7.94\nNmap scan report for 10.0.0.3\n22/tcp open ssh\n"
	fs, err := normalizeNmapVuln(ExecResult{Output: partial, ExitCode: -1}, map[string]string{"host": "10.0.0.3"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Status != StatusNotAssessable {
		t.Fatalf("truncated/killed scan must be not_assessable, got %+v", fs)
	}
}

const nucleiOut = `{"template-id":"CVE-2021-41773","info":{"name":"Apache 2.4.49 Path Traversal","severity":"critical","classification":{"cve-id":["CVE-2021-41773"]}},"matched-at":"http://10.0.0.4/"}
not-json-noise
{"template-id":"snmp-default-communities","info":{"name":"SNMP default community","severity":"medium"},"host":"10.0.0.4"}`

// TestNormalizeNuclei maps JSONL matches to findings, mapping severity and
// turning any CVE classification into an exploit-lookup pivot.
func TestNormalizeNuclei(t *testing.T) {
	fs, err := normalizeNetNuclei(ExecResult{Output: nucleiOut}, map[string]string{"host": "10.0.0.4"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 2 {
		t.Fatalf("want 2 nuclei findings, got %d: %+v", len(fs), fs)
	}
	if fs[0].Severity != "critical" || len(fs[0].Pivots) != 1 {
		t.Errorf("first finding should be critical with a CVE pivot: %+v", fs[0])
	}
	if fs[1].Severity != "medium" || len(fs[1].Pivots) != 0 {
		t.Errorf("second finding should be medium with no CVE pivot: %+v", fs[1])
	}
}

// TestVulnScanGate exercises the policy gate: the safe scan runs; the aggressive
// scan is held (not_assessable without an operator, approval-required with one,
// allowed only with operator present AND approval) under network's
// exploitation:attended rule.
func TestVulnScanGate(t *testing.T) {
	pol := NewEngagementPolicy(nil, nil).WithExploitation(map[string]string{"network": "attended"})
	inScope := func(string) bool { return true }

	safe, ok := ByID("network.vuln_scan")
	if !ok {
		t.Fatal("network.vuln_scan not registered")
	}
	if d := Decide(safe, "192.0.2.1", EngagementCtx{Policy: pol, InScope: inScope}); d.Action != ActAllow {
		t.Errorf("safe vuln_scan should ActAllow, got %v (%s)", d.Action, d.Reason)
	}

	agg, ok := ByID("network.vuln_scan_aggressive")
	if !ok {
		t.Fatal("network.vuln_scan_aggressive not registered")
	}
	if agg.Effect != Intrusive || agg.Mode != Approval {
		t.Fatalf("aggressive cap should be Intrusive/Approval, got %v/%v", agg.Effect, agg.Mode)
	}
	// no operator present -> attended discipline rule -> not_assessable
	if d := Decide(agg, "192.0.2.1", EngagementCtx{Policy: pol, InScope: inScope, HumanPresent: false}); d.Action != ActNotAssessable {
		t.Errorf("aggressive w/o operator should be ActNotAssessable, got %v (%s)", d.Action, d.Reason)
	}
	// operator present, no approval -> require approval
	if d := Decide(agg, "192.0.2.1", EngagementCtx{Policy: pol, InScope: inScope, HumanPresent: true}); d.Action != ActRequireApproval {
		t.Errorf("aggressive w/ operator, no approval should be ActRequireApproval, got %v (%s)", d.Action, d.Reason)
	}
	// operator present + approval -> allow
	grant := func(string, string) bool { return true }
	if d := Decide(agg, "192.0.2.1", EngagementCtx{Policy: pol, InScope: inScope, HumanPresent: true, ApprovalGranted: grant}); d.Action != ActAllow {
		t.Errorf("aggressive w/ operator + approval should be ActAllow, got %v (%s)", d.Action, d.Reason)
	}
}

// TestNormalizeNetNucleiTruncated is the §14.13 fail-closed regression: a nuclei
// run killed by the executor timeout (negative exit, no matches) must be
// not_assessable, never clean.
func TestNormalizeNetNucleiTruncated(t *testing.T) {
	fs, err := normalizeNetNuclei(ExecResult{Output: "", ExitCode: -1}, map[string]string{"host": "10.0.0.4"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Status != StatusNotAssessable {
		t.Fatalf("killed nuclei run must be not_assessable, got %+v", fs)
	}
}
