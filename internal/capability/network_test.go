package capability

import "testing"

const sampleGreppable = `# Nmap done
Host: 10.0.0.5 ()	Ports: 22/open/tcp//ssh//OpenSSH 8.9p1//, 23/open/tcp//telnet///, 80/open/tcp//http//nginx 1.24//	Ignored State: closed (97)
`

func TestParseGreppablePorts(t *testing.T) {
	ports := parseGreppablePorts(sampleGreppable)
	if len(ports) != 3 {
		t.Fatalf("got %d ports, want 3: %+v", len(ports), ports)
	}
	if ports[0].Port != 22 || ports[0].Service != "ssh" {
		t.Errorf("port0 = %+v", ports[0])
	}
	if ports[1].Service != "telnet" {
		t.Errorf("port1 service = %q", ports[1].Service)
	}
}

func TestParseGreppableUp(t *testing.T) {
	up := parseGreppableUp("Host: 192.168.1.1 ()\tStatus: Up\nHost: 192.168.1.2 ()\tStatus: Down\n")
	if len(up) != 1 || up[0] != "192.168.1.1" {
		t.Fatalf("up = %v", up)
	}
}

func TestPortScanRunFlagsTelnet(t *testing.T) {
	c, ok := ByID("network.port_scan")
	if !ok {
		t.Fatal("network.port_scan not found")
	}
	fake := func(string, []string) (ExecResult, error) { return ExecResult{Output: sampleGreppable}, nil }
	rr := Run(c, map[string]string{"host": "10.0.0.5"}, EngagementCtx{InScope: allowAll}, fake)
	if rr.Status != StatusFound {
		t.Fatalf("status = %v", rr.Status)
	}
	var medium int
	for _, f := range rr.Findings {
		if f.Severity == "medium" {
			medium++
		}
	}
	if medium != 1 { // telnet
		t.Fatalf("medium findings = %d, want 1 (telnet); findings=%+v", medium, rr.Findings)
	}
}

func TestNormalizeTLS(t *testing.T) {
	out := ExecResult{Output: "  SSLv2     disabled\n  SSLv3     enabled\n  TLSv1.0   enabled\n  TLSv1.2   enabled\n"}
	fs, _ := normalizeTLS(out, nil)
	if len(fs) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(fs), fs)
	}
	sev := map[string]string{}
	for _, f := range fs {
		sev[f.Title] = f.Severity
	}
	if sev["Weak TLS protocol enabled: SSLv3"] != "high" {
		t.Errorf("SSLv3 sev = %q", sev["Weak TLS protocol enabled: SSLv3"])
	}
	if sev["Weak TLS protocol enabled: TLSv1.0"] != "medium" {
		t.Errorf("TLSv1.0 sev = %q", sev["Weak TLS protocol enabled: TLSv1.0"])
	}
}

func TestValidators(t *testing.T) {
	ok := validateHost(false)
	if _, err := ok("host.docker.internal"); err != nil {
		t.Errorf("valid host rejected: %v", err)
	}
	if _, err := ok("a;rm -rf"); err == nil {
		t.Error("metachar host accepted")
	}
	if _, err := ok("h:80"); err == nil {
		t.Error("port accepted when not allowed")
	}
	if _, err := validateHost(true)("h:80"); err != nil {
		t.Errorf("host:port rejected: %v", err)
	}
	if _, err := validateDomain("example.com"); err != nil {
		t.Errorf("valid domain rejected: %v", err)
	}
	if _, err := validateDomain("nodot"); err == nil {
		t.Error("dotless domain accepted")
	}
}

func TestCaptureAttendedWithoutOperator(t *testing.T) {
	c, _ := ByID("network.capture")
	fake := func(string, []string) (ExecResult, error) { return ExecResult{Output: "x"}, nil }
	rr := Run(c, map[string]string{"host": "10.0.0.5"}, EngagementCtx{InScope: allowAll, HumanPresent: false}, fake)
	if rr.Status != StatusNotAssessable {
		t.Fatalf("status = %v, want not_assessable", rr.Status)
	}
}
