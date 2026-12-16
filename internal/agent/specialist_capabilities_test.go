package agent

import (
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// TestRegisterSpecialistCapabilitiesB verifies the shadow-mode wiring actually
// surfaces Category B's typed capabilities through the Agent path when B is the
// selected discipline.
func TestRegisterSpecialistCapabilitiesB(t *testing.T) {
	reg := tools.NewRegistry()
	a := &Agent{specialists: []string{"B"}, specialistMode: "active", scanCtx: &scanctx.ScanContext{ID: "verif-b"}}
	a.registerSpecialistCapabilities(reg)

	for _, name := range []string{
		"net_host_discovery", "net_port_scan", "net_tls_assess",
		"net_dns_enum", "net_masscan", "net_capture",
		"net_vuln_scan", "net_vuln_scan_aggressive", "net_nuclei_scan",
	} {
		if _, ok := reg.Get(name); !ok {
			t.Errorf("capability tool %q not registered for a B engagement", name)
		}
	}
	// Shadow mode: nothing is hidden (the caller handles any hiding; this method
	// must not touch schema visibility). The registry must still expose its set.
	if len(reg.List()) < 9 {
		t.Fatalf("expected >=9 capability tools, got %d: %v", len(reg.List()), reg.List())
	}
}

// TestRegisterSpecialistCapabilitiesHideShell verifies the opt-in cutover:
// with cfg.SpecialistHideShell on, terminal_execute is withheld from the model
// schema for a B engagement (but stays registered + executable); with it off,
// terminal_execute is left visible (shadow mode).
func TestRegisterSpecialistCapabilitiesHideShell(t *testing.T) {
	hidden := func(reg *tools.Registry) bool {
		for _, n := range reg.SchemaHiddenNames() {
			if n == "terminal_execute" {
				return true
			}
		}
		return false
	}

	// Flag ON — terminal_execute hidden from schema, still registered/executable.
	regOn := tools.NewRegistry()
	regOn.Register(&tools.Tool{Name: "terminal_execute", Execute: func(map[string]string) (tools.Result, error) { return tools.Result{}, nil }})
	aOn := &Agent{
		specialists:    []string{"B"},
		specialistMode: "active",
		scanCtx:        &scanctx.ScanContext{ID: "cutover-on"},
		cfg:            &config.Config{SpecialistHideShell: true},
	}
	aOn.registerSpecialistCapabilities(regOn)
	if !hidden(regOn) {
		t.Errorf("cutover ON: terminal_execute should be schema-hidden, hidden=%v", regOn.SchemaHiddenNames())
	}
	if !aOn.shellCutover {
		t.Errorf("cutover ON: shellCutover must be armed so the shell is refused at execution")
	}
	// Execution refusal: the shell must be blocked by the guard while armed, but
	// the typed capabilities must not be.
	if blocked, _ := aOn.shouldBlockForShellCutover("terminal_execute", nil); !blocked {
		t.Errorf("cutover ON: terminal_execute must be refused at execution")
	}
	if blocked, _ := aOn.shouldBlockForShellCutover("batch_exec", nil); !blocked {
		t.Errorf("cutover ON: batch_exec must be refused at execution")
	}
	if blocked, _ := aOn.shouldBlockForShellCutover("net_port_scan", nil); blocked {
		t.Errorf("cutover ON: typed capability net_port_scan must NOT be refused")
	}
	// python_action is the other code-exec channel: under the cutover it must be
	// refused when it reaches for a subprocess/shell or the network, but must stay
	// allowed for local data processing (otherwise the cutover would break legit
	// artifact parsing). Guards the "typed capabilities are the ONLY reach into the
	// target" invariant (DESIGN_SPEC §9).
	for _, bad := range []map[string]string{
		{"code": "import subprocess; subprocess.run(['nmap','-sV','10.0.0.1'])"},
		{"code": "import os; os.system('nikto -h http://target')"},
		{"code": "import requests; requests.get('http://target/admin')"},
		{"code": "import socket; socket.create_connection(('target',445))"},
		{"script": "import urllib.request; urllib.request.urlopen('http://target')"},
	} {
		if blocked, _ := aOn.shouldBlockForShellCutover("python_action", bad); !blocked {
			t.Errorf("cutover ON: python_action reaching subprocess/shell/network must be refused: %v", bad)
		}
	}
	for _, ok := range []map[string]string{
		{"code": "import json; d=json.load(open('/data/scan.json')); print(len(d))"},
		{"code": "import pathlib; print(sorted(pathlib.Path('/data').glob('*.txt')))"},
	} {
		if blocked, _ := aOn.shouldBlockForShellCutover("python_action", ok); blocked {
			t.Errorf("cutover ON: data-only python_action must stay allowed: %v", ok)
		}
	}
	if _, ok := regOn.Get("terminal_execute"); !ok {
		t.Errorf("cutover ON: terminal_execute must stay registered/executable, only schema-hidden")
	}
	if _, ok := regOn.Get("net_port_scan"); !ok {
		t.Errorf("cutover ON: B capabilities must still be registered")
	}

	// Flag OFF (shadow) — terminal_execute stays visible.
	regOff := tools.NewRegistry()
	regOff.Register(&tools.Tool{Name: "terminal_execute", Execute: func(map[string]string) (tools.Result, error) { return tools.Result{}, nil }})
	aOff := &Agent{
		specialists:    []string{"B"},
		specialistMode: "active",
		scanCtx:        &scanctx.ScanContext{ID: "cutover-off"},
		cfg:            &config.Config{SpecialistHideShell: false},
	}
	aOff.registerSpecialistCapabilities(regOff)
	if hidden(regOff) {
		t.Errorf("shadow mode: terminal_execute must stay visible, hidden=%v", regOff.SchemaHiddenNames())
	}
	if aOff.shellCutover {
		t.Errorf("shadow mode: shellCutover must stay disarmed")
	}
	if blocked, _ := aOff.shouldBlockForShellCutover("terminal_execute", nil); blocked {
		t.Errorf("shadow mode: terminal_execute must NOT be refused")
	}
	if blocked, _ := aOff.shouldBlockForShellCutover("python_action", map[string]string{"code": "import subprocess; subprocess.run(['nmap'])"}); blocked {
		t.Errorf("shadow mode: python_action must NOT be refused when the cutover is disarmed")
	}
}

// TestRegisterSpecialistCapabilitiesNoop verifies the method is inert when no
// specialist is selected, and for a selected profile that has no typed
// capabilities (profile S, Red Team — an engagement, not a discipline, with an
// empty capability set by design) — so non-capability scans are unchanged.
// NOTE: this previously pointed at H, but after the capability fan-out H
// (Document) has implemented doc_pdf_* capabilities; S is now the canonical
// no-capability profile.
func TestRegisterSpecialistCapabilitiesNoop(t *testing.T) {
	reg := tools.NewRegistry()
	(&Agent{}).registerSpecialistCapabilities(reg) // no specialists, nil scanCtx
	if n := len(reg.List()); n != 0 {
		t.Fatalf("registered %d tools with no specialist selected: %v", n, reg.List())
	}

	reg2 := tools.NewRegistry()
	a := &Agent{specialists: []string{"S"}, scanCtx: &scanctx.ScanContext{ID: "verif-s"}}
	a.registerSpecialistCapabilities(reg2)
	if n := len(reg2.List()); n != 0 {
		t.Fatalf("profile S (no typed capabilities) registered %d tools: %v", n, reg2.List())
	}
}
