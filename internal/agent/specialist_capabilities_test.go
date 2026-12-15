package agent

import (
	"testing"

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
	} {
		if _, ok := reg.Get(name); !ok {
			t.Errorf("capability tool %q not registered for a B engagement", name)
		}
	}
	// Shadow mode: nothing is hidden (the caller handles any hiding; this method
	// must not touch schema visibility). The registry must still expose its set.
	if len(reg.List()) < 6 {
		t.Fatalf("expected >=6 capability tools, got %d: %v", len(reg.List()), reg.List())
	}
}

// TestRegisterSpecialistCapabilitiesNoop verifies the method is inert when no
// specialist is selected, and for a selected discipline that has no implemented
// capabilities yet (e.g. H) — so non-pilot scans are unchanged.
func TestRegisterSpecialistCapabilitiesNoop(t *testing.T) {
	reg := tools.NewRegistry()
	(&Agent{}).registerSpecialistCapabilities(reg) // no specialists, nil scanCtx
	if n := len(reg.List()); n != 0 {
		t.Fatalf("registered %d tools with no specialist selected: %v", n, reg.List())
	}

	reg2 := tools.NewRegistry()
	a := &Agent{specialists: []string{"H"}, scanCtx: &scanctx.ScanContext{ID: "verif-h"}}
	a.registerSpecialistCapabilities(reg2)
	if n := len(reg2.List()); n != 0 {
		t.Fatalf("discipline H (no implemented caps) registered %d tools: %v", n, reg2.List())
	}
}
