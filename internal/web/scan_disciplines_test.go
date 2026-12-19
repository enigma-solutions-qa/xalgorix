package web

import (
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/scanctx"
)

// A scan's disciplines are what arm the authorization gate (see
// executeScanSession). A scan launched with none chosen gets them from the
// classifier, and the classifier reads the instruction the server builds around
// the operator's text. The server's own methodology text matches several
// disciplines, so every scan the server starts carries at least one and is held
// to its authorization.
//
// This test pins that on every launch path. If it fails because the classifier
// was changed to read only the operator's text (which is what the New Scan
// preview shows), do not relax it: first hold every scan the server starts to
// the authorization gate explicitly, or such scans drop out from under it.
func TestEveryLaunchPathAssignsDisciplines(t *testing.T) {
	const target = "target.invalid"
	const single = "This is a SINGLE TARGET scan. Do NOT enumerate subdomains or perform wildcard discovery. Only test the exact target URL provided. Focus on the main domain/IP only. "
	paths := []struct {
		name        string
		instruction string
	}{
		{"single target", buildAutonomousInstruction(target, single, false)},
		{"single target, local targets allowed", buildAutonomousInstruction(target, single, true)},
		{"DAST", buildDASTInstruction(target, false)},
		{"discovery, active reconnaissance", buildDiscoveryInstruction(target, "active", scanctx.RequestRatePolicy{})},
		{"discovery, passive reconnaissance", buildDiscoveryInstruction(target, "passive", scanctx.RequestRatePolicy{})},
		{"wildcard child", composeWildcardChildInstruction("a."+target, target, "", false, false, nil, "active", "active")},
		{"wildcard child, passive", composeWildcardChildInstruction("a."+target, target, "", false, false, []int{1, 22}, "passive", "passive")},
	}
	for _, p := range paths {
		if ids, _ := resolveScanSpecialists(nil, "", p.instruction, target); len(ids) == 0 {
			t.Errorf("%s: a scan launched with no chosen discipline carries none, so nothing arms its authorization gate", p.name)
		}
	}

	// What the operator typed is not what decides it: on its own this text
	// selects nothing, which is all the New Scan preview reads.
	if ids, _ := resolveScanSpecialists(nil, "", "Check the site.", target); len(ids) != 0 {
		t.Fatalf("a neutral operator instruction selects %v; pick one that selects nothing", ids)
	}
}
