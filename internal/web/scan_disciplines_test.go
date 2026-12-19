package web

import (
	"reflect"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/specialist"
)

// A scan's disciplines are what arm the authorization gate (see
// executeScanSession). A scan launched with none chosen gets them from the
// classifier, and the classifier reads the instruction the server builds around
// the operator's text. The server's own methodology text matches several
// disciplines, so every scan the server starts carries at least one and is held
// to its authorization.
//
// This test pins that on every launch path, so that the disciplines a scan runs
// with stay the ones its methodology text selects. It is no longer what holds a
// scan to its authorization: sessionDisciplines gives every scan the server
// starts a discipline whatever the text (the two tests below).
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

// A discipline list in which no key is known used to be dropped whole, which
// left the scan with no discipline and so with nothing that armed its
// authorization checks: a launch parameter that switched them off. It is now
// read as no selection, and the request text is classified as usual.
func TestUnknownDisciplineKeysAreNotAScanWithoutDisciplines(t *testing.T) {
	const target = "target.invalid"
	instruction := buildAutonomousInstruction(target, "", false)
	want, _ := resolveScanSpecialists(nil, "", instruction, target)
	if len(want) == 0 {
		t.Fatal("the instruction selects no discipline; the comparison below would prove nothing")
	}
	for _, keys := range [][]string{{"zz"}, {"", "  "}, {"not-a-discipline", "T"}} {
		got, _ := resolveScanSpecialists(keys, "", instruction, target)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("selection %q: disciplines %v, want the classified ones %v", keys, got, want)
		}
	}
	// A known key among unknown ones is still the operator's selection.
	if got, _ := resolveScanSpecialists([]string{"zz", "B"}, "", instruction, target); !reflect.DeepEqual(got, []string{"B"}) {
		t.Errorf("selection [zz B]: disciplines %v, want [B]", got)
	}
}

// Whatever the selection and the text, a scan the server launches carries a
// discipline, so it is held to an authorization.
func TestAServerLaunchedScanAlwaysCarriesADiscipline(t *testing.T) {
	cat, err := specialist.Builtin()
	if err != nil {
		t.Fatalf("catalog: %v", err)
	}
	if _, ok := cat.Lookup(fallbackDiscipline); !ok {
		t.Fatalf("the fallback discipline %q is not in the catalog", fallbackDiscipline)
	}
	for _, c := range []struct {
		name                string
		manual              []string
		instruction, target string
	}{
		{"text that selects nothing", nil, "Check the site.", "target.invalid"},
		{"no text at all", nil, "", ""},
		{"unknown keys and text that selects nothing", []string{"zz"}, "Check the site.", "target.invalid"},
	} {
		if ids, _ := resolveScanSpecialists(c.manual, "", c.instruction, c.target); len(ids) != 0 {
			t.Fatalf("%s: the text selects %v; pick one that selects nothing", c.name, ids)
		}
		ids, _ := sessionDisciplines(c.manual, "", c.instruction, c.target)
		if !reflect.DeepEqual(ids, []string{fallbackDiscipline}) {
			t.Errorf("%s: disciplines %v, want [%s]", c.name, ids, fallbackDiscipline)
		}
	}
	// A selection or a classification is kept as it is, with its mode.
	if ids, mode := sessionDisciplines([]string{"B"}, "passive", "Check the site.", "target.invalid"); !reflect.DeepEqual(ids, []string{"B"}) || mode != "passive" {
		t.Errorf("selection [B], passive: got %v %q", ids, mode)
	}
	instruction := buildAutonomousInstruction("target.invalid", "", false)
	want, _ := resolveScanSpecialists(nil, "", instruction, "target.invalid")
	if got, _ := sessionDisciplines(nil, "", instruction, "target.invalid"); !reflect.DeepEqual(got, want) {
		t.Errorf("classified disciplines %v replaced by %v", want, got)
	}
}
