package modelcap

import (
	"path/filepath"
	"testing"
)

func TestRoleRequirementLayers(t *testing.T) {
	if RoleRequirement(RolePlanner).MinPlanning == 0 {
		t.Error("planner must require planning")
	}
	if RoleRequirement(RoleVerifier).MinFindingAnalysis == 0 {
		t.Error("verifier must require finding-analysis")
	}
	if RoleRequirement(RoleExecutor).MinPlanning != 0 || RoleRequirement(RoleExecutor).MinFindingAnalysis != 0 {
		t.Error("executor should not require planning/finding-analysis beyond the base bar")
	}
}

func TestSelectSkipsMeasuredIncompatibleAndFallsBack(t *testing.T) {
	reg := New()
	// weak:1.5b is measured bad at tool-calling; good:7b is measured fine.
	reg.Put(measured("weak:1.5b", 0.30, 0.90, 0.80, 32000))
	reg.Put(measured("good:7b", 0.95, 0.90, 0.80, 32000))
	rt := NewRoster()
	rt.Roles[RoleExecutor] = []string{"weak:1.5b", "good:7b"}

	sel, ok := rt.Select(RoleExecutor, reg, nil)
	if !ok {
		t.Fatal("should have selected a model")
	}
	if sel.Model != "good:7b" {
		t.Fatalf("selected %q, want good:7b (weak should be skipped)", sel.Model)
	}
	if !sel.Fallback {
		t.Error("Fallback should be true since weak:1.5b was skipped")
	}
	if len(sel.Skipped) != 1 || sel.Skipped[0] != "weak:1.5b" {
		t.Errorf("Skipped = %v, want [weak:1.5b]", sel.Skipped)
	}
}

func TestSelectRuntimeExclusion(t *testing.T) {
	// Both measured-fine; exclude the first (it failed at runtime) -> pick second.
	reg := New()
	reg.Put(measured("a:7b", 0.95, 0.9, 0.8, 32000))
	reg.Put(measured("b:7b", 0.95, 0.9, 0.8, 32000))
	rt := NewRoster()
	rt.Roles[RoleExecutor] = []string{"a:7b", "b:7b"}

	sel, ok := rt.Select(RoleExecutor, reg, map[string]bool{"a:7b": true})
	if !ok || sel.Model != "b:7b" {
		t.Fatalf("runtime exclusion should fall back to b:7b, got %q ok=%v", sel.Model, ok)
	}
	if !sel.Fallback {
		t.Error("Fallback should be true")
	}
}

func TestSelectFallsBackToDefaultChain(t *testing.T) {
	reg := New()
	reg.Put(measured("def:7b", 0.95, 0.9, 0.8, 32000))
	rt := NewRoster()
	rt.Default = []string{"def:7b"} // no explicit verifier chain

	sel, ok := rt.Select(RoleVerifier, reg, nil)
	if !ok || sel.Model != "def:7b" {
		t.Fatalf("role with no explicit chain should use the default, got %q ok=%v", sel.Model, ok)
	}
}

func TestSelectNoneUsable(t *testing.T) {
	reg := New()
	reg.Put(measured("bad:1b", 0.1, 0.1, 0.1, 2048))
	rt := NewRoster()
	rt.Roles[RoleExecutor] = []string{"bad:1b"}

	if _, ok := rt.Select(RoleExecutor, reg, nil); ok {
		t.Fatal("a chain of only measured-incompatible models should yield ok=false")
	}
}

func TestSelectUnmeasuredIsUsable(t *testing.T) {
	// No registry data for the model -> advisory-compatible -> selectable.
	rt := NewRoster()
	rt.Roles[RolePlanner] = []string{"unprobed:latest"}
	sel, ok := rt.Select(RolePlanner, New(), nil)
	if !ok || sel.Model != "unprobed:latest" {
		t.Fatalf("unmeasured model should be selectable, got %q ok=%v", sel.Model, ok)
	}
	if sel.Verdict.Measured {
		t.Error("verdict should report Measured=false for an unprobed model")
	}
}

func TestRosterPersistenceRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "roster.json")
	rt := NewRoster()
	rt.Roles[RolePlanner] = []string{"p1", "p2"}
	rt.Roles[RoleExecutor] = []string{"e1"}
	rt.Default = []string{"d1"}
	if err := rt.Save(path); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := LoadRoster(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(got.Roles[RolePlanner]) != 2 || got.Roles[RolePlanner][1] != "p2" {
		t.Fatalf("planner chain lost: %v", got.Roles[RolePlanner])
	}
	if len(got.Default) != 1 || got.Default[0] != "d1" {
		t.Fatalf("default chain lost: %v", got.Default)
	}
}

func TestLoadRosterMissingFileIsEmpty(t *testing.T) {
	rt, err := LoadRoster(filepath.Join(t.TempDir(), "nope.json"))
	if err != nil {
		t.Fatalf("missing roster should not error: %v", err)
	}
	if _, ok := rt.Select(RoleExecutor, New(), nil); ok {
		t.Fatal("empty roster should select nothing")
	}
}
