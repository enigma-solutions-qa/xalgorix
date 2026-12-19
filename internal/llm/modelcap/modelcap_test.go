package modelcap

import (
	"path/filepath"
	"testing"
	"time"
)

func measured(model string, tc, sj, pl Reliability, ctx int) Profile {
	// FindingAnalysis tracks planning here so a well-rounded fixture model also
	// satisfies the verifier role's finding-analysis bar; tests that need a
	// specific finding-analysis score set it on the returned profile.
	return Profile{Model: model, Capabilities: Capabilities{
		ToolCalling: tc, StructuredJSON: sj, Planning: pl, FindingAnalysis: pl, ContextWindow: ctx,
		SampleSize: 10, MeasuredAt: time.Now(),
	}}
}

func TestUnmeasuredIsAdvisoryCompatible(t *testing.T) {
	// A model with no probe data must not be hard-blocked, but must be flagged.
	v := Profile{Model: "mystery:latest"}.Check(DefaultRequirement())
	if !v.Compatible {
		t.Error("unmeasured model should be advisory-compatible, not blocked")
	}
	if v.Measured {
		t.Error("unmeasured model should report Measured=false")
	}
	if len(v.Reasons) == 0 {
		t.Error("unmeasured model should carry an advisory reason")
	}
}

func TestMeasuredAboveBarPasses(t *testing.T) {
	p := measured("good:7b", 0.95, 0.90, 0.80, 32000)
	v := p.Check(DefaultRequirement())
	if !v.Compatible || !v.Measured || len(v.Reasons) != 0 {
		t.Fatalf("good model should pass clean: %+v", v)
	}
}

func TestMeasuredBelowBarFailsWithReasons(t *testing.T) {
	// Weak tool-calling + tiny window: two specific disqualifiers.
	p := measured("weak:1.5b", 0.40, 0.90, 0.80, 4096)
	v := p.Check(DefaultRequirement())
	if v.Compatible {
		t.Fatal("below-bar model must be incompatible")
	}
	if !v.Measured {
		t.Error("a probed model must report Measured=true")
	}
	if len(v.Reasons) != 2 {
		t.Fatalf("want 2 reasons (tool-calling + context window), got %v", v.Reasons)
	}
}

func TestZeroRequirementDimensionsSkipped(t *testing.T) {
	// A requirement that only floors context window ignores low reliabilities.
	p := measured("json-weak", 0.10, 0.10, 0.10, 64000)
	v := p.Check(Requirement{MinContextWindow: 16000})
	if !v.Compatible {
		t.Fatalf("only context window required; model meets it: %+v", v)
	}
}

func TestUnknownContextWindowNotPenalized(t *testing.T) {
	// ContextWindow 0 means unknown; the gate must not fail a model for it.
	p := Profile{Model: "ctx-unknown", Capabilities: Capabilities{
		ToolCalling: 0.95, StructuredJSON: 0.90, SampleSize: 5, ContextWindow: 0,
	}}
	v := p.Check(DefaultRequirement())
	if !v.Compatible {
		t.Fatalf("unknown context window must not disqualify: %+v", v)
	}
}

func TestRegistryPersistenceRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "models.json") // exercises MkdirAll
	r := New()
	r.Put(measured("a:7b", 0.9, 0.8, 0.7, 32000))
	r.Put(measured("b:14b", 0.99, 0.95, 0.9, 128000))
	if err := r.Save(path); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if ids := got.ModelIDs(); len(ids) != 2 || ids[0] != "a:7b" || ids[1] != "b:14b" {
		t.Fatalf("round-trip model ids = %v", ids)
	}
	p, ok := got.Get("b:14b")
	if !ok || p.ContextWindow != 128000 || p.ToolCalling != 0.99 {
		t.Fatalf("round-trip lost data: %+v ok=%v", p, ok)
	}
}

func TestLoadMissingFileIsEmpty(t *testing.T) {
	r, err := Load(filepath.Join(t.TempDir(), "does-not-exist.json"))
	if err != nil {
		t.Fatalf("missing file should not error: %v", err)
	}
	if len(r.ModelIDs()) != 0 {
		t.Fatal("missing file should yield an empty registry")
	}
	// Check on an absent model is advisory-compatible, not a crash.
	if v := r.Check("whatever", DefaultRequirement()); !v.Compatible || v.Measured {
		t.Fatalf("absent model check = %+v", v)
	}
}
