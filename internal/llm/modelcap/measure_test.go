package modelcap

import (
	"context"
	"errors"
	"testing"
)

// fakeProber returns a fixed OK fraction per kind and a fixed latency, and can
// inject errors, so Measure's aggregation is tested without a live model.
type fakeProber struct {
	okEvery map[ProbeKind]int // return OK on every Nth call (1 = always, 2 = half, 0 = never)
	calls   map[ProbeKind]int
	latency int
	errOn   ProbeKind // probes of this kind return an error
}

func (f *fakeProber) Probe(_ context.Context, _ string, kind ProbeKind) (ProbeOutcome, error) {
	if f.calls == nil {
		f.calls = map[ProbeKind]int{}
	}
	f.calls[kind]++
	if kind == f.errOn {
		return ProbeOutcome{LatencyMS: f.latency}, errors.New("probe error")
	}
	every := f.okEvery[kind]
	ok := every > 0 && f.calls[kind]%every == 0
	return ProbeOutcome{OK: ok, LatencyMS: f.latency}, nil
}

func TestMeasureAggregatesReliability(t *testing.T) {
	f := &fakeProber{
		okEvery: map[ProbeKind]int{
			ProbeToolCall:        1, // always OK  -> 1.0
			ProbeStructuredJSON:  2, // every 2nd  -> 0.5
			ProbePlanning:        0, // never      -> 0.0
			ProbeFindingAnalysis: 1,
		},
		latency: 120,
	}
	c := Measure(context.Background(), f, "m:7b", 10, 32000, 4096)
	if c.ToolCalling != 1.0 {
		t.Errorf("tool-calling = %v, want 1.0", c.ToolCalling)
	}
	if c.StructuredJSON != 0.5 {
		t.Errorf("structured-json = %v, want 0.5", c.StructuredJSON)
	}
	if c.Planning != 0.0 {
		t.Errorf("planning = %v, want 0.0", c.Planning)
	}
	if c.MedianLatencyMS != 120 {
		t.Errorf("median latency = %d, want 120", c.MedianLatencyMS)
	}
	if c.ContextWindow != 32000 || c.GPUMemMB != 4096 {
		t.Errorf("window/gpu not recorded: %d / %d", c.ContextWindow, c.GPUMemMB)
	}
	if c.SampleSize != 10 || !c.Measured() {
		t.Errorf("sample size/measured wrong: %d / %v", c.SampleSize, c.Measured())
	}
}

func TestMeasureCountsErrorsAsFailures(t *testing.T) {
	// A dimension whose probes all error must score 0, not be skipped — an
	// erroring model is not a reliable one.
	f := &fakeProber{okEvery: map[ProbeKind]int{ProbeToolCall: 1, ProbeStructuredJSON: 1, ProbePlanning: 1, ProbeFindingAnalysis: 1}, errOn: ProbeToolCall}
	c := Measure(context.Background(), f, "m", 4, 0, 0)
	if c.ToolCalling != 0.0 {
		t.Errorf("all-error dimension = %v, want 0.0", c.ToolCalling)
	}
	if c.StructuredJSON != 1.0 {
		t.Errorf("healthy dimension = %v, want 1.0", c.StructuredJSON)
	}
}

func TestMeasureSamplesDefaultsToOne(t *testing.T) {
	f := &fakeProber{okEvery: map[ProbeKind]int{ProbeToolCall: 1, ProbeStructuredJSON: 1, ProbePlanning: 1, ProbeFindingAnalysis: 1}}
	c := Measure(context.Background(), f, "m", 0, 0, 0)
	if c.SampleSize != 1 {
		t.Errorf("samples<=0 should default to 1, got %d", c.SampleSize)
	}
}

// A measured-then-gated flow: a weak model fails DefaultRequirement.
func TestMeasureThenGate(t *testing.T) {
	weak := &fakeProber{okEvery: map[ProbeKind]int{ProbeToolCall: 4 /*0.25*/, ProbeStructuredJSON: 1, ProbePlanning: 1, ProbeFindingAnalysis: 1}}
	c := Measure(context.Background(), weak, "weak", 4, 8000, 0)
	v := Profile{Model: "weak", Capabilities: c}.Check(DefaultRequirement())
	if v.Compatible {
		t.Fatalf("weak measured model should be gated out: %+v", v)
	}
}
