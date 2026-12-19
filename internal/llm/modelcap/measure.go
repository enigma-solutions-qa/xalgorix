package modelcap

import (
	"context"
	"sort"
	"time"
)

// ProbeKind names a capability dimension that Measure exercises.
type ProbeKind string

const (
	ProbeToolCall        ProbeKind = "tool_call"        // model must emit a valid tool call
	ProbeStructuredJSON  ProbeKind = "structured_json"  // model must return schema-valid JSON
	ProbePlanning        ProbeKind = "planning"         // model must produce a usable multi-step plan
	ProbeFindingAnalysis ProbeKind = "finding_analysis" // model must classify a finding correctly
)

// ProbeOutcome is the result of one probe: whether the model satisfied it and
// how long the call took. The judgement of "satisfied" belongs to the Prober
// (it knows the request it issued and the expected shape), so the scoring here
// stays a pure aggregation and is fully testable with a fake Prober.
type ProbeOutcome struct {
	OK        bool
	LatencyMS int
}

// Prober issues one capability probe to a model. The production implementation
// wraps internal/llm.Client (issue the probe prompt, inspect the reply for a
// valid tool call / JSON / plan / classification); tests inject a fake.
type Prober interface {
	Probe(ctx context.Context, model string, kind ProbeKind) (ProbeOutcome, error)
}

// Measure runs `samples` probes per capability dimension and aggregates them
// into a Capabilities record. An errored probe counts as a failure — a model
// that errors under a probe is, for that attempt, not reliable — so scores never
// over-report. Latency is the median across every probe actually issued. window
// and gpuMB are recorded as-measured (0 when unknown); pass what
// DiscoverContextWindow / the runtime reported.
//
// samples <= 0 is treated as 1. A dimension is scored only if at least one of
// its probes was issued; SampleSize is the per-dimension sample count so callers
// (and Capabilities.Measured) can tell a real measurement from an empty one.
func Measure(ctx context.Context, p Prober, model string, samples, window, gpuMB int) Capabilities {
	if samples <= 0 {
		samples = 1
	}
	kinds := []ProbeKind{ProbeToolCall, ProbeStructuredJSON, ProbePlanning, ProbeFindingAnalysis}
	rel := map[ProbeKind]Reliability{}
	var latencies []int
	for _, k := range kinds {
		ok := 0
		for i := 0; i < samples; i++ {
			out, err := p.Probe(ctx, model, k)
			if err == nil && out.OK {
				ok++
			}
			if out.LatencyMS > 0 {
				latencies = append(latencies, out.LatencyMS)
			}
		}
		rel[k] = Reliability(float64(ok) / float64(samples))
	}
	return Capabilities{
		ToolCalling:     rel[ProbeToolCall],
		StructuredJSON:  rel[ProbeStructuredJSON],
		Planning:        rel[ProbePlanning],
		FindingAnalysis: rel[ProbeFindingAnalysis],
		MedianLatencyMS: medianInt(latencies),
		ContextWindow:   window,
		GPUMemMB:        gpuMB,
		SampleSize:      samples,
		MeasuredAt:      time.Now(),
	}
}

func medianInt(xs []int) int {
	if len(xs) == 0 {
		return 0
	}
	s := append([]int(nil), xs...)
	sort.Ints(s)
	n := len(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}
