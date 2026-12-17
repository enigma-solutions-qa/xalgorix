// Package modelcap is a registry of measured model capabilities and a
// compatibility gate that uses them. It answers one question before an
// engagement starts: can this model actually drive an autonomous assessment —
// does it emit valid tool calls reliably, return schema-valid JSON, plan, and
// fit the prompt in its context window?
//
// Design choices that match the rest of the platform:
//   - No database: the registry persists as a single JSON file.
//   - Measured, never guessed: every score comes from a probe run (see the
//     Capabilities fields and SampleSize). An unmeasured model is reported as
//     such rather than assumed good OR assumed bad.
//   - Fail honest, not fail-destructive: a model MEASURED below the bar is
//     refused with specific reasons; an UNMEASURED model is allowed with an
//     advisory note, so an operator can still run an un-probed model on purpose.
//     This keeps the gate from breaking working setups while still flagging a
//     model that provably cannot do the job.
package modelcap

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Reliability is a measured success fraction in [0,1] for one capability probe
// set (e.g. the fraction of attempts where the model emitted a valid tool call).
type Reliability float64

// Capabilities are the measured properties of a single model. Scores are
// produced by a probe run; they are meaningful only when SampleSize > 0.
type Capabilities struct {
	ToolCalling     Reliability `json:"tool_calling"`     // valid tool-call emissions / attempts
	StructuredJSON  Reliability `json:"structured_json"`  // schema-valid JSON responses / attempts
	Planning        Reliability `json:"planning"`         // usable multi-step plans / attempts
	FindingAnalysis Reliability `json:"finding_analysis"` // correct finding classifications / attempts
	MedianLatencyMS int         `json:"median_latency_ms"`
	ContextWindow   int         `json:"context_window"` // tokens; 0 = unknown
	GPUMemMB        int         `json:"gpu_mem_mb"`     // resident size when loaded; 0 = unknown
	SampleSize      int         `json:"sample_size"`    // probes per capability; 0 = unmeasured
	MeasuredAt      time.Time   `json:"measured_at,omitempty"`
}

// Measured reports whether this model has any probe data behind its scores.
func (c Capabilities) Measured() bool { return c.SampleSize > 0 }

// Profile is a model id plus its measured capabilities.
type Profile struct {
	Model string `json:"model"`
	Capabilities
}

// Requirement is the minimum a given engagement needs from its model. Zero
// values mean "do not require this dimension", so a caller opts in to each bar.
type Requirement struct {
	MinToolCalling     Reliability // 0 = not required
	MinStructuredJSON  Reliability
	MinPlanning        Reliability
	MinFindingAnalysis Reliability
	MinContextWindow   int // tokens; 0 = not required
}

// DefaultRequirement is a sensible floor for an autonomous engagement: the model
// must emit tool calls almost always and return structured JSON reliably, and
// the prompt must fit a non-trivial window. Planning is advisory (not floored)
// because a weaker planner still produces useful findings under the agent loop.
func DefaultRequirement() Requirement {
	return Requirement{
		MinToolCalling:    0.80,
		MinStructuredJSON: 0.70,
		MinContextWindow:  16000,
	}
}

// Verdict is the outcome of a compatibility check.
type Verdict struct {
	Compatible bool     // may the engagement proceed with this model?
	Measured   bool     // did the registry have probe data for it?
	Reasons    []string // specific disqualifiers, or the advisory note for an unmeasured model
}

// Check evaluates measured capabilities against a requirement.
//
// An UNMEASURED model returns Compatible=true, Measured=false and a single
// advisory reason — the operator may run an un-probed model deliberately, but
// is told it was not verified. A MEASURED model that falls below any required
// bar returns Compatible=false with one reason per failed dimension.
func (p Profile) Check(req Requirement) Verdict {
	if !p.Measured() {
		return Verdict{
			Compatible: true,
			Measured:   false,
			Reasons:    []string{fmt.Sprintf("model %q has not been probed; running unverified", p.Model)},
		}
	}
	var reasons []string
	if req.MinToolCalling > 0 && p.ToolCalling < req.MinToolCalling {
		reasons = append(reasons, fmt.Sprintf("tool-calling reliability %.0f%% < required %.0f%%", 100*p.ToolCalling, 100*req.MinToolCalling))
	}
	if req.MinStructuredJSON > 0 && p.StructuredJSON < req.MinStructuredJSON {
		reasons = append(reasons, fmt.Sprintf("structured-JSON reliability %.0f%% < required %.0f%%", 100*p.StructuredJSON, 100*req.MinStructuredJSON))
	}
	if req.MinPlanning > 0 && p.Planning < req.MinPlanning {
		reasons = append(reasons, fmt.Sprintf("planning reliability %.0f%% < required %.0f%%", 100*p.Planning, 100*req.MinPlanning))
	}
	if req.MinFindingAnalysis > 0 && p.FindingAnalysis < req.MinFindingAnalysis {
		reasons = append(reasons, fmt.Sprintf("finding-analysis reliability %.0f%% < required %.0f%%", 100*p.FindingAnalysis, 100*req.MinFindingAnalysis))
	}
	if req.MinContextWindow > 0 && p.ContextWindow > 0 && p.ContextWindow < req.MinContextWindow {
		reasons = append(reasons, fmt.Sprintf("context window %d tokens < required %d", p.ContextWindow, req.MinContextWindow))
	}
	return Verdict{Compatible: len(reasons) == 0, Measured: true, Reasons: reasons}
}

// DefaultRegistryPath is where the registry lives under a given data root
// (config.DataDir). It is a single JSON file, consistent with the platform's
// no-database state model.
func DefaultRegistryPath(dataDir string) string {
	if dataDir == "" {
		return "model_registry.json"
	}
	return filepath.Join(dataDir, "model_registry.json")
}

// Registry maps model id -> measured profile, persisted as one JSON file.
type Registry struct {
	Models map[string]Profile `json:"models"`
}

// New returns an empty registry.
func New() *Registry { return &Registry{Models: map[string]Profile{}} }

// Put records (or replaces) a model's measured profile.
func (r *Registry) Put(p Profile) {
	if r.Models == nil {
		r.Models = map[string]Profile{}
	}
	r.Models[p.Model] = p
}

// Get returns a model's profile; the bool is false when the model is absent.
func (r *Registry) Get(model string) (Profile, bool) {
	p, ok := r.Models[model]
	return p, ok
}

// Check looks up a model and evaluates it. A model absent from the registry is
// treated as unmeasured (advisory-compatible), identical to a present-but-
// unprobed profile, so an operator is never hard-blocked by a missing entry.
func (r *Registry) Check(model string, req Requirement) Verdict {
	if p, ok := r.Models[model]; ok {
		return p.Check(req)
	}
	return Profile{Model: model}.Check(req)
}

// Models returns the registered model ids, sorted, for stable listing/reports.
func (r *Registry) ModelIDs() []string {
	ids := make([]string, 0, len(r.Models))
	for id := range r.Models {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Load reads a registry from path. A missing file yields an empty registry
// (not an error): the registry is optional state that fills in as models are
// probed.
func Load(path string) (*Registry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return New(), nil
		}
		return nil, err
	}
	r := New()
	if err := json.Unmarshal(b, r); err != nil {
		return nil, fmt.Errorf("modelcap: parse %s: %w", path, err)
	}
	if r.Models == nil {
		r.Models = map[string]Profile{}
	}
	return r, nil
}

// Save writes the registry to path atomically (temp file + rename), creating the
// parent directory if needed.
func (r *Registry) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
