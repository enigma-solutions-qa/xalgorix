package modelcap

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Role is a function a model fills in an engagement. Roles have different
// capability demands — a planner needs planning + structured output, an executor
// needs reliable tool-calling, a verifier needs careful finding-analysis — so
// each can be assigned its own model and fall back independently.
type Role string

const (
	RolePlanner  Role = "planner"
	RoleExecutor Role = "executor"
	RoleVerifier Role = "verifier"
)

// RoleRequirement is the capability bar for a role, layered on DefaultRequirement.
// The executor is the baseline (reliable tool-calling + JSON + window). The
// planner additionally needs planning; the verifier additionally needs
// finding-analysis. A role the caller has not special-cased falls back to the
// base bar.
func RoleRequirement(role Role) Requirement {
	req := DefaultRequirement()
	switch role {
	case RolePlanner:
		req.MinPlanning = 0.70
	case RoleVerifier:
		req.MinFindingAnalysis = 0.70
	}
	return req
}

// Roster assigns an ordered preference list (a fallback chain) to each role,
// plus a default chain used when a role has no explicit assignment. It holds the
// operator's intent; the Registry holds the measured facts that decide which
// entry in a chain is actually usable.
type Roster struct {
	Roles   map[Role][]string `json:"roles"`
	Default []string          `json:"default"`
}

// NewRoster returns an empty roster.
func NewRoster() *Roster { return &Roster{Roles: map[Role][]string{}} }

// chain returns the role's explicit chain if set, else the default chain.
func (rt *Roster) chain(role Role) []string {
	if rt != nil {
		if c, ok := rt.Roles[role]; ok && len(c) > 0 {
			return c
		}
	}
	if rt != nil {
		return rt.Default
	}
	return nil
}

// Selection is the outcome of picking a model for a role.
type Selection struct {
	Model    string   // the chosen model ("" when none is usable)
	Role     Role     // the role it was chosen for
	Verdict  Verdict  // the gate verdict for the chosen model
	Fallback bool     // true when an earlier candidate in the chain was skipped
	Skipped  []string // models skipped because measured-incompatible, with reasons folded into Trace
	Trace    []string // one human-readable line per candidate considered
}

// Select walks the role's chain (explicit, else default) and returns the first
// model the registry judges usable for that role — i.e. not MEASURED below the
// role's bar. A measured-incompatible model is skipped (and traced); an
// unmeasured or compatible model is selected. `exclude` names models to skip
// regardless (e.g. ones that already failed at runtime), which is how runtime
// fallback is expressed. ok is false when the chain is empty or every candidate
// was excluded or measured-incompatible.
func (rt *Roster) Select(role Role, reg *Registry, exclude map[string]bool) (Selection, bool) {
	req := RoleRequirement(role)
	sel := Selection{Role: role}
	for _, m := range rt.chain(role) {
		if exclude[m] {
			sel.Trace = append(sel.Trace, fmt.Sprintf("%s: excluded (already failed/omitted)", m))
			sel.Fallback = true
			continue
		}
		var v Verdict
		if reg != nil {
			v = reg.Check(m, req)
		} else {
			v = Profile{Model: m}.Check(req) // no registry => advisory-compatible
		}
		if v.Measured && !v.Compatible {
			sel.Skipped = append(sel.Skipped, m)
			sel.Trace = append(sel.Trace, fmt.Sprintf("%s: skipped — %v", m, v.Reasons))
			sel.Fallback = true
			continue
		}
		sel.Model, sel.Verdict = m, v
		sel.Trace = append(sel.Trace, fmt.Sprintf("%s: selected (measured=%v, compatible=%v)", m, v.Measured, v.Compatible))
		return sel, true
	}
	return sel, false
}

// LoadRoster reads a roster from path; a missing file yields an empty roster.
func LoadRoster(path string) (*Roster, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return NewRoster(), nil
		}
		return nil, err
	}
	rt := NewRoster()
	if err := json.Unmarshal(b, rt); err != nil {
		return nil, fmt.Errorf("modelcap: parse roster %s: %w", path, err)
	}
	if rt.Roles == nil {
		rt.Roles = map[Role][]string{}
	}
	return rt, nil
}

// Save writes the roster to path atomically.
func (rt *Roster) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(rt, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// DefaultRosterPath is where the roster lives under a data root.
func DefaultRosterPath(dataDir string) string {
	if dataDir == "" {
		return "model_roster.json"
	}
	return filepath.Join(dataDir, "model_roster.json")
}
