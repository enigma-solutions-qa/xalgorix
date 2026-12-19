// Package orchestrator holds the transport-independent structured result of a
// discipline run. The existing runners (internal/web, internal/agent) drive the
// capabilities; this package is the honest, reusable shape they can emit and that
// reporting can consume — findings plus, crucially, how much of the discipline's
// methodology was ACTUALLY covered, derived only from capabilities that ran to a
// real determination (slice 2's completion vocabulary + slice 9's phase map).
//
// It does not re-run or replace the orchestration in internal/web; it is the
// result type that was missing.
package orchestrator

import (
	"sort"

	"github.com/xalgord/xalgorix/v4/internal/capability"
	"github.com/xalgord/xalgorix/v4/internal/methodology"
)

// CapabilityOutcome reduces one capability run to what the structured result
// needs.
type CapabilityOutcome struct {
	CapabilityID string            `json:"capability_id"`
	Status       capability.Status `json:"status"`
	FindingCount int               `json:"finding_count"`
}

// Assessed reports whether the capability actually ran to a determination
// (found/clean) rather than being refused, not-assessable or errored.
func (o CapabilityOutcome) Assessed() bool {
	return o.Status == capability.StatusFound || o.Status == capability.StatusClean
}

// DisciplineResult is the structured result of one discipline's run.
type DisciplineResult struct {
	Discipline    string              `json:"discipline"` // methodology letter ("A".."S")
	Outcomes      []CapabilityOutcome `json:"outcomes"`
	FindingCount  int                 `json:"finding_count"`
	PhasesCovered []int               `json:"phases_covered"` // phases advanced by assessed capabilities
	PhasesTotal   []int               `json:"phases_total"`   // all methodology phases for the discipline
	NotAssessable []string            `json:"not_assessable,omitempty"` // capability ids a prereq/attendance blocked
	Refused       []string            `json:"refused,omitempty"`        // capability ids a policy gate denied
	Errored       []string            `json:"errored,omitempty"`        // capability ids whose tool failed
}

// Summarize builds a DisciplineResult from a methodology discipline letter and
// its capability outcomes. Phase coverage is derived ONLY from assessed
// capabilities, so a blocked, refused or errored capability never inflates it.
func Summarize(disciplineLetter string, outcomes []CapabilityOutcome) DisciplineResult {
	r := DisciplineResult{Discipline: disciplineLetter, Outcomes: outcomes}
	var assessedIDs []string
	for _, o := range outcomes {
		r.FindingCount += o.FindingCount
		switch o.Status {
		case capability.StatusFound, capability.StatusClean:
			assessedIDs = append(assessedIDs, o.CapabilityID)
		case capability.StatusNotAssessable:
			r.NotAssessable = append(r.NotAssessable, o.CapabilityID)
		case capability.StatusRefused:
			r.Refused = append(r.Refused, o.CapabilityID)
		case capability.StatusError:
			r.Errored = append(r.Errored, o.CapabilityID)
		}
	}
	r.PhasesCovered = capability.PhasesCovered(assessedIDs)
	r.PhasesTotal = methodologyPhaseIDs(disciplineLetter)
	return r
}

// CoverageFraction returns covered/total methodology phases in [0,1]. It is 0
// when the discipline has no phases mapped yet (coverage unknown) — never a
// false 100%. Only covered phases that genuinely belong to this discipline count.
func (r DisciplineResult) CoverageFraction() float64 {
	if len(r.PhasesTotal) == 0 {
		return 0
	}
	in := make(map[int]bool, len(r.PhasesTotal))
	for _, p := range r.PhasesTotal {
		in[p] = true
	}
	covered := 0
	for _, p := range r.PhasesCovered {
		if in[p] {
			covered++
		}
	}
	return float64(covered) / float64(len(r.PhasesTotal))
}

// Complete reports whether every attempted capability produced an assessment —
// nothing left not-assessable, refused or errored. The honest "did this
// discipline finish cleanly?" predicate; it is NOT the same as "found nothing".
func (r DisciplineResult) Complete() bool {
	return len(r.NotAssessable) == 0 && len(r.Refused) == 0 && len(r.Errored) == 0
}

// Collector accumulates capability results during a discipline run and produces
// the structured result. A runner calls Record as each capability finishes.
type Collector struct {
	disciplineLetter string
	outcomes         []CapabilityOutcome
}

// NewCollector starts a collector for a methodology discipline letter.
func NewCollector(disciplineLetter string) *Collector {
	return &Collector{disciplineLetter: disciplineLetter}
}

// Record adds one capability's result, taken straight from capability.RunResult
// (its Status and finding count), so the collector consumes the real execution
// output with no re-interpretation.
func (c *Collector) Record(capID string, rr capability.RunResult) {
	c.outcomes = append(c.outcomes, CapabilityOutcome{
		CapabilityID: capID,
		Status:       rr.Status,
		FindingCount: len(rr.Findings),
	})
}

// Result produces the structured DisciplineResult from what was recorded.
func (c *Collector) Result() DisciplineResult {
	return Summarize(c.disciplineLetter, c.outcomes)
}

func methodologyPhaseIDs(disciplineLetter string) []int {
	m := methodology.MethodologyFor(disciplineLetter)
	ids := make([]int, 0, len(m.Phases))
	for _, p := range m.Phases {
		ids = append(ids, p.ID)
	}
	sort.Ints(ids)
	return ids
}
