package capability

import "time"

// Authority is the deterministic authorization check the gate consults before a
// capability that is not purely passive runs. It answers one question — "is there
// an authorized engagement, and is this target inside its scope?" — from state the
// operator set up OUTSIDE the model's reach (the engagement store), never from
// anything the model says. A false answer is final: the capability is refused with
// the reason and nothing is executed.
//
// target is the target exactly as requested (before any live→lab redirect) and is
// "" for a capability that has no target input (hardware, cloud-credential or
// no-target intrusive capabilities); an Authority then checks only that an
// authorized engagement exists.
type Authority interface {
	Authorize(c *Capability, target string) (ok bool, reason string)
}

// AuthorityFunc adapts a function to Authority.
type AuthorityFunc func(c *Capability, target string) (bool, string)

// Authorize implements Authority.
func (f AuthorityFunc) Authorize(c *Capability, target string) (bool, string) { return f(c, target) }

// requiresAuthority reports whether running c needs an authorized engagement.
// Only a purely passive, read-only capability is exempt: it sends nothing to a
// target and changes nothing, so it stays available with no engagement at all.
// Everything else — active, attended or approval-mode, or any capability that
// mutates or is intrusive — acts on the world and needs authorization first.
func requiresAuthority(c *Capability) bool {
	return c.Mode != Passive || c.Effect >= Mutating
}

// PassiveRefusal is the reason a scan floored at passive gives for refusing c.
// Both the gate (EngagementCtx.PassiveOnly) and a host's own dynamic passive check
// use it, so the operator and the model read one wording.
func PassiveRefusal(c *Capability) string {
	return "passive-only scan: " + c.ToolName + " (" + c.Effect.String() + ", " + c.Mode.String() +
		") would send traffic to a target or change its state, so it is not run — launch the scan in an active, approval or attended mode, with an authorization, to use it"
}

// PassiveReconRefusal is the same refusal while only the scan's reconnaissance is
// passive-only ("Recon phase: Passive only"): its testing is active, so it is not
// told to relaunch in another mode.
func PassiveReconRefusal(c *Capability) string {
	return "passive reconnaissance: " + c.ToolName + " (" + c.Effect.String() + ", " + c.Mode.String() +
		") would send traffic to a target or change its state, so it is not run while the scan's reconnaissance is passive-only"
}

// AuditRecord is one entry of the capability execution audit trail. Run emits one
// for EVERY call (allowed, refused, not assessable, errored) so a refusal is as
// visible as an execution, and an execution can be tied back to the exact argv,
// target, gate verdict and engagement context it ran under.
type AuditRecord struct {
	Time            time.Time `json:"time"`
	ContextID       string    `json:"context_id,omitempty"`
	Capability      string    `json:"capability"`
	Tool            string    `json:"tool,omitempty"`
	Discipline      string    `json:"discipline,omitempty"`
	Effect          string    `json:"effect"`
	Mode            string    `json:"mode"`
	Target          string    `json:"target,omitempty"`           // as requested
	EffectiveTarget string    `json:"effective_target,omitempty"` // after a live→lab redirect, when it differs
	Action          string    `json:"action"`                     // gate verdict: allow|redirect|require_approval|refuse|not_assessable
	Status          string    `json:"status"`                     // found|clean|refused|not_assessable|error
	Reason          string    `json:"reason,omitempty"`
	Executed        bool      `json:"executed"`       // the command was handed to the executor and ran
	Argv            []string  `json:"argv,omitempty"` // only when it was built
	// ApprovalID is the operator approval request a call outside the typed
	// capabilities (a request tool, the browser, the shell) turned on: the one it
	// is waiting for, the one that released it, or the one that was denied
	// (internal/enforce, effect holds).
	ApprovalID string `json:"approval_id,omitempty"`
}

// runTrace is what Run observed while executing, for the audit record.
type runTrace struct {
	target    string // as requested
	effective string // after any redirect
	argv      []string
	executed  bool
}

func (tr *runTrace) record(c *Capability, ec EngagementCtx, rr RunResult) AuditRecord {
	rec := AuditRecord{
		Time:       time.Now().UTC(),
		ContextID:  ec.ContextID,
		Capability: c.ID,
		Tool:       c.ToolName,
		Discipline: c.Discipline,
		Effect:     c.Effect.String(),
		Mode:       c.Mode.String(),
		Target:     tr.target,
		Action:     gateActionName(rr.Decision.Action),
		Status:     string(rr.Status),
		Reason:     rr.Decision.Reason,
		Executed:   tr.executed,
		Argv:       tr.argv,
	}
	if tr.effective != "" && tr.effective != tr.target {
		rec.EffectiveTarget = tr.effective
	}
	if rec.Reason == "" && rr.Status != StatusFound && rr.Status != StatusClean && len(rr.Findings) > 0 {
		rec.Reason = rr.Findings[0].Detail
	}
	return rec
}
