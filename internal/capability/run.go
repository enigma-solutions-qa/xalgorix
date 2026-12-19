package capability

// RunResult is the full outcome of a capability call: the closed-vocabulary
// Status, the normalized findings, and the gate Decision that produced it.
type RunResult struct {
	Status   Status
	Findings []Finding
	Decision Decision
}

// Run is the one execution path for every capability: validate inputs → gate →
// (only on allow/redirect) adapt → execute → normalize. Every non-executing
// verdict returns a single Finding carrying the status and reason, so the report
// always has an explicit record and a skipped test can never read as a pass.
//
// When ec.Audit is wired, every call — executed or refused — emits exactly one
// AuditRecord with the gate verdict, the reason and (if it ran) the argv.
func Run(c *Capability, args map[string]string, ec EngagementCtx, exec Executor) RunResult {
	tr := &runTrace{}
	if c.TargetInput != "" {
		tr.target = args[c.TargetInput] // as asked, even if validation rejects it
	}
	rr := run(c, args, ec, exec, tr)
	if ec.Audit != nil {
		ec.Audit(tr.record(c, ec, rr))
	}
	return rr
}

func run(c *Capability, args map[string]string, ec EngagementCtx, exec Executor, tr *runTrace) RunResult {
	in, err := c.validateInputs(args)
	if err != nil {
		return single(c, "", StatusError, "invalid input", err.Error(),
			Decision{Action: ActRefuse, Reason: err.Error()})
	}

	target := ""
	if c.TargetInput != "" {
		target = in[c.TargetInput]
	}
	tr.target, tr.effective = target, target

	dec := Decide(c, target, ec)
	switch dec.Action {
	case ActNotAssessable:
		return single(c, target, StatusNotAssessable, "not assessable", dec.Reason, dec)
	case ActRefuse:
		return single(c, target, StatusRefused, "refused", dec.Reason, dec)
	case ActRequireApproval:
		// Queue the request for an operator (never grants it) and tell the model
		// how it can proceed. The refusal stands for THIS call either way.
		if ec.RequestApproval != nil {
			if note := ec.RequestApproval(c, target, dec.Reason); note != "" {
				dec.Reason += " — " + note
			}
		}
		return single(c, target, StatusRefused, "approval required", dec.Reason, dec)
	case ActRedirect:
		if c.TargetInput != "" {
			in[c.TargetInput] = dec.Target
		}
		target = dec.Target
		tr.effective = target
	case ActAllow:
	}

	// Device ownership: never connect to a device nobody vouched for.
	if c.DeviceInput != "" {
		addr := in[c.DeviceInput]
		if ec.DeviceOwned == nil || !ec.DeviceOwned(c.Discipline, addr) {
			reason := "device " + addr + " has not been confirmed as owned or authorised for testing"
			return single(c, addr, StatusNotAssessable, "not assessable", reason,
				Decision{Action: ActNotAssessable, Target: addr, Reason: reason})
		}
	}

	argv, err := c.Adapter(in)
	if err != nil {
		return single(c, target, StatusError, "adapter error", err.Error(), dec)
	}
	tr.argv = argv
	if exec == nil {
		return single(c, target, StatusError, "no executor", "no executor wired for this engagement", dec)
	}
	raw, err := exec(ec.ContextID, argv)
	if err != nil {
		return single(c, target, StatusError, "execution failed", err.Error(), dec)
	}
	tr.executed = !raw.Blocked
	// Completion gate: a command the guard refused, or one that timed out, was
	// canceled, or whose tool was missing, never ran to a conclusion — so it must
	// not be normalized into a clean pass. A blocked command is a refusal; an
	// incomplete one is not assessable. This is the deterministic guarantee that
	// a skipped/blocked/timed-out test can never be reported as a clean security
	// result, independent of what the per-tool parser would have made of the
	// partial output.
	if raw.Blocked {
		reason := raw.BlockReason
		if reason == "" {
			reason = "the command was blocked by a safety guard before it ran"
		}
		return single(c, target, StatusRefused, "refused", reason,
			Decision{Action: ActRefuse, Target: target, Reason: reason})
	}
	if incomplete, reason := raw.Incomplete(); incomplete {
		return single(c, target, StatusNotAssessable, "not assessable", reason, dec)
	}
	findings, nerr := c.Normalize(raw, in)
	if nerr != nil {
		return single(c, target, StatusError, "normalize error", nerr.Error(), dec)
	}
	if len(findings) == 0 {
		return RunResult{
			Status:   StatusClean,
			Decision: dec,
			Findings: []Finding{mkFinding(c, target, StatusClean, "info", c.Title+": clean", "no issues observed")},
		}
	}

	status := StatusClean
	for i := range findings {
		if findings[i].CapabilityID == "" {
			findings[i].CapabilityID = c.ID
		}
		if findings[i].Target == "" {
			findings[i].Target = target
		}
		switch findings[i].Status {
		case StatusFound:
			status = StatusFound
		case StatusNotAssessable:
			// A normalize-derived not_assessable must roll up: a capability
			// whose prereq vanished at exec time (adapter DOWN, ruleset absent)
			// is not assessable — never report the run as clean.
			if status != StatusFound {
				status = StatusNotAssessable
			}
		}
	}
	return RunResult{Status: status, Decision: dec, Findings: findings}
}

// single wraps a one-finding status outcome (refused / not-assessable / error).
func single(c *Capability, target string, st Status, title, detail string, dec Decision) RunResult {
	return RunResult{
		Status:   st,
		Decision: dec,
		Findings: []Finding{mkFinding(c, target, st, severityForStatus(st), title, detail)},
	}
}

func mkFinding(c *Capability, target string, st Status, severity, title, detail string) Finding {
	return Finding{
		CapabilityID: c.ID,
		Target:       target,
		Severity:     severity,
		Title:        title,
		Detail:       detail,
		Status:       st,
	}
}

func severityForStatus(st Status) string {
	switch st {
	case StatusRefused, StatusNotAssessable:
		return "info"
	case StatusError:
		return "low"
	default:
		return "info"
	}
}
