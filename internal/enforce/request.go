package enforce

import (
	"strconv"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/capability"
)

// The request tools (http_request, send_request, the browser, the page agent,
// the verify_* and probe_* confirmers, authz_matrix, batch_probe) reach a target
// without going through a typed capability or the shell, so a model that was
// refused web_xss_probe could send the same request with http_request.
// JudgeRequest holds such a call to the authorization a typed capability gets,
// by the same code (authorizeTarget), and AuditRequest records it in the same
// audit trail:
//
//   - a call whose destination cannot be read is refused, whatever the
//     engagement says;
//   - every destination needs an authorized, active engagement whose scope
//     contains it, and may not be the operator's own machine;
//   - a call that names no destination of its own (a click in the open page)
//     still needs that engagement.
//
// JudgeRequest decides where a request may go, not what it may do there. A
// request that changes state is held for an operator by the effect hold
// (effect.go), which the agent consults for every call this gate releases; the
// class it read and the approval that released the call are recorded here
// (RequestCall.Effect, RequestCall.Approval).
//
// A passive scan is held to the passive floor here too, with or without an
// engagement: every request is refused except a read (GET or HEAD, no body) of
// one of the fixed passive-recon sources, the same list the shell gate reads.
// The floor refuses first: nothing is held for approval under it.

// Audit identifiers of a request call (capability.AuditRecord.Capability).
const (
	RequestHTTPID    = "request.http"
	RequestBrowserID = "request.browser"
	RequestFileID    = "request.file_write"
)

// RequestCall is one call of a request tool, reduced to what the gate judges.
type RequestCall struct {
	// Tool is the model-facing tool name.
	Tool string
	// Kind is the audit identifier: RequestHTTPID, RequestBrowserID or
	// RequestFileID.
	Kind string
	// Destinations are the URLs or hosts the call sends traffic to, as the
	// tool will read them.
	Destinations []string
	// Unreadable, when set, says why a destination of the call cannot be read.
	// Such a call is refused under any engagement.
	Unreadable string
	// Forbidden, when set, says why the call is refused under any engagement
	// (a write to a client configuration file).
	Forbidden string
	// PassiveSource, when set, names the fixed passive-recon source the call
	// reads: a GET or HEAD without a body whose only destination is that
	// source. Such a call sends nothing to the scan target, so a passive scan
	// lets it run. It changes nothing for a scan that is not passive, where
	// every request needs the engagement.
	PassiveSource string
	// Effect is the effect class the hold read from the call ("read-only",
	// "mutating", "intrusive"), for the audit record. Empty is "unclassified".
	// It is a label: JudgeRequest does not read it.
	Effect string
	// Approval is the operator approval request that released a held call, for
	// the audit record.
	Approval string
}

// RequestVerdict is the decision on one request call.
type RequestVerdict struct {
	// Allowed is whether the call may run.
	Allowed bool
	// Reason is the refusal shown to the model (empty when allowed).
	Reason string
	// Target is the destination the verdict turned on: the first one refused, or
	// the first one allowed.
	Target string
	// Mode is the audit mode: "active", "passive" for a lookup of a passive
	// source that a passive scan let run, or "unreadable" when the destination
	// could not be read.
	Mode string

	detail string
}

// JudgeRequest decides one request call.
func (e *Enforcement) JudgeRequest(c RequestCall) RequestVerdict {
	if e == nil {
		e = &Enforcement{}
	}
	v := RequestVerdict{Mode: "active"}
	if len(c.Destinations) > 0 {
		v.Target = c.Destinations[0]
	}
	switch {
	case c.Forbidden != "":
		v.Reason = c.Tool + " is refused: " + c.Forbidden
		return v
	case c.Unreadable != "":
		v.Mode = "unreadable"
		v.Reason = c.Tool + " is refused: " + c.Unreadable +
			". A request is only sent when its destination can be read from the call, in any mode and whatever its engagement says"
		return v
	}

	reach := "sends traffic"
	if len(c.Destinations) > 0 {
		reach = "reaches " + strings.Join(c.Destinations, ", ")
	}
	if e.Passive != nil && e.Passive() {
		// The passive floor. It needs no engagement and none lifts it: the one
		// request that runs is a read of a fixed passive source, which sends
		// nothing to the scan target.
		if c.PassiveSource != "" {
			v.Allowed = true
			v.Mode = "passive"
			v.detail = "passive lookup of " + c.PassiveSource + "; no engagement is needed"
			return v
		}
		lead, lift := e.passiveWords()
		v.Reason = lead + c.Tool + " " + reach + ", so it is not run. " +
			"web_search and a GET through http_request to one of the fixed passive sources (certificate transparency, web archives, passive DNS, search engines) still run; " +
			lift
		return v
	}
	if eng := e.Engagement; eng != nil && strings.EqualFold(strings.TrimSpace(eng.Mode), "passive") {
		v.Reason = "engagement " + eng.ID + " is passive-only, so " + c.Tool + " is refused: it " + reach
		return v
	}

	what := c.Tool + " (request that " + reach + ")"
	var failures []string
	seen := map[string]bool{}
	refusedTarget := ""
	for _, d := range c.Destinations {
		if ok, why := e.authorizeTarget(what, d); !ok {
			if !seen[why] {
				seen[why] = true
				failures = append(failures, why)
			}
			if refusedTarget == "" {
				refusedTarget = d
			}
		}
	}
	if len(c.Destinations) == 0 {
		// A call that acts on what is already open (a click, a script in the
		// page) names no destination of its own: it needs a valid engagement
		// all the same.
		if ok, why := e.authorizeTarget(what, ""); !ok {
			failures = append(failures, why)
		}
	}
	if len(failures) > 0 {
		v.Target = refusedTarget
		v.Reason = failures[0]
		if len(failures) > 1 {
			v.Reason += " (" + strconv.Itoa(len(failures)-1) + " more refusal(s) for other destinations of the same call)"
		}
		return v
	}

	v.Allowed = true
	v.detail = "authorized by engagement " + e.Engagement.ID + ": " + reach
	return v
}

// AuditRequest writes the verdict to the audit trail, as one record in the same
// log, with the same fields, as a typed capability call. summary says what was
// asked (method and URL, browser command, file path); secrets are masked and the
// text truncated.
func (e *Enforcement) AuditRequest(c RequestCall, summary, contextID string, v RequestVerdict) {
	if e == nil {
		return
	}
	kind := c.Kind
	if kind == "" {
		kind = RequestHTTPID
	}
	mode := v.Mode
	if mode == "" {
		mode = "active"
	}
	effectLabel, mode := AuditEffect(c.Effect, mode, v.Allowed)
	rec := capability.AuditRecord{
		Time:       time.Now().UTC(),
		ContextID:  contextID,
		Capability: kind,
		Tool:       c.Tool,
		Discipline: "request",
		Effect:     effectLabel,
		Mode:       mode,
		Target:     RedactCommand(v.Target),
		Executed:   v.Allowed,
		Argv:       []string{RedactCommand(summary)},
		ApprovalID: c.Approval,
	}
	if v.Allowed {
		rec.Action, rec.Status, rec.Reason = "allow", "allowed", v.detail
	} else {
		rec.Action, rec.Status, rec.Reason = "refuse", "refused", v.Reason
	}
	e.record(rec)
}
