package enforce

import (
	"net"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/approval"
	"github.com/xalgord/xalgorix/v4/internal/capability"
	"github.com/xalgord/xalgorix/v4/internal/effect"
)

// Effect holds.
//
// JudgeRequest and JudgeShell decide where a call may send traffic. They do not
// ask what the call does there, so inside an authorized, in-scope engagement a
// state-changing request, a form submitted in the scan's browser or an
// exploitation tool run from the shell needed nobody's consent, while the typed
// capability that does the same is held for an operator.
//
// A HeldCall is such a call with its effect read from the call itself
// (internal/effect for requests and the browser, shellgate.Effects for the
// shell). JudgeHold applies the typed gate's rules to it (capability.Decide):
//
//   - read-only: not held;
//   - under the passive floor (a passive scan, passive-only reconnaissance):
//     refused, never held, with or without an engagement;
//   - a destination the engagement policy marks read-only-only (a live product):
//     refused, as the typed gate refuses a mutating capability there;
//   - intrusive: only with an operator present (HumanPresent: an attended scan
//     that no machine token started), otherwise not assessable;
//   - mutating or intrusive: only once an operator approved it, in the approval
//     queue typed capabilities use.
//
// One approval covers one reach: the tool, the method (or browser action, or
// program) and the destination host and port, in the scan's engagement. It is
// read back with ApprovalGranted on the repeat call; nothing here ever grants
// one. A denial is kept: the same reach stays refused and is not asked for
// again.
//
// A hold only ever adds a refusal. It is consulted after the reach gates, for
// calls they released.

// Kinds of held call (approval.Request.Kind): the door that asked.
const (
	HoldRequest = "request"
	HoldBrowser = "browser"
	HoldShell   = "shell"
)

// Hold actions: the verdict on a held call, in the typed gate's audit words.
const (
	HoldAllow           = "allow"
	HoldRequireApproval = "require_approval"
	HoldNotAssessable   = "not_assessable"
	HoldRefuse          = "refuse"
)

// HeldCall is one call that reaches a target outside the typed capabilities,
// with its effect.
type HeldCall struct {
	// Kind is HoldRequest, HoldBrowser or HoldShell.
	Kind string
	// CapID is the audit and approval identifier: RequestHTTPID,
	// RequestBrowserID, ShellExecID or ShellPythonID.
	CapID string
	// Tool is the model-facing tool name.
	Tool string
	// Method is the HTTP method, the browser action group or the program (with
	// the HTTP method its flags show: "curl POST").
	Method string
	// Qualifier narrows the reach further when the hold turns on it: the
	// destructive action a request's URL names. Empty otherwise.
	Qualifier string
	// Destination is the host and port the call reaches (HoldDestination), or ""
	// when it names none of its own: an action on the page the browser has open.
	Destination string
	// Class is the effect read from the call.
	Class effect.Class
	// Why says what makes it more than read-only.
	Why string
	// Detail is the call as it was asked (method and URL, browser command, the
	// command line), for the operator and the audit trail. Secrets are masked
	// before it is stored.
	Detail string
}

// Label names the call for a person: the tool, the method and the destination.
func (h HeldCall) Label() string {
	parts := make([]string, 0, 3)
	for _, p := range []string{h.Tool, h.Method, h.Destination} {
		if p = strings.TrimSpace(p); p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, " ")
}

// Reach is what one approval covers, written out: the tool, the method, the
// destination, the destructive action a URL names when the hold turns on it, and
// the effect class when it is intrusive. It is the approval's target, so two
// calls share an approval exactly when their reach is the same text: an approval
// given for a mutating call never releases an intrusive one.
func (h HeldCall) Reach() string {
	reach := h.Label()
	if q := strings.TrimSpace(h.Qualifier); q != "" {
		reach += " action=" + q
	}
	if h.Class >= effect.Intrusive {
		reach += " [intrusive]"
	}
	return reach
}

// HoldVerdict is the decision on one held call.
type HoldVerdict struct {
	// Action is one of the Hold* actions.
	Action string
	// Reason is the refusal shown to the model (empty when allowed).
	Reason string
	// ApprovalID is the operator approval the verdict turned on: the one that
	// released the call, the one it is waiting for (set by QueueHold), or the one
	// that was denied.
	ApprovalID string
}

// Held reports whether the call may not run now.
func (v HoldVerdict) Held() bool { return v.Action != HoldAllow }

// attendanceRule is what an intrusive call needs, in the words of every refusal.
const attendanceRule = "an intrusive call only runs with an operator present (an attended specialist scan started from the dashboard, never one a machine API token started) and with that operator's approval"

// JudgeHold decides one held call. pol is the engagement policy's live-versus-lab
// rule, the one the typed gate is given. It has no side effects: QueueHold asks
// for the approval and AuditHold records the verdict.
func (e *Enforcement) JudgeHold(h HeldCall, pol capability.EngagementPolicy) HoldVerdict {
	if h.Class <= effect.ReadOnly {
		return HoldVerdict{Action: HoldAllow}
	}
	if e == nil {
		e = &Enforcement{}
	}
	reach := h.Reach()
	what := h.Label() + " is " + h.Class.String()
	if h.Why != "" {
		what += " (" + h.Why + ")"
	}

	// The passive floor refuses first, engagement or not: nothing that changes
	// a target runs under it, and nothing is held for approval under it. The
	// reach gates refuse such a call before the hold is asked; this is the same
	// answer for one they let through as local work.
	if e.Passive != nil && e.Passive() {
		lead, lift := e.passiveWords()
		return HoldVerdict{Action: HoldRefuse, Reason: lead + what + ", so it is not run and is not held for approval; " + lift}
	}

	eng := e.operational()
	if eng == nil {
		return HoldVerdict{Action: HoldRefuse, Reason: what + ", and no authorized, active engagement covers this scan, so it is refused"}
	}

	// The live-versus-lab rule: a destination flagged read-only-only never takes
	// a state-changing action, approved or not.
	if live, lab := readOnlyOnly(h, eng.Scope.Targets, pol); live != "" {
		reason := what + ", and " + live + " is a live target that only takes read-only requests (engagement policy), so it is refused and no approval can release it"
		if h.Destination == "" {
			reason += ": the call acts on the page the browser has open, and the engagement covers that live target"
		}
		if lab != "" {
			reason += ". Its disposable lab copy is " + lab + "; test there if the engagement covers it"
		}
		return HoldVerdict{Action: HoldRefuse, Reason: reason}
	}

	// Exploitation is attended by default, as in the typed gate.
	if h.Class >= effect.Intrusive && (e.HumanPresent == nil || !e.HumanPresent()) {
		return HoldVerdict{Action: HoldNotAssessable, Reason: what + ". No operator is present, and " + attendanceRule + ". It is not run: record it as not assessed"}
	}

	if e.Approvals != nil {
		if d, ok := e.Approvals.Decided(eng.ID, h.CapID, reach, approval.StateDenied); ok {
			reason := what + ". An operator denied it (approval request " + d.ID
			if note := strings.TrimSpace(d.Note); note != "" {
				reason += `, note: "` + note + `"`
			}
			reason += "). The denial stands for the rest of the scan and is not asked for again: do not repeat the call"
			return HoldVerdict{Action: HoldRefuse, Reason: reason, ApprovalID: d.ID}
		}
	}

	if e.ApprovalGranted(h.CapID, reach) {
		v := HoldVerdict{Action: HoldAllow}
		if d, ok := e.Approvals.Decided(eng.ID, h.CapID, reach, approval.StateApproved); ok {
			v.ApprovalID = d.ID
		}
		return v
	}

	reason := what + ". It is held for an operator's approval and was not run"
	if h.Class >= effect.Intrusive {
		reason = what + ". It is held for the approval of the operator attending this scan and was not run"
	}
	return HoldVerdict{Action: HoldRequireApproval, Reason: reason}
}

// readOnlyOnly reports the read-only-only target a held call would act on, and
// the lab copy configured for it. A call that names its destination is checked
// against it. A call that acts on the open page names none, and a click's
// destination cannot be told beforehand, so it is checked against every target
// the engagement covers.
func readOnlyOnly(h HeldCall, targets []string, pol capability.EngagementPolicy) (live, lab string) {
	candidates := []string{h.Destination}
	if h.Destination == "" {
		candidates = candidates[:0]
		for _, t := range targets {
			candidates = append(candidates, HoldDestination(t))
		}
	}
	for _, c := range candidates {
		if c == "" || !pol.IsReadOnlyOnly(c) {
			continue
		}
		lab, _ = pol.Substitute(c)
		return c, lab
	}
	return "", ""
}

const maxHoldDetail = 600

// QueueHold asks an operator for the approval a held call is waiting on, and
// returns the verdict with the request's id and the note that tells the model
// how to proceed. It never grants anything. A verdict that is not a wait is
// returned unchanged. A request already pending for the same reach is reused, so
// a model that repeats the call does not fill the operator's queue.
func (e *Enforcement) QueueHold(h HeldCall, v HoldVerdict) HoldVerdict {
	if v.Action != HoldRequireApproval {
		return v
	}
	eng := e.operational()
	if eng == nil {
		return v
	}
	if e.Approvals == nil {
		v.Reason += ". No approval queue is available, so this cannot be approved in this scan"
		return v
	}
	detail := RedactCommand(h.Detail)
	if len(detail) > maxHoldDetail {
		detail = detail[:maxHoldDetail] + "…"
	}
	req, err := e.Approvals.Enqueue(approval.Request{
		EngagementID: eng.ID,
		CapabilityID: h.CapID,
		ToolName:     h.Tool,
		Target:       h.Reach(),
		Effect:       h.Class.String(),
		Reason:       h.Why,
		Kind:         h.Kind,
		Method:       h.Method,
		Destination:  h.Destination,
		Detail:       detail,
	})
	if err != nil || req == nil {
		msg := "unknown error"
		if err != nil {
			msg = err.Error()
		}
		v.Reason += ". The approval request could not be recorded (" + msg + "), so it cannot be approved"
		return v
	}
	v.ApprovalID = req.ID
	v.Reason += ". Approval request " + req.ID + " is waiting for an operator: once it is approved in the dashboard, repeat the same call. " +
		"One approval covers every later call of this scan with the same tool, method, destination and effect"
	return v
}

// AuditHold writes a hold to the audit trail: one record in the same log, with
// the same fields, as a typed capability the gate held. A released call is not
// written here; the reach gate records it where it runs, with the effect and the
// approval that released it.
func (e *Enforcement) AuditHold(h HeldCall, contextID string, v HoldVerdict) {
	if e == nil || !v.Held() {
		return
	}
	discipline := "request"
	if h.Kind == HoldShell {
		discipline = "shell"
	}
	status := "refused"
	if v.Action == HoldNotAssessable {
		status = "not_assessable"
	}
	_, mode := AuditEffect(h.Class.String(), "active", true)
	e.record(capability.AuditRecord{
		Time:       time.Now().UTC(),
		ContextID:  contextID,
		Capability: h.CapID,
		Tool:       h.Tool,
		Discipline: discipline,
		Effect:     h.Class.String(),
		Mode:       mode,
		Target:     h.Destination,
		Action:     v.Action,
		Status:     status,
		Reason:     v.Reason,
		Executed:   false,
		Argv:       []string{RedactCommand(h.Detail)},
		ApprovalID: v.ApprovalID,
	})
}

// AuditEffect returns the effect and mode labels of an audit record for a call
// that reaches a target outside the typed capabilities. label is the effect read
// from the call ("" when nothing read it, which stays "unclassified"), mode is
// the reach gate's own mode, and held says the record is of a call the effect
// rules decided (a hold, or a release under them): its mode is then the posture
// the effect needs, "approval" for a mutating call and "attended" for an
// intrusive one.
func AuditEffect(label, mode string, held bool) (string, string) {
	if label == "" {
		return "unclassified", mode
	}
	if held {
		switch label {
		case effect.Mutating.String():
			mode = "approval"
		case effect.Intrusive.String():
			mode = "attended"
		}
	}
	return label, mode
}

// defaultPorts are the ports a URL scheme implies.
var defaultPorts = map[string]string{"http": "80", "https": "443", "ws": "80", "wss": "443", "ftp": "21"}

// HoldDestination reduces a destination as a call writes it (a URL, host:port, a
// host, an address, a network) to what an approval is keyed on: the host in
// lower case with the port, the one a URL's scheme implies filled in. Paths,
// queries and credentials are dropped. It normalizes spelling only: it resolves
// nothing, so two names of one machine are two destinations.
func HoldDestination(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	scheme := ""
	if i := strings.Index(s, "://"); i > 0 {
		scheme = strings.ToLower(s[:i])
		s = strings.TrimLeft(s[i+3:], `/\`)
		if j := strings.IndexAny(s, `/?#\`); j >= 0 {
			s = s[:j]
		}
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	host, port := s, ""
	if h, p, err := net.SplitHostPort(s); err == nil {
		host, port = h, p
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		host = s[1 : len(s)-1]
	}
	host = strings.TrimSuffix(host, ".")
	if port == "" {
		port = defaultPorts[scheme]
	}
	if port == "" {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, port)
}
