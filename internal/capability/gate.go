package capability

import (
	"net"
	"net/url"
	"strings"
)

// EngagementPolicy encodes the live-vs-lab rule for an engagement. It is seeded
// from the catalog's engagement_policy block in profiles.yaml (the operator
// chose to keep this next to the profile catalog rather than in a separate
// config). ReadOnlyHosts are LIVE products that must never receive a
// mutating/intrusive action; LabSubstitute maps such a host to its disposable
// lab equivalent so the gate can redirect rather than refuse.
type EngagementPolicy struct {
	ReadOnlyHosts map[string]bool   // host (no port) -> read-only-only
	LabSubstitute map[string]string // live host -> lab host
	// Exploitation is the per-discipline exploitation rule from
	// engagement_policy.disciplines.<name>.exploitation ("attended" | "approval").
	// A discipline with no entry is treated as "attended": exploitation is
	// attended-by-default, so a missing rule can never loosen the gate.
	Exploitation map[string]string
}

// ExploitationAttended reports whether intrusive capabilities of the discipline
// need an operator present. Only an explicit "approval" rule lifts that.
func (p EngagementPolicy) ExploitationAttended(discipline string) bool {
	return strings.ToLower(strings.TrimSpace(p.Exploitation[discipline])) != "approval"
}

// WithExploitation returns a copy of the policy carrying the per-discipline
// exploitation rules.
func (p EngagementPolicy) WithExploitation(rules map[string]string) EngagementPolicy {
	p.Exploitation = make(map[string]string, len(rules))
	for k, v := range rules {
		p.Exploitation[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return p
}

// IsReadOnlyOnly reports whether the target is flagged read-only-only. It checks
// the full authority (host:port) first, then the bare host — because a live
// product and its disposable lab can share one host and differ only by port
// (Demo Store :3010 vs juice-shop :3100 on host.docker.internal), the port must
// be able to discriminate.
func (p EngagementPolicy) IsReadOnlyOnly(target string) bool {
	if p.ReadOnlyHosts == nil {
		return false
	}
	if p.ReadOnlyHosts[AuthorityOf(target)] {
		return true
	}
	return p.ReadOnlyHosts[HostOf(target)]
}

// Substitute returns the lab target configured for a live target. An
// authority-keyed substitute is a full host:port replacement; a host-keyed one
// preserves the original port/scheme shape.
func (p EngagementPolicy) Substitute(target string) (string, bool) {
	if p.LabSubstitute == nil {
		return "", false
	}
	if lab, ok := p.LabSubstitute[AuthorityOf(target)]; ok {
		return lab, true
	}
	host := HostOf(target)
	if lab, ok := p.LabSubstitute[host]; ok {
		return strings.Replace(target, host, lab, 1), true
	}
	return "", false
}

// NewEngagementPolicy builds a policy from the catalog's read-only authority
// list and live→lab substitution map (specialist.EngagementPolicy fields). This
// is the join point the wiring layer and tests both use.
func NewEngagementPolicy(readOnly []string, labSub map[string]string) EngagementPolicy {
	ro := make(map[string]bool, len(readOnly))
	for _, h := range readOnly {
		if h = strings.TrimSpace(h); h != "" {
			ro[h] = true
		}
	}
	sub := make(map[string]string, len(labSub))
	for k, v := range labSub {
		sub[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return EngagementPolicy{ReadOnlyHosts: ro, LabSubstitute: sub}
}

// EngagementCtx carries the runtime seams the gate and prereqs consult. The host
// wires InScope to scopeguard and ApprovalGranted to the approval store; tests
// supply fakes. All funcs are optional — a nil InScope skips the scope check, a
// nil ApprovalGranted means "no approval on file".
//
// The live scan path does NOT rely on InScope: it wires Authority (engagement
// authorization + scope), RequireAuthority (fail closed), PassiveOnly, Audit and
// RequestApproval below, which together make the gate hard-enforcing. A nil
// InScope is a skipped check — that is what made scope advisory before — so any
// caller that must be fail-closed sets RequireAuthority.
type EngagementCtx struct {
	ContextID       string
	Policy          EngagementPolicy
	HumanPresent    bool
	InScope         func(target string) bool
	ApprovalGranted func(capID, target string) bool
	// Authority, when non-nil, is consulted before every capability that needs
	// authorization (see requiresAuthority): an authorized, active engagement and,
	// for a capability with a target, a target inside its scope. A refusal is final.
	Authority Authority
	// RequireAuthority makes the gate fail CLOSED when no Authority is wired: a
	// capability that needs authorization is refused instead of run unchecked. The
	// live agent path always sets it. The zero value keeps the historical behaviour
	// for harnesses that gate on InScope/ApprovalGranted alone.
	RequireAuthority bool
	// PassiveOnly floors the scan at passive: any capability that needs
	// authorization is refused, whatever the engagement says. Only purely passive,
	// read-only capabilities run. It mirrors the agent's passive activity floor.
	PassiveOnly bool
	// Audit, when non-nil, receives one AuditRecord per capability call — every
	// verdict, refusals included — from Run.
	Audit func(AuditRecord)
	// RequestApproval, when non-nil, is called when the gate holds a capability for
	// explicit approval (ActRequireApproval). It queues the request for an operator
	// and returns a short note for the refusal reason ("approval request … queued").
	// It never grants anything: approval is only ever read back via ApprovalGranted.
	RequestApproval func(c *Capability, target, reason string) string
	// HardwarePresent, when non-nil, reports whether a class of local hardware
	// (e.g. "bluetooth", "wifi-monitor", "can") is attached and usable. A nil hook
	// means presence is unknown here, so a hardware-dependent capability relies on
	// its tool to fail cleanly; a hook returning false makes such a capability
	// not_assessable — never a silent fake pass. This is the structural form of
	// the profiles' demand: "never claim a hardware-dependent test ran when it did
	// not."
	HardwarePresent func(kind string) bool
	// DeviceOwned reports whether the operator asserted that they own, or are
	// authorised to test, the device at addr. It is consulted for every
	// capability with a DeviceInput and FAILS CLOSED: a nil hook means nobody
	// asserted anything, so the capability is not_assessable.
	DeviceOwned func(discipline, addr string) bool
	// CredentialPresent, when non-nil, reports whether a class of runtime
	// credential (e.g. "aws", "azure", "gcp", "k8s") was supplied for this
	// engagement. A nil hook means "unknown" (the capability trusts its tool to
	// fail cleanly); a hook returning false makes a credentialed capability
	// not_assessable — the structural form of the cloud discipline's rule, "never
	// report a missing-credential run as a successful assessment."
	CredentialPresent func(kind string) bool
	// IsOwnModel, when non-nil, reports whether a target endpoint is Xalgorix's
	// OWN agent model rather than the assessment target. The AI/LLM discipline
	// consults it so a prompt-injection / jailbreak probe is never turned against
	// the model Xalgorix itself runs on (an unmet target → not_assessable). A nil
	// hook means "unknown"; the capability then trusts the operator-supplied
	// endpoint.
	IsOwnModel func(target string) bool
}

func (ec EngagementCtx) approved(capID, target string) bool {
	return ec.ApprovalGranted != nil && ec.ApprovalGranted(capID, target)
}

// GateAction is the gate's verdict for one capability call.
type GateAction int

const (
	ActAllow           GateAction = iota // run it (possibly against Target after redirect)
	ActRedirect                          // run it, but against the redirected lab Target
	ActRequireApproval                   // hold for explicit human approval
	ActRefuse                            // deny (out of scope, or mutating-on-live with no lab)
	ActNotAssessable                     // a prereq / attendance was unmet
)

// Decision is the gate output. Target is the effective target after any
// redirect; Reason explains any non-Allow verdict.
type Decision struct {
	Action GateAction
	Target string
	Reason string
}

// Decide is the single policy gate shared by all 18 disciplines. Order matters:
// prerequisites first (can it even run), then scope (is the target allowed),
// then effect-vs-policy (live-vs-lab), then mode (attendance/approval).
func Decide(c *Capability, target string, ec EngagementCtx) Decision {
	// 0. Authorization and the passive floor — before anything else, so a refusal
	// for policy is never masked as a coverage gap (not_assessable) by an unmet
	// prereq. Everything except a purely passive, read-only capability needs an
	// authorized engagement, and a capability with a target needs that target
	// inside the engagement's scope. Passive capabilities stay open: they send
	// nothing to a target and change nothing.
	if requiresAuthority(c) {
		if ec.PassiveOnly {
			return Decision{Action: ActRefuse, Target: target, Reason: PassiveRefusal(c)}
		}
		switch {
		case ec.Authority != nil:
			if ok, reason := ec.Authority.Authorize(c, target); !ok {
				if reason == "" {
					reason = "authorization refused for " + c.ToolName
				}
				return Decision{Action: ActRefuse, Target: target, Reason: reason}
			}
		case ec.RequireAuthority:
			return Decision{Action: ActRefuse, Target: target, Reason: "no authorization source is wired for this scan, so " + c.ToolName + " is refused (fail-closed)"}
		}
	}

	// 1. Prerequisites — an unmet, checkable prereq means the test cannot run.
	for _, pr := range c.Prereqs {
		if pr.Check == nil {
			continue
		}
		if ok, reason := pr.Check(ec); !ok {
			if reason == "" {
				reason = string(pr.Kind) + " prerequisite unmet: " + pr.Detail
			}
			return Decision{Action: ActNotAssessable, Target: target, Reason: reason}
		}
	}

	// 1b. Own-model guard — when a caller wires IsOwnModel (the AI/LLM
	// discipline does), a capability aimed at Xalgorix's OWN agent model is never
	// run: the result could not be attributed to the assessment target. Generic
	// and opt-in — it fires only for a wired hook and a matching target, so other
	// disciplines (whose targets are not models) are unaffected.
	if ec.IsOwnModel != nil && c.TargetInput != "" && ec.IsOwnModel(target) {
		return Decision{Action: ActNotAssessable, Target: target, Reason: "target is Xalgorix's own model, not the assessment target: never probe our own model"}
	}

	// 2. Scope — only meaningful for capabilities that touch a live target.
	if c.Mode != Passive && c.TargetInput != "" && ec.InScope != nil {
		if !ec.InScope(target) {
			return Decision{Action: ActRefuse, Target: target, Reason: "target not in authorised scope: " + target}
		}
	}

	// 2b. Exploitation is attended-by-default and approval-gated. An intrusive
	// capability must be DECLARED attended or approval; one declared passive or
	// active is a catalog error and is never run. And unless the discipline's
	// policy says exploitation is approval-only, no operator present means the
	// test cannot be assessed. Either way the outcome is not_assessable — the
	// report shows a gap, never a pass, and nothing executes.
	if c.Effect == Intrusive {
		if c.Mode != Attended && c.Mode != Approval {
			return Decision{Action: ActNotAssessable, Target: target, Reason: "intrusive capability outside attended/approval mode (declared " + c.Mode.String() + "): exploitation is attended-by-default and is not run unattended"}
		}
		if ec.Policy.ExploitationAttended(c.Discipline) && !ec.HumanPresent {
			return Decision{Action: ActNotAssessable, Target: target, Reason: "exploitation is attended-only for discipline " + disciplineLabel(c) + ": no operator present"}
		}
	}

	// 3. Effect vs engagement policy — the live-vs-lab rule.
	if c.Effect >= Mutating && c.TargetInput != "" {
		if ec.Policy.IsReadOnlyOnly(target) {
			if sub, ok := ec.Policy.Substitute(target); ok {
				return Decision{Action: ActRedirect, Target: sub, Reason: "live target is read-only-only; redirected mutating action to lab substitute " + sub}
			}
			return Decision{Action: ActRefuse, Target: target, Reason: "mutating/intrusive action refused: " + HostOf(target) + " is read-only-only and no lab substitute is configured"}
		}
		if !ec.approved(c.ID, target) {
			return Decision{Action: ActRequireApproval, Target: target, Reason: c.Effect.String() + " action requires explicit approval"}
		}
	}

	// 4. Mode — attendance and approval postures.
	switch c.Mode {
	case Attended:
		if !ec.HumanPresent {
			return Decision{Action: ActNotAssessable, Target: target, Reason: "attended-only capability: no operator present"}
		}
	case Approval:
		if !ec.approved(c.ID, target) {
			return Decision{Action: ActRequireApproval, Target: target, Reason: "approval-mode capability requires explicit approval"}
		}
	}

	return Decision{Action: ActAllow, Target: target}
}

func disciplineLabel(c *Capability) string {
	if c.Discipline != "" {
		return c.Discipline
	}
	return "(unset)"
}

// HostOf extracts the bare host from a target that may be a URL, host:port, or
// bare host. It is used for policy lookups so ":port" and scheme variations of
// one live host share a single policy entry.
func HostOf(target string) string {
	t := strings.TrimSpace(target)
	if t == "" {
		return ""
	}
	if strings.Contains(t, "://") {
		if u, err := url.Parse(t); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	if h, _, err := net.SplitHostPort(t); err == nil {
		return h
	}
	return t
}

// AuthorityOf returns the host:port authority of a target when a port is
// present, otherwise the bare host. URL schemes and paths are stripped.
func AuthorityOf(target string) string {
	t := strings.TrimSpace(target)
	if t == "" {
		return ""
	}
	if strings.Contains(t, "://") {
		if u, err := url.Parse(t); err == nil && u.Host != "" {
			return u.Host // host or host:port, no scheme/path
		}
	}
	if _, _, err := net.SplitHostPort(t); err == nil {
		return t
	}
	return t
}
