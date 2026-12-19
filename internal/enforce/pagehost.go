package enforce

import (
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
)

// Page-dependency hosts at the browser's egress.
//
// The scan's browser is held to the engagement scope by name: every destination
// a page asks for is judged like the destination of a request (JudgeRequest). An
// operator may also declare page-dependency hosts on the engagement
// (engagement.Engagement.PageHosts): hosts a page may load from, which are not
// targets. JudgePageDestination is the one place that honours that list, and
// the browser's egress check is its one caller.
//
// Nothing that judges a tool call's own destination comes here. Typed
// capabilities (Authorize), the shell (JudgeShell), the request tools, a
// browser_action URL, a browser proxy argument and a redirect hop of
// http_request (JudgeRequest) all end in authorizeTarget, which reads the
// engagement's targets and never its page hosts. So a listed host cannot be the
// target of any tool, with or without the list.

// PageDependencyMode is the audit mode of a browser connection that was allowed
// because the engagement lists its host as a page dependency, not because the
// host is a target.
const PageDependencyMode = "page-dependency"

// PageVerdict is the decision on one destination a page asked the scan's browser
// for.
type PageVerdict struct {
	RequestVerdict
	// PageDependency says the destination is outside the engagement's targets and
	// was allowed only because the engagement lists its host as a page
	// dependency.
	PageDependency bool
	// Matched is the page-host entry that admitted it (set with PageDependency).
	Matched string
}

// JudgePageDestination decides one destination the scan's browser asks for at
// its egress. c must be a browser call with exactly one destination, the
// "host:port" a page named, before any DNS lookup.
//
// A destination inside the engagement's targets is allowed as before. One that
// is not is allowed only when every other condition a target must meet holds
// (the scan is not under the passive floor, the engagement is active,
// authorized, not passive and has a scope), no exclusion covers it, the
// engagement lists its host as a page dependency, and it is not the operator's
// own machine or the dashboard (ownMachine: stricter than for a target).
// Everything else keeps the refusal JudgeRequest gave.
func (e *Enforcement) JudgePageDestination(c RequestCall) PageVerdict {
	if e == nil {
		e = &Enforcement{}
	}
	v := PageVerdict{RequestVerdict: e.JudgeRequest(c)}
	if v.Allowed || len(c.Destinations) != 1 || c.Forbidden != "" || c.Unreadable != "" {
		return v
	}
	dest := strings.TrimSpace(c.Destinations[0])
	if dest == "" {
		return v
	}
	// The passive floor comes first. Under it the scan's browser connects to
	// nothing, with or without an engagement, and no list lifts that.
	if e.Passive != nil && e.Passive() {
		return v
	}
	// Everything but the destination's membership of the targets: the same call
	// with no destination is refused for a passive scan, a missing, inactive or
	// unauthorized engagement and an empty scope, and for nothing else.
	bare := c
	bare.Destinations = nil
	if !e.JudgeRequest(bare).Allowed {
		return v
	}
	pd := e.Engagement.PageDependency(dest)
	if !pd.In {
		return v
	}
	// The operator's own machine and the dashboard are never reachable as a page
	// dependency, whatever the list says. The scan's own guard refused it above
	// in its own words if it is that. The strict reading is asked too: what an
	// install lets a scan target on its own machine does not reach a host that
	// is not a target.
	if e.LocalGuard != nil && e.LocalGuard(dest) {
		return v
	}
	if ownMachine(dest) {
		v.Reason = "target " + dest + " is the operator's own machine. Engagement " + e.Engagement.ID + " lists " + pd.Matched +
			" as a page-dependency host, but a page dependency is never the scanner's own machine, whatever this installation lets a scan target. " +
			c.Tool + " (request that reaches " + dest + ") is refused"
		return v
	}
	v.Allowed, v.Reason, v.Target = true, "", dest
	v.Mode = PageDependencyMode
	v.PageDependency, v.Matched = true, pd.Matched
	v.detail = "allowed as a page dependency of engagement " + e.Engagement.ID + " (" + pd.Matched + "): " +
		"a page asked the scan's browser for " + dest + ". It is not a target, and no tool may be aimed at it"
	return v
}

// ownMachine reports whether destination is the scanner's own machine by the
// strict reading of the own-machine guard: loopback, a "localhost" name, the
// unspecified address, or a name that resolves to loopback or to one of this
// machine's interfaces.
//
// The guard a scan carries (Enforcement.LocalGuard) can be relaxed for targets:
// the self-hosted local-targets opt-in (XALGORIX_ALLOW_LOCAL_TARGETS) and a
// scan's provisioned loopback port let a scan test an application that runs on
// the scanner's own machine. Both are about what may be a target. A
// page-dependency host is never a target, and a page must not be able to make
// the scan's browser talk to the machine the scan runs on, so neither is
// applied here.
func ownMachine(destination string) bool {
	return scopeguard.IsLocalOrListener(scopeguard.Config{}, destination)
}
