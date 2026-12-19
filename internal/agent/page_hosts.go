package agent

import (
	"errors"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/enforce"
	"github.com/xalgord/xalgorix/v4/internal/tools/browser"
)

// Page-dependency hosts and the browser tools.
//
// An engagement may list page-dependency hosts: hosts the scan's browser may
// load from when a page asks for them, which are not targets. The list is
// honoured in one place, the browser's egress check (checkBrowserDestination in
// request_gate.go). A call that names such a host as its own destination
// (browser_action goto, http_request, a shell command, a typed capability) is
// judged against the targets alone and refused like any other host outside the
// scope.
//
// The egress sees a host name and a port. It cannot tell a request a page made
// from a navigation a tool started, and it cannot see what a tool then does in
// the page. So two more rules keep a tool from working on such a host, and both
// apply only to an engagement that lists page-dependency hosts:
//
//   - A page can take the browser to a listed host itself: a redirect, a link,
//     a script that sets location. The tab then shows a page that is not a
//     target's. A browser tool that acts on the open page (a click, a form, a
//     script, reading its HTML or cookies) is refused while that page is not on
//     a target (holdOpenDocument). It says so, and the model can go back with a
//     goto.
//   - Whatever opens a URL by itself and then works on the page it finds asks
//     again in between (checkToolDocument, the registry's document guard):
//     discover_client_routes, which reads the page it opened and sends test
//     requests to that page's origin, and the engine's credential login, whose
//     login URL must be a target's and which reads the session cookies only
//     from a target's page.
//
// The credential login is the one thing that types into a page of a listed
// host: it follows the target's login page to a third-party sign-in page and
// fills in the operator's credentials there. That is what the list is for.
//
// The passive floor comes before all of it. While a scan is passive, or its
// reconnaissance is passive-only, its browser connects to nothing: a listed
// host is refused at the egress like a target, and the floor's refusal is the
// one a browser tool gets.
//
// What none of this does, and cannot: stop a script that runs in a target page
// from sending requests to a listed host. The agent can run such a script
// (browser_action execute_js), and the scan's browser is launched with web
// security off, so the script can read the answers too. See the hand-over note.

// browserLeaveCommands are browser_action commands that move away from the open
// document instead of acting on it. They stay available whatever page is open,
// with close, list_sessions and the commands that open a URL.
var browserLeaveCommands = map[string]bool{"switch_tab": true, "main_frame": true}

// openDocumentURLs reads the address of the document the scan's browser tools
// act on (browser.OpenDocumentURLs). A variable so tests can stand in for a
// browser.
var openDocumentURLs = browser.OpenDocumentURLs

// backToTarget tells the model how to recover from a refusal of holdOpenDocument.
const backToTarget = " Open a target page first (browser_action goto with a target URL), then repeat the call"

// actsOnOpenDocument reports whether the call reads or drives the page the
// scan's browser has open, rather than opening one.
func actsOnOpenDocument(tool string, args map[string]string) bool {
	switch tool {
	case "page_agent", "pageagent":
		return true
	case "browser_action":
		cmd := browserCommand(args)
		return !browserLocalCommands[cmd] && !browserURLCommands[cmd] && !browserLeaveCommands[cmd]
	}
	return false
}

// listsPageHosts reports whether the scan's engagement lists page-dependency
// hosts. Without them the egress lets the browser load nothing from outside the
// targets, every page it can show is a target's, and the rules in this file
// change nothing.
func listsPageHosts(enf *enforce.Enforcement) bool {
	return enf != nil && enf.Engagement != nil && len(enf.Engagement.PageHosts) > 0
}

// documentRefusal says why tool may not work on the document at rawURL, or ""
// when it may. rawURL is judged as the destination of a tool call is: against
// the engagement's targets, never its page-dependency hosts. An empty rawURL is
// a page whose address could not be read, and is refused: a tool only works on a
// page that is known to be a target's. A document that is not http(s)
// (about:blank, a data: document, the browser's own error page) belongs to no
// host and is not refused.
//
// It says nothing while the scan is refused its own targets as well: under the
// passive floor, or with an engagement that is missing, ended or not
// authorized. That is not this rule's to word. The gate refuses the call, and
// the browser's egress every connection, in their own words.
func documentRefusal(enf *enforce.Enforcement, tool, rawURL string) string {
	if !enf.JudgeRequest(enforce.RequestCall{Tool: tool, Kind: enforce.RequestBrowserID}).Allowed {
		return ""
	}
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return "the address of the page it works on could not be read. " +
			"This engagement lets the scan's browser load from page-dependency hosts, which are not targets, so a browser tool only works on a page that is known to be a target's."
	}
	scheme, _, _ := strings.Cut(u, ":")
	if s := strings.ToLower(scheme); s != "http" && s != "https" {
		return ""
	}
	if enf.JudgeRequest(enforce.RequestCall{Tool: tool, Kind: enforce.RequestBrowserID, Destinations: []string{u}}).Allowed {
		return ""
	}
	return "the page it works on, " + u + ", is not a page of a target. " +
		"The scan's browser may load from a page-dependency host when a page asks for it; no tool works on such a host's pages."
}

// holdOpenDocument refuses a browser tool that acts on the open page while that
// page is not on a target. It marks the call forbidden, so the gate's usual
// judgement and audit carry the refusal. It asks the browser for the address of
// the open page, and only for an engagement that lists page-dependency hosts.
func (a *Agent) holdOpenDocument(tool string, args map[string]string, rd *requestRead) {
	if !actsOnOpenDocument(tool, args) {
		return
	}
	enf := a.shellGateEnforcement()
	if !listsPageHosts(enf) {
		return
	}
	urls, open := openDocumentURLs(a.requestContextID())
	if !open {
		return // no page is open: there is nothing to act on
	}
	if len(urls) == 0 {
		urls = []string{""}
	}
	for _, u := range urls {
		why := documentRefusal(enf, tool, u)
		if why == "" {
			continue
		}
		if strings.TrimSpace(u) != "" {
			rd.call.Destinations = append([]string{u}, rd.call.Destinations...)
		}
		rd.call.Forbidden = why + backToTarget
		return
	}
}

// checkToolDocument is the document guard this agent installs on its tool
// registries and hands to the credential login (tools.DocumentGuard). A tool
// that opens a URL and then works on the page it finds asks it in between, and
// before it opens a URL no call named. It refuses a page that is not a
// target's, audits the refusal, and returns it as the tool's error. Like
// holdOpenDocument it applies only while the request gate is on, the engagement
// lists page-dependency hosts and the scan may reach its targets. Under the
// passive floor it says nothing: the scan's browser connects to nothing then.
func (a *Agent) checkToolDocument(tool, rawURL string) error {
	if !a.requestGateOn() {
		return nil
	}
	enf := a.shellGateEnforcement()
	if !listsPageHosts(enf) {
		return nil
	}
	why := documentRefusal(enf, tool, rawURL)
	if why == "" {
		return nil
	}
	call := enforce.RequestCall{Tool: tool, Kind: enforce.RequestBrowserID, Forbidden: why}
	summary := tool + " on a page whose address could not be read"
	if u := strings.TrimSpace(rawURL); u != "" {
		call.Destinations = []string{u}
		summary = tool + " on the page " + u
	}
	v := enf.JudgeRequest(call)
	enf.AuditRequest(call, summary, a.requestContextID(), v)
	return errors.New(v.Reason)
}
