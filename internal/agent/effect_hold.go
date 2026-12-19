package agent

import (
	"fmt"
	"strings"
	"sync"

	"github.com/xalgord/xalgorix/v4/internal/capability"
	"github.com/xalgord/xalgorix/v4/internal/effect"
	"github.com/xalgord/xalgorix/v4/internal/enforce"
	"github.com/xalgord/xalgorix/v4/internal/shellgate"
	"github.com/xalgord/xalgorix/v4/internal/specialist"
	"github.com/xalgord/xalgorix/v4/internal/tools/httpclient"
)

// The effect hold.
//
// The shell gate and the request gate decide where a call may send traffic.
// Inside an authorized, in-scope engagement they asked nothing about what the
// call does there: a POST sent with http_request, a form submitted in the scan's
// browser, a verify tool that writes or an exploitation tool run from the shell
// went ahead, while the typed capability that does the same is held for an
// operator. The effect hold closes that: it reads the effect from the call
// (internal/effect, shellgate.Effects) and holds a state-changing call the way
// the typed gate holds a mutating or intrusive capability (enforce.JudgeHold),
// with the same approval queue and the same attendance rule.
//
// It is on exactly when the request gate is: a specialist scan, an agent it
// delegated to and the verifier, which are held to an authorization, and any
// scan under the passive floor. Under the floor nothing is held: the floor
// refuses first, in the reach gates, and the hold gives the same refusal for
// anything they let through as local work (enforce.JudgeHold).
//
// It is the LAST guard of the tool-block chain: it only ever judges a call
// every other guard released, so it adds a refusal and never lifts one, and no
// approval is asked for a call another guard refuses anyway. The order is the
// passive floor, then authorization and scope, then the hold. It holds in four
// places, the ones the request gate checks a destination in:
//
//   - the call's arguments, in the chain: http_request, send_request,
//     browser_action, page_agent, terminal_execute (batch_exec's commands one
//     by one) and python_action;
//   - every request a verify/probe tool sends (sendRaw), with the method the
//     tool resolved, which its arguments do not show;
//   - every redirect hop of http_request and send_request that would send a
//     state-changing method again (a 307 or 308): to a destination no approval
//     covers, the hop is not followed;
//   - not at the browser's egress: a page's own requests show only a host and a
//     port there, so the browser is held by its commands instead.

// effectHoldBlockPrefix is the block-message prefix of the effect hold.
const effectHoldBlockPrefix = "⛔ APPROVAL HOLD — "

// effectHoldNote is appended to every hold: the policy is deterministic, so the
// model gains nothing by rephrasing, and it should not sit and repeat the call.
const effectHoldNote = "\nThis is a fixed policy applied to what the call does to the target, not a judgement: rephrasing it, or sending it through another tool, a redirect or a page script, does not change it. " +
	"Read-only requests and local processing are not held: carry on with those, and repeat this call only after the operator has approved it."

var (
	builtinHoldPolicyOnce sync.Once
	builtinHoldPolicy     capability.EngagementPolicy
	builtinHoldPolicyOK   bool
)

// holdPolicy is the engagement policy the hold applies: the catalog's
// live-versus-lab rule, the one the typed capability gate is given
// (registerSpecialistCapabilities). ok is false when the catalog cannot be read;
// the hold then releases nothing that changes state.
func (a *Agent) holdPolicy() (capability.EngagementPolicy, bool) {
	if a != nil && a.effectPolicy != nil {
		return *a.effectPolicy, true
	}
	builtinHoldPolicyOnce.Do(func() {
		cat, err := specialist.Builtin()
		if err != nil || cat == nil {
			return
		}
		builtinHoldPolicy = capability.NewEngagementPolicy(cat.EngagementPolicy.ReadOnlyHosts, cat.EngagementPolicy.LabSubstitutes)
		builtinHoldPolicyOK = true
	})
	return builtinHoldPolicy, builtinHoldPolicyOK
}

// httpHeldCall classifies one HTTP request a tool is about to send.
func httpHeldCall(tool, method, dest, body, headers string) enforce.HeldCall {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = "GET"
	}
	class, why, action := effect.HTTP{Method: m, URL: dest, Body: body, Headers: headers}.ClassifyAction()
	return enforce.HeldCall{
		Kind:        enforce.HoldRequest,
		CapID:       enforce.RequestHTTPID,
		Tool:        tool,
		Method:      m,
		Qualifier:   action,
		Destination: enforce.HoldDestination(dest),
		Class:       class,
		Why:         why,
		Detail:      m + " " + dest,
	}
}

// requestHeldCall is httpHeldCall for a request the model addresses itself
// (http_request, send_request, a redirect hop of either). A read of one of the
// fixed passive-recon sources is a lookup in a public dataset: the words in its
// URL say what is looked up, very often the target's own URL (an archived
// /account/delete page), not what is done to anything. The shell reads such a
// fetch as passive and classifies nothing in it, and so does this: only the
// request itself is read (its method, GET or HEAD here, and an override header),
// not the words of the URL.
func requestHeldCall(tool, method, dest, body, headers string) enforce.HeldCall {
	h := httpHeldCall(tool, method, dest, body, headers)
	if h.Class <= effect.ReadOnly {
		return h
	}
	if _, lookup := passiveSourceRead(method, dest, body, headers); !lookup {
		return h
	}
	h.Class, h.Why, h.Qualifier = effect.HTTP{Method: h.Method, Headers: headers}.ClassifyAction()
	return h
}

// classifyCall reads the effect of one tool call from its arguments: one entry
// per reach the call has (a shell line can run several programs). It returns
// nothing for a tool the hold does not cover and when the hold is off. A
// verify/probe tool is not read here: its requests are, one by one, where they
// are sent (holdRawRequest). It has no side effects.
func (a *Agent) classifyCall(toolName string, toolArgs map[string]string) []enforce.HeldCall {
	if !a.requestGateOn() {
		return nil
	}
	tool := strings.ToLower(strings.TrimSpace(toolName))
	switch tool {
	case "terminal_execute", "python_action":
		return shellHeldCalls(tool, toolArgs)
	}
	spec, ok := requestTools[tool]
	if !ok || spec.bound {
		return nil
	}
	args := a.requestArgs(tool, spec, toolArgs)
	switch tool {
	case "http_request":
		// As the tool reads them: a scheme is added, the method and body trimmed.
		dest := strings.TrimSpace(args["url"])
		if dest != "" && !hasHTTPScheme(dest) {
			dest = "https://" + dest
		}
		return []enforce.HeldCall{requestHeldCall(tool, args["method"], dest, strings.TrimSpace(args["body"]), args["headers"])}
	case "send_request":
		// send_request sends any non-empty body, white space included.
		body := args["body"]
		if body != "" && strings.TrimSpace(body) == "" {
			body = "(white space)"
		}
		return []enforce.HeldCall{requestHeldCall(tool, args["method"], args["url"], body, args["headers"])}
	case "browser_action":
		cmd := browserCommand(args)
		low := strings.ToLower(strings.TrimSpace(cmd))
		opens := (browserURLCommands[low] || low == "discover_client_routes") && hasHTTPScheme(strings.TrimSpace(args["url"]))
		detail := strings.TrimSpace("browser_action " + cmd + " " + browserDetail(cmd, args))
		class, action, why := effect.BrowserCommand(cmd, args["url"])
		if class <= effect.ReadOnly && opens {
			// A page load is a GET of that URL: the rules a request tool's GET
			// meets apply, so the browser is no way around them.
			return []enforce.HeldCall{pageLoadHeldCall(tool, detail, args["url"])}
		}
		h := enforce.HeldCall{
			Kind: enforce.HoldBrowser, CapID: enforce.RequestBrowserID, Tool: tool,
			Method: action, Class: class, Why: why, Detail: detail,
		}
		// A command that opens a URL names its destination; every other one acts
		// on the page that is open.
		if opens {
			h.Destination = enforce.HoldDestination(args["url"])
		}
		h.Why += a.pageHostNote(browserActionScriptReach(action))
		return []enforce.HeldCall{h}
	case "discover_client_routes":
		return []enforce.HeldCall{pageLoadHeldCall(tool, tool+" "+strings.TrimSpace(args["url"]), args["url"])}
	case "page_agent", "pageagent":
		return []enforce.HeldCall{{
			Kind: enforce.HoldBrowser, CapID: enforce.RequestBrowserID, Tool: tool,
			Method: effect.BrowserInteract, Class: effect.Mutating,
			Why: "it drives the open page with clicks and typed input, which can change state on the target" +
				a.pageHostNote(pageAgentScriptReach),
			Detail: tool + " " + strings.TrimSpace(args["command"]),
		}}
	}
	return nil
}

// What the page-host note says of each browser approval, by the group of
// commands the approval covers. An approval is given for a reach, not for one
// call: browser_action with its action group, or page_agent as a whole
// (HeldCall.Reach). So the question for the note is not what this call does but
// what the approval lets the scan do, and every group of the two browser tools
// holds a command through which text of the call runs as script in the page:
//
//   - script: execute_js, and a data: document written in the call;
//   - interact: select, whose fallback puts the call's selector and value into
//     a script (click, type, submit and fill_form do not, and share its approval);
//   - probe: verify_xss, whose injected value is the call's and runs as script
//     where the page reflects it;
//   - a command the gate does not know: it has to be taken to do so;
//   - page_agent: interact, hover_probe, wait_element and get_element_state
//     build the script they run from the call's arguments.
//
// A page load is not in the list: it carries no text of the call into the page.
const (
	pageHostScriptReach  = "a script run in the page can send requests to them as well"
	pageHostSelectReach  = "this approval also covers select, which puts text of the call into a script run in the page: such a script can send requests to them as well"
	pageHostProbeReach   = "the value verify_xss injects is the call's own and runs as a script where the page reflects it: such a script can send requests to them as well"
	pageHostUnknownReach = "the gate does not know this command, so it is taken to run a script in the page, which can send requests to them as well"
	pageAgentScriptReach = "page_agent builds the script it runs in the page from the text of its calls: such a script can send requests to them as well"
)

// browserActionScriptReach is the page-host note's last clause for a held
// browser_action command of the given action group. It is never "": a group
// added to effect.BrowserCommand reads as unknown here until it is listed.
func browserActionScriptReach(action string) string {
	switch action {
	case effect.BrowserScript:
		return pageHostScriptReach
	case effect.BrowserInteract:
		return pageHostSelectReach
	case effect.BrowserProbe:
		return pageHostProbeReach
	}
	return pageHostUnknownReach
}

// pageHostNote is what an operator who is asked to approve a browser call has
// to know when the engagement lists page-dependency hosts (page_hosts.go): the
// browser may connect to those hosts, the egress cannot tell a request a page
// made from one a script of the scan's made, so such a script can send them
// requests although no tool may be aimed at them. reach says how the approval
// in question lets the scan run one. It is "" for an engagement that lists no
// page host. The hold itself does not change: the call is held for an approval
// with or without the list.
func (a *Agent) pageHostNote(reach string) string {
	enf := a.shellGateEnforcement()
	if !listsPageHosts(enf) {
		return ""
	}
	hosts := enf.Engagement.PageHosts
	const show = 5
	names := strings.Join(hosts, ", ")
	if len(hosts) > show {
		names = fmt.Sprintf("%s and %d more", strings.Join(hosts[:show], ", "), len(hosts)-show)
	}
	return ". This engagement also lets the scan's browser connect to page-dependency hosts that are not targets (" + names +
		"), and " + reach
}

// pageLoadHeldCall classifies a page the scan's browser is asked to open, which
// is a GET of its URL. It is read-only unless the URL itself is held (a
// destructive action it names, a method-override field), exactly as it is when
// http_request or send_request sends it.
func pageLoadHeldCall(tool, detail, rawURL string) enforce.HeldCall {
	u := strings.TrimSpace(rawURL)
	class, why, action := effect.HTTP{Method: "GET", URL: u}.ClassifyAction()
	h := enforce.HeldCall{
		Kind: enforce.HoldBrowser, CapID: enforce.RequestBrowserID, Tool: tool,
		Class: class, Why: why, Qualifier: action, Detail: detail,
	}
	if class > effect.ReadOnly {
		h.Method = effect.BrowserOpen
	}
	if hasHTTPScheme(u) {
		h.Destination = enforce.HoldDestination(u)
	}
	return h
}

// browserDetail is the part of a browser command an operator needs to see to
// decide: what it clicks, types, fills in or runs.
func browserDetail(cmd string, args map[string]string) string {
	var parts []string
	for _, k := range []string{"url", "selector", "fields", "code", "text"} {
		if v := strings.TrimSpace(args[k]); v != "" {
			parts = append(parts, k+"="+v)
		}
	}
	return strings.Join(parts, " ")
}

// shellHeldCalls classifies every program run of a shell or Python call that
// reaches a destination, one entry per program and destination.
func shellHeldCalls(tool string, toolArgs map[string]string) []enforce.HeldCall {
	capID := enforce.ShellExecID
	var texts []string
	var read func(string) shellgate.Result
	switch tool {
	case "terminal_execute":
		texts, read = shellTexts(toolArgs, "command"), shellgate.Analyze
	case "python_action":
		texts, read = shellTexts(toolArgs, "code", "script"), shellgate.AnalyzePython
		capID = enforce.ShellPythonID
	default:
		return nil
	}
	var out []enforce.HeldCall
	seen := map[string]bool{}
	for _, t := range texts {
		for _, run := range shellgate.Effects(read(t)) {
			dests := make([]string, 0, len(run.Hosts))
			for _, h := range run.Hosts {
				dests = append(dests, enforce.HoldDestination(h))
			}
			if len(dests) == 0 {
				dests = []string{""}
			}
			for _, d := range dests {
				h := enforce.HeldCall{
					Kind: enforce.HoldShell, CapID: capID, Tool: tool,
					Method: run.Label, Destination: d, Class: run.Class, Why: run.Why, Detail: t,
				}
				if key := h.Reach() + "\x00" + h.Class.String(); !seen[key] {
					seen[key] = true
					out = append(out, h)
				}
			}
		}
	}
	return out
}

type holdJudgment struct {
	call    enforce.HeldCall
	verdict enforce.HoldVerdict
}

// judgeHold decides one classified call. It has no side effects.
func (a *Agent) judgeHold(h enforce.HeldCall) enforce.HoldVerdict {
	if h.Class <= effect.ReadOnly {
		return enforce.HoldVerdict{Action: enforce.HoldAllow}
	}
	pol, ok := a.holdPolicy()
	if !ok {
		return enforce.HoldVerdict{Action: enforce.HoldRefuse,
			Reason: h.Label() + " is " + h.Class.String() + ", and the engagement policy that says which targets are live could not be read, so nothing that changes state is released"}
	}
	return a.shellGateEnforcement().JudgeHold(h, pol)
}

// judgeHolds classifies one tool call and decides every reach it has.
func (a *Agent) judgeHolds(toolName string, toolArgs map[string]string) []holdJudgment {
	calls := a.classifyCall(toolName, toolArgs)
	if len(calls) == 0 {
		return nil
	}
	out := make([]holdJudgment, 0, len(calls))
	for _, h := range calls {
		out = append(out, holdJudgment{call: h, verdict: a.judgeHold(h)})
	}
	return out
}

// shouldBlockForEffectHold is the guard in the tool-block chain. It is pure: the
// approval request and the audit record are written by applyHolds, once the
// whole chain has decided.
func (a *Agent) shouldBlockForEffectHold(toolName string, toolArgs map[string]string) (bool, string) {
	for _, j := range a.judgeHolds(toolName, toolArgs) {
		if j.verdict.Held() {
			return true, j.verdict.Reason + "." + effectHoldNote
		}
	}
	return false, ""
}

// applyHolds does what a hold entails for a call the chain blocked for it: it
// asks an operator for each approval the call is waiting on, records every held
// reach in the audit trail, and returns the block message with the approval
// ids. A model that repeats the call reuses the pending requests.
func (a *Agent) applyHolds(toolName string, toolArgs map[string]string) string {
	enf := a.shellGateEnforcement()
	var lines []string
	for _, j := range a.judgeHolds(toolName, toolArgs) {
		if !j.verdict.Held() {
			continue
		}
		v := enf.QueueHold(j.call, j.verdict)
		enf.AuditHold(j.call, a.requestContextID(), v)
		lines = append(lines, v.Reason+".")
	}
	if len(lines) == 0 {
		return ""
	}
	return effectHoldBlockPrefix + strings.Join(lines, "\n") + effectHoldNote
}

// guardEffectOnly applies the effect hold to a call that does not pass through
// the whole chain, such as a verifier re-test. A hold is queued and audited
// here.
func (a *Agent) guardEffectOnly(toolName string, toolArgs map[string]string) (string, bool) {
	if blocked, _ := a.shouldBlockForEffectHold(toolName, toolArgs); !blocked {
		return "", false
	}
	return a.applyHolds(toolName, toolArgs), true
}

// isPendingHold reports whether a block message is a hold that an operator can
// still release. The dispatch loop must not tell the model such a call "will
// never be permitted".
func isPendingHold(blockMsg string) bool {
	return strings.HasPrefix(blockMsg, effectHoldBlockPrefix) && strings.Contains(blockMsg, "is waiting for an operator")
}

// blockedCallNote is the dispatch loop's escalating nudge for a blocked call
// (noteBlockedToolCall). A hold that is waiting for an operator still counts as
// a blocked call, so a model that only repeats it is still told to move on, but
// it is never told that the call "will never be permitted": it will be, once the
// operator approves it.
func (a *Agent) blockedCallNote(blockMsg, name string, args map[string]string) string {
	if !isPendingHold(blockMsg) {
		return noteBlockedToolCall(a.state, name, args)
	}
	a.state.ConsecutiveBlockedCalls++
	a.state.LastBlockedCallHash = hashToolArgs(name, args)
	if a.state.ConsecutiveBlockedCalls < BlockedCallSoftNudge {
		return ""
	}
	return fmt.Sprintf("\n\n⚠️ %d of your last tool calls were blocked, and this one is waiting for an operator's approval. Repeating it now does not bring the approval sooner. Continue with read-only requests, typed capabilities and local analysis, and come back to this call later.", a.state.ConsecutiveBlockedCalls)
}

// releasedEffect is the effect label and the approvals of a call the chain
// released, for its audit record: the most severe class among its reaches, and
// the approval requests that released the held ones.
func (a *Agent) releasedEffect(toolName string, toolArgs map[string]string) (label, approvals string) {
	js := a.judgeHolds(toolName, toolArgs)
	if len(js) == 0 {
		return "", ""
	}
	class := effect.ReadOnly
	var ids []string
	for _, j := range js {
		class = effect.Max(class, j.call.Class)
		if id := j.verdict.ApprovalID; id != "" && !j.verdict.Held() {
			ids = append(ids, id)
		}
	}
	return class.String(), strings.Join(ids, ",")
}

// holdRawRequest is the effect hold on one request of a verify/probe tool, with
// the method and URL the tool resolved. A held request is not sent: the approval
// is asked for, the hold is audited, and the refusal is returned as the request's
// error and kept for the tool's result (takeHoldNotes), because a tool may
// swallow the error of one probe among many. For a request that may be sent it
// returns the effect label and the approval that released it, for the audit
// record of the request.
func (a *Agent) holdRawRequest(tool string, req httpclient.RawRequest, dest string) (label, approval string, err error) {
	headers := make([]string, 0, len(req.Headers))
	for k, v := range req.Headers {
		headers = append(headers, k+": "+v)
	}
	h := httpHeldCall(tool, req.Method, dest, req.Body, strings.Join(headers, "\n"))
	v := a.judgeHold(h)
	if !v.Held() {
		return h.Class.String(), v.ApprovalID, nil
	}
	enf := a.shellGateEnforcement()
	v = enf.QueueHold(h, v)
	enf.AuditHold(h, a.requestContextID(), v)
	msg := effectHoldBlockPrefix + v.Reason + "." + effectHoldNote
	a.noteHold(msg)
	return h.Class.String(), "", fmt.Errorf("%s", msg)
}

// holdRedirectHop is the effect hold on a redirect hop of http_request or
// send_request. A hop that is sent as a read-only request is not held. One that
// sends a state-changing method again (a 307 or 308 keeps the method and the
// body) is followed only to a destination an approval already covers: a redirect
// must not carry a held request to where a direct call would wait. Nothing is
// queued here; the direct call asks.
func (a *Agent) holdRedirectHop(method, rawURL string, resendsBody bool) error {
	if !a.requestGateOn() {
		return nil
	}
	body := ""
	if resendsBody {
		body = "(the body of the redirected request)"
	}
	// The tool that is following the hop, when it is known; otherwise either.
	candidates := []string{"http_request", "send_request"}
	if cur, _ := a.hopTool.Load().(string); cur == "http_request" || cur == "send_request" {
		candidates = []string{cur}
	}
	var last enforce.HeldCall
	var verdict enforce.HoldVerdict
	for _, tool := range candidates {
		last = requestHeldCall(tool, method, rawURL, body, "")
		if verdict = a.judgeHold(last); !verdict.Held() {
			return nil
		}
	}
	reason := "the redirect would send " + last.Method + " to " + last.Destination + " again, which is " + last.Class.String() +
		" and which no approval covers. Send the request to that URL directly to ask for one"
	if verdict.Action != enforce.HoldRequireApproval {
		reason = verdict.Reason
	}
	last.Tool, last.Detail = "http_redirect", "redirect hop: "+last.Method+" "+rawURL
	a.shellGateEnforcement().AuditHold(last, a.requestContextID(), enforce.HoldVerdict{Action: enforce.HoldRefuse, Reason: reason})
	return fmt.Errorf("the approval hold refuses it (%s)", reason)
}

// holdNotes keeps the holds raised while a tool was running, for its result.
type holdNotes struct {
	mu    sync.Mutex
	notes []string
}

func (a *Agent) noteHold(msg string) {
	a.heldNotes.mu.Lock()
	defer a.heldNotes.mu.Unlock()
	for _, n := range a.heldNotes.notes {
		if n == msg {
			return
		}
	}
	if len(a.heldNotes.notes) < 8 {
		a.heldNotes.notes = append(a.heldNotes.notes, msg)
	}
}

// takeHoldNotes returns the holds raised since the last call, and forgets them.
func (a *Agent) takeHoldNotes() string {
	a.heldNotes.mu.Lock()
	defer a.heldNotes.mu.Unlock()
	if len(a.heldNotes.notes) == 0 {
		return ""
	}
	out := strings.Join(a.heldNotes.notes, "\n\n")
	a.heldNotes.notes = nil
	return out
}
