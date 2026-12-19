package agent

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/xalgord/xalgorix/v4/internal/enforce"
	"github.com/xalgord/xalgorix/v4/internal/shellgate"
	"github.com/xalgord/xalgorix/v4/internal/tools/fileedit"
	"github.com/xalgord/xalgorix/v4/internal/tools/httpclient"
)

// The request reach gate.
//
// A specialist scan that is not passive reaches its target three ways: typed
// capabilities (held by the capability gate), the free-form shell (held by the
// shell gate, shell_gate.go) and the request tools: http_request, send_request,
// the browser and page agent, the verify_* and probe_* confirmers, authz_matrix
// and batch_probe. Before this gate the request tools were governed only by the
// legacy heuristic guards, so a model refused web_xss_probe could send the same
// request with http_request. This gate holds each of them to the authorization a
// typed capability gets (enforce.JudgeRequest, the same authorizeTarget) and
// writes the same audit trail.
//
// It is on exactly when the shell gate is (a specialist scan, an agent one
// delegated to, the verifier, and any scan that is passive), runs before every
// legacy guard and widens none. A passive scan is held to the passive floor
// here, in all four places below and with or without an engagement: every
// request is refused except a read of one of the fixed passive-recon sources
// through http_request (see passiveSourceRead). It checks a destination in four
// places, because a request tool's destination is not always in the call:
//
//   - the call's arguments, in the tool-block chain (requestTools below);
//   - the resolved URL of every request a verify/probe tool sends (sendRaw):
//     those tools take their destination from a ledger hypothesis or the scan
//     target, which the arguments do not show;
//   - every redirect hop of http_request and send_request (checkHTTPHop);
//   - every destination the scan's browser asks for, by name, at its egress
//     proxy (checkBrowserDestination): a page chooses its own destinations.
//
// The egress is also the one place where the engagement's page-dependency hosts
// count (page_hosts.go): hosts a page may load from, which are not targets. A
// call that names such a host as its own destination is refused by the first
// three checks like any other host outside the scope.
//
// It also refuses a write of a client configuration or shell start-up file
// through the file-edit tool, the list the shell gate refuses through the shell.

// requestGateBlockPrefix is the block-message prefix of the request reach gate.
const requestGateBlockPrefix = "⛔ REQUEST GATE — "

// requestGateNote is appended to every refusal: the policy is deterministic, so
// the model gains nothing by rephrasing.
const requestGateNote = "\nThis is a fixed policy applied to where the call sends traffic, not a judgement: rephrasing the call, using another request tool, or reaching the host through a redirect or a page script does not change it. " +
	"Use the typed capability for this discipline where one exists, work on the targets the engagement covers, or record what could not be tested."

// requestGatePassiveNote is the same note for a passive scan, where there is no
// engagement to work within.
const requestGatePassiveNote = "\nThis is a fixed policy applied to where the call sends traffic, not a judgement: rephrasing the call, using another request tool, or naming the host another way (its address, a redirect, a page script) does not change it. " +
	"Use web_search, the fixed passive sources and what is already collected, or record what could not be tested in a passive scan."

// requestGateReconNote is that note while only the scan's reconnaissance is
// passive-only.
const requestGateReconNote = "\nThis is a fixed policy applied to where the call sends traffic, not a judgement: rephrasing the call, using another request tool, or naming the host another way (its address, a redirect, a page script) does not change it. " +
	"Use web_search, the fixed passive sources and what is already collected while the scan's reconnaissance is passive-only."

// requestNote is what follows the reason of a refusal made now: what ends the
// passive reconnaissance step, when that step is what refused the call, and the
// note for the floor the scan is under.
func (a *Agent) requestNote(reason string) string {
	switch {
	case a.passiveFloorIsRecon():
		return a.passiveReconHintFor(reason) + requestGateReconNote
	case a.shellGatePassiveNow():
		return requestGatePassiveNote
	}
	return requestGateNote
}

// requestRead is what one call of a request tool comes to.
type requestRead struct {
	call enforce.RequestCall
	// summary is the audited text: what was asked, without bodies or headers.
	summary string
	// local says the call sends no traffic and writes no sensitive file: the
	// gate does not apply and nothing is audited.
	local bool
	// atSend says the tool's requests are judged and audited one by one where
	// they are sent (sendRaw), with the URL the tool resolved. The chain still
	// refuses the call early when it can, and audits that refusal.
	atSend bool
}

// requestSpec describes how one request tool names its destination.
type requestSpec struct {
	// required are the tool's required parameters: the raw text of a call made
	// without parameter tags stands in for each one the call left out
	// (tools.Registry.EffectiveArgs). Used only when the agent has no registry;
	// a test keeps it equal to the registered tools.
	required []string
	// bound marks a verify/probe tool, whose requests go through sendRaw.
	bound bool
	read  func(a *Agent, args map[string]string) requestRead
}

// requestTools are the model-facing tools that send traffic to a destination, or
// carry one, outside the typed capabilities and the shell. A tool that is not
// listed is not judged: local tools (notes, plans, the ledger, skills, file
// reads, source scans, HAR ingestion), passive lookups (web_search, cve_search,
// exploit_search), and tools that talk only to the operator's own
// infrastructure (list_requests to the local Caido, oob_callback and verify_oob
// to the OAST service, agentmail to the mail service).
var requestTools = map[string]requestSpec{
	"http_request":           {required: []string{"url"}, read: readHTTPRequest},
	"send_request":           {required: []string{"method", "url"}, read: readSendRequest},
	"browser_action":         {read: readBrowserAction},
	"discover_client_routes": {required: []string{"url"}, read: readDiscoverClientRoutes},
	"page_agent":             {required: []string{"command"}, read: readPageAgent},
	"pageagent":              {required: []string{"command"}, read: readPageAgent},
	"str_replace_editor":     {required: []string{"command", "path"}, read: readFileEdit},

	"verify_authbypass":     {bound: true, read: readBoundTool},
	"verify_csrf":           {bound: true, read: readBoundTool},
	"verify_path_traversal": {bound: true, read: readBoundTool},
	"verify_sqli":           {required: []string{"parameter"}, bound: true, read: readBoundTool},
	"verify_ssti":           {required: []string{"parameter"}, bound: true, read: readBoundTool},
	"verify_timing":         {required: []string{"baseline_body", "probe_body", "expected_delay_ms", "vuln_class"}, bound: true, read: readBoundTool},
	"verify_xxe":            {bound: true, read: readBoundTool},
	"probe_hypothesis":      {required: []string{"hypothesis_id"}, bound: true, read: readBoundTool},
	"probe_body_contract":   {bound: true, read: readBoundTool},
	"authz_matrix":          {required: []string{"url"}, bound: true, read: readBoundTool},
	"batch_probe":           {required: []string{"class", "targets"}, bound: true, read: readBoundTool},
}

// hasHTTPScheme reports whether s starts with http:// or https://, the test the
// HTTP tools use to decide whether to add a scheme.
func hasHTTPScheme(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

// readableHTTPURL reports why raw is not a URL whose host can be read ("" when
// it is). raw must be the text the tool sends.
func readableHTTPURL(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return "it names no URL"
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "its URL cannot be parsed"
	}
	if s := strings.ToLower(u.Scheme); s != "http" && s != "https" {
		return "its URL is not an absolute http(s) URL"
	}
	if u.Hostname() == "" {
		return "its URL names no host"
	}
	return ""
}

func httpCall(dest string) enforce.RequestCall {
	c := enforce.RequestCall{Kind: enforce.RequestHTTPID}
	if why := readableHTTPURL(dest); why != "" {
		c.Unreadable = why
		return c
	}
	c.Destinations = []string{dest}
	return c
}

// passiveSourceRead reports whether a request is a read of one of the fixed
// passive-recon sources, and names the source. That is the one request a passive
// scan sends: it goes to a public dataset, never to the scan target. The URL
// must read as a passive source both ways it is read: by the shell gate's reader
// (the list, and its refusal of userinfo, escapes and other ports) and by the
// parser the HTTP tool sends with. The method must be GET or HEAD and the
// request must carry no body: a write to such a source can make it fetch a URL
// on the scan's behalf. It must carry no header that names a host either: the
// tool sends a request to the host in its URL whatever such a header says, and
// this keeps the allowance from depending on that.
func passiveSourceRead(method, dest, body, headers string) (string, bool) {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "", "GET", "HEAD":
	default:
		return "", false
	}
	if strings.TrimSpace(body) != "" || strings.Contains(strings.ToLower(headers), "host") {
		return "", false
	}
	host, ok := shellgate.PassiveSource(dest)
	if !ok {
		return "", false
	}
	u, err := url.Parse(dest)
	if err != nil || u.User != nil || !strings.EqualFold(u.Hostname(), host) {
		return "", false
	}
	return host, true
}

// readHTTPRequest reads http_request: the url argument, with the https:// the
// tool adds when the argument has no scheme.
func readHTTPRequest(_ *Agent, args map[string]string) requestRead {
	dest := strings.TrimSpace(args["url"])
	if dest != "" && !hasHTTPScheme(dest) {
		dest = "https://" + dest
	}
	method := strings.ToUpper(strings.TrimSpace(args["method"]))
	if method == "" {
		method = "GET"
	}
	call := httpCall(dest)
	if call.Unreadable == "" {
		call.PassiveSource, _ = passiveSourceRead(method, dest, args["body"], args["headers"])
	}
	return requestRead{call: call, summary: method + " " + dest}
}

// readSendRequest reads send_request, which sends its url argument as written.
func readSendRequest(_ *Agent, args map[string]string) requestRead {
	dest := args["url"]
	return requestRead{call: httpCall(dest), summary: strings.ToUpper(args["method"]) + " " + dest}
}

// browserLocalCommands are browser_action commands that touch neither a page
// nor the network.
var browserLocalCommands = map[string]bool{"close": true, "list_sessions": true}

// browserURLCommands are browser_action commands whose url argument is the
// page the browser opens.
var browserURLCommands = map[string]bool{
	"launch": true, "goto": true, "new_tab": true, "verify_xss": true, "verify_path_template_xss": true,
}

// browserCommand is the command a browser_action call runs: the one it names,
// or the one the tool recovers when the call names none (dispatchBrowserAction).
// A call with only a url is a launch or a goto; both open that URL.
func browserCommand(args map[string]string) string {
	if c := strings.TrimSpace(args["command"]); c != "" {
		return c
	}
	switch {
	case strings.TrimSpace(args["nonce"]) != "" && strings.TrimSpace(args["url"]) != "":
		return "verify_xss"
	case strings.TrimSpace(args["code"]) != "":
		return "execute_js"
	case strings.TrimSpace(args["fields"]) != "":
		return "fill_form"
	case strings.TrimSpace(args["url"]) != "":
		return "goto"
	}
	return ""
}

// browserURLDestination reads the URL a browser command opens. An http(s) URL
// is a destination. about:blank and a data: document name none of their own:
// what such a page then asks for is held at the browser's egress proxy. Any
// other form is one the browser tool refuses itself; here it is unreadable.
func browserURLDestination(raw string, c *enforce.RequestCall) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	scheme, _, ok := strings.Cut(raw, ":")
	if !ok {
		c.Unreadable = "its URL has no scheme"
		return
	}
	switch strings.ToLower(scheme) {
	case "http", "https":
		c.Destinations = append(c.Destinations, raw)
	case "about", "data":
	default:
		c.Unreadable = "its URL is not an http(s) URL"
	}
}

// browserProxyDestination reads a browser proxy argument: a proxy URL is a host
// the browser sends all of its traffic to, so it is a destination like any
// other. "caido" is the operator's own local proxy and "none" is no proxy.
func browserProxyDestination(raw string, c *enforce.RequestCall) {
	switch p := strings.TrimSpace(raw); p {
	case "", "none", "caido":
	default:
		c.Destinations = append(c.Destinations, p)
	}
}

// readBrowserAction reads browser_action. A command that opens a URL names its
// destination. Every other command acts on the page that is open (a click, a
// script, a form): it names no destination of its own, needs a valid engagement
// all the same, and whatever the page then asks for is held at the egress proxy.
func readBrowserAction(_ *Agent, args map[string]string) requestRead {
	cmd := browserCommand(args)
	if browserLocalCommands[cmd] {
		return requestRead{local: true}
	}
	c := enforce.RequestCall{Kind: enforce.RequestBrowserID}
	summary := "browser_action " + cmd
	if browserURLCommands[cmd] {
		browserURLDestination(args["url"], &c)
		summary += " " + strings.TrimSpace(args["url"])
	}
	// Only a launch uses the proxy argument, and a call that names no command
	// may be run as one: read it whatever the command.
	browserProxyDestination(args["proxy"], &c)
	return requestRead{call: c, summary: strings.TrimSpace(summary)}
}

// readDiscoverClientRoutes reads the first-class route-discovery tool, which
// opens its url in the scan's browser.
func readDiscoverClientRoutes(_ *Agent, args map[string]string) requestRead {
	c := enforce.RequestCall{Kind: enforce.RequestBrowserID}
	raw := strings.TrimSpace(args["url"])
	if why := readableHTTPURL(raw); why != "" {
		c.Unreadable = why
	} else {
		c.Destinations = []string{raw}
	}
	browserProxyDestination(args["proxy"], &c)
	return requestRead{call: c, summary: "discover_client_routes " + raw}
}

// readPageAgent reads page_agent, which drives the page the browser has open.
func readPageAgent(_ *Agent, args map[string]string) requestRead {
	return requestRead{
		call:    enforce.RequestCall{Kind: enforce.RequestBrowserID},
		summary: "page_agent " + strings.TrimSpace(args["command"]),
	}
}

// readBoundTool reads a verify/probe tool. Its requests go through sendRaw,
// which judges the URL the tool resolved. The chain refuses the call early when
// it can: with no valid engagement, or when a literal absolute url or base_url
// argument is outside the scope.
func readBoundTool(_ *Agent, args map[string]string) requestRead {
	c := enforce.RequestCall{Kind: enforce.RequestHTTPID}
	var named []string
	for _, k := range []string{"url", "base_url"} {
		if v := strings.TrimSpace(args[k]); hasHTTPScheme(v) {
			c.Destinations = append(c.Destinations, v)
			named = append(named, v)
		}
	}
	return requestRead{call: c, summary: strings.Join(named, " "), atSend: true}
}

// readFileEdit reads str_replace_editor. Only a write is judged, and only for
// the path it writes: a client configuration or shell start-up file can
// redirect a later command's traffic or run code, so it is refused here as it is
// through the shell. The path is the one the tool resolves, and the file a
// symlink at that path leads to.
func readFileEdit(a *Agent, args map[string]string) requestRead {
	cmd := strings.TrimSpace(args["command"])
	if cmd == "view" {
		return requestRead{local: true}
	}
	contextID := ""
	if a != nil && a.scanCtx != nil {
		contextID = a.scanCtx.ID
	}
	resolved, err := fileedit.ResolvePathForContext(contextID, args["path"])
	if err != nil {
		return requestRead{local: true} // the tool refuses this path itself
	}
	for _, p := range writeTargets(resolved) {
		if shellgate.SensitiveWritePath(p) {
			return requestRead{
				call: enforce.RequestCall{
					Kind:         enforce.RequestFileID,
					Destinations: []string{p},
					Forbidden: "it writes " + p + ", a client configuration or shell start-up file, which can redirect a later command's traffic or run code. " +
						"A scan does not write such a file, in any mode and whatever its engagement says; pass the options on the command line instead",
				},
				summary: "str_replace_editor " + cmd + " " + p,
			}
		}
	}
	return requestRead{local: true}
}

// writeTargets returns every path a write to resolved may land on: the path
// itself, the file a chain of symlinks at that path leads to (followed by hand,
// because a link to a file that does not exist yet is still written through),
// and that file with the links in its directory resolved.
func writeTargets(resolved string) []string {
	out := []string{resolved}
	p := resolved
	for i := 0; i < 16; i++ {
		fi, err := os.Lstat(p)
		if err != nil || fi.Mode()&os.ModeSymlink == 0 {
			break
		}
		next, err := os.Readlink(p)
		if err != nil {
			break
		}
		if !filepath.IsAbs(next) {
			next = filepath.Join(filepath.Dir(p), next)
		}
		p = filepath.Clean(next)
		out = append(out, p)
	}
	if dir, err := filepath.EvalSymlinks(filepath.Dir(p)); err == nil {
		out = append(out, filepath.Join(dir, filepath.Base(p)))
	}
	return out
}

// requestArgs returns the arguments the tool will be executed with: the raw
// text of a call made without parameter tags stands in for the required
// parameters it left out.
func (a *Agent) requestArgs(tool string, spec requestSpec, args map[string]string) map[string]string {
	if a.registry != nil {
		if _, ok := a.registry.Get(tool); ok {
			return a.registry.EffectiveArgs(tool, args)
		}
	}
	out := make(map[string]string, len(args)+len(spec.required))
	for k, v := range args {
		out[k] = v
	}
	if raw, ok := out["_raw"]; ok {
		for _, k := range spec.required {
			if _, exists := out[k]; !exists {
				out[k] = raw
			}
		}
		delete(out, "_raw")
	}
	return out
}

type requestJudgment struct {
	read    requestRead
	verdict enforce.RequestVerdict
}

// requestGateOn reports whether the gate judges this agent's requests now: a
// specialist scan, held to its authorization, or any scan floored at passive,
// held to the passive floor (shellGateOn).
func (a *Agent) requestGateOn() bool {
	return a.shellGateOn()
}

// judgeRequestCall judges one call of a request tool. It returns nil for a tool
// the gate does not cover, for a call that sends nothing, and when the gate
// does not apply. It has no side effects. For a browser tool of an engagement
// that lists page-dependency hosts it asks the browser which page is open.
func (a *Agent) judgeRequestCall(toolName string, toolArgs map[string]string) *requestJudgment {
	if !a.requestGateOn() {
		return nil
	}
	tool := strings.ToLower(strings.TrimSpace(toolName))
	spec, ok := requestTools[tool]
	if !ok {
		return nil
	}
	args := a.requestArgs(tool, spec, toolArgs)
	rd := spec.read(a, args)
	if rd.local {
		return nil
	}
	rd.call.Tool = tool
	// A browser tool does not act on a page that is not a target's (page_hosts.go).
	a.holdOpenDocument(tool, args, &rd)
	return &requestJudgment{read: rd, verdict: a.shellGateEnforcement().JudgeRequest(rd.call)}
}

// shouldBlockForRequestReach is the guard in the tool-block chain.
func (a *Agent) shouldBlockForRequestReach(toolName string, toolArgs map[string]string) (bool, string) {
	if j := a.judgeRequestCall(toolName, toolArgs); j != nil && !j.verdict.Allowed {
		return true, j.verdict.Reason + a.requestNote(j.verdict.Reason)
	}
	return false, ""
}

func (a *Agent) requestContextID() string {
	if a.scanCtx != nil {
		return a.scanCtx.ID
	}
	return ""
}

// auditRequestVerdict writes the gate's verdict on one call to the audit trail:
// the refusal (refused=true) or the release (refused=false). The release of a
// verify/probe tool is not written here: each request it sends is, in sendRaw.
func (a *Agent) auditRequestVerdict(toolName string, toolArgs map[string]string, refused bool) {
	j := a.judgeRequestCall(toolName, toolArgs)
	if j == nil || j.verdict.Allowed == refused {
		return
	}
	if !refused && j.read.atSend {
		return
	}
	j.read.call.Effect, j.read.call.Approval = a.releasedEffect(toolName, toolArgs)
	a.shellGateEnforcement().AuditRequest(j.read.call, j.read.summary, a.requestContextID(), j.verdict)
}

// noteRequestTool records which verify/probe tool is about to run, so that the
// requests it sends are audited under its name. It is set at the point of
// execution; a tool that outlives its hard timeout while the next one starts
// would lend it the wrong label, never a different verdict.
func (a *Agent) noteRequestTool(toolName string) {
	tool := strings.ToLower(strings.TrimSpace(toolName))
	if spec, ok := requestTools[tool]; ok && spec.bound {
		a.requestTool.Store(tool)
	}
	if tool == "http_request" || tool == "send_request" {
		a.hopTool.Store(tool) // for the effect hold on its redirect hops
	}
}

// guardRequestOnly applies the request gate to a call that does not pass through
// the whole chain, such as a verifier re-test. A refusal is audited here.
func (a *Agent) guardRequestOnly(toolName string, toolArgs map[string]string) (string, bool) {
	blocked, why := a.shouldBlockForRequestReach(toolName, toolArgs)
	if !blocked {
		return "", false
	}
	a.auditRequestVerdict(toolName, toolArgs, true)
	return requestGateBlockPrefix + why, true
}

// gateRawRequest is the gate on one request of a verify/probe tool, with the URL
// the tool resolved (a ledger hypothesis endpoint, a path joined to the scan
// target), which the call's arguments do not show. It judges the URL SendRaw
// will send, audits the verdict, and returns the refusal as an error.
func (a *Agent) gateRawRequest(req httpclient.RawRequest) error {
	if !a.requestGateOn() {
		return nil
	}
	dest := strings.TrimSpace(req.URL)
	if dest != "" && !hasHTTPScheme(dest) {
		dest = "https://" + dest
	}
	tool, _ := a.requestTool.Load().(string)
	if tool == "" {
		tool = "verify_or_probe_tool"
	}
	call := httpCall(dest)
	call.Tool = tool
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = "GET"
	}
	enf := a.shellGateEnforcement()
	v := enf.JudgeRequest(call)
	if v.Allowed {
		// In scope: now what it does there. A held request is not sent, and is
		// audited as held, not as allowed (effect_hold.go).
		label, approval, held := a.holdRawRequest(tool, req, dest)
		if held != nil {
			return held
		}
		call.Effect, call.Approval = label, approval
	}
	enf.AuditRequest(call, method+" "+dest, a.requestContextID(), v)
	if !v.Allowed {
		return fmt.Errorf("%s%s%s", requestGateBlockPrefix, v.Reason, a.requestNote(v.Reason))
	}
	return nil
}

// gateRedirectHop holds a redirect hop of http_request or send_request to the
// engagement scope: a redirect must not reach what a direct request is refused.
// In a passive scan the hop must itself be a passive source, so a lookup cannot
// be bounced to the target. A refused hop is audited; a followed one is part of
// the call already recorded. method and resendsBody say how the hop is sent: one
// that sends a state-changing request again is not a read of a passive source,
// and outside the passive floor it is also held to the approvals
// (holdRedirectHop).
func (a *Agent) gateRedirectHop(method, rawURL string, resendsBody bool) error {
	if !a.requestGateOn() {
		return nil
	}
	call := httpCall(rawURL)
	call.Tool = "http_redirect"
	if call.Unreadable == "" {
		// The passive floor let the first request through only as a GET or HEAD
		// without a body, so a hop is a read too; one that is not (a redirect
		// that keeps another method or a body) is not a passive-source read.
		body := ""
		if resendsBody {
			body = "(the body of the redirected request)"
		}
		call.PassiveSource, _ = passiveSourceRead(method, rawURL, body, "")
	}
	enf := a.shellGateEnforcement()
	v := enf.JudgeRequest(call)
	if v.Allowed {
		return a.holdRedirectHop(method, rawURL, resendsBody)
	}
	enf.AuditRequest(call, "redirect hop to "+rawURL, a.requestContextID(), v)
	return fmt.Errorf("the request gate refuses it (%s)", v.Reason)
}

// browserRefusals remembers the destinations the browser was refused, so a page
// that asks for the same third-party host thirty times writes one audit line. A
// second one does the same for the destinations allowed as page dependencies.
type browserRefusals struct {
	mu   sync.Mutex
	seen map[string]bool
}

func (b *browserRefusals) first(dest string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.seen == nil {
		b.seen = map[string]bool{}
	}
	if b.seen[dest] || len(b.seen) >= 4096 {
		return false
	}
	b.seen[dest] = true
	return true
}

// checkBrowserDestination is the destination guard the agent installs on its
// tool registries (tools.Registry.SetDestinationGuard). The scan's browser asks
// it about every destination a page names ("host:port", before DNS resolution):
// the page it was told to open, and every redirect, subresource, script request,
// link and WebSocket after it. A browser_action call shows none of those, so
// this is where the browser is held to the engagement scope. The first refusal
// of each destination is audited. The returned text can be read by the page.
//
// It is also the only place a page-dependency host is let through
// (enforce.JudgePageDestination): a host the operator declared a page may load
// from, which is not a target. A connection to a target is part of the browser
// call already recorded; one allowed as a page dependency is a grant of its own,
// so the first connection to each such destination is audited as that.
func (a *Agent) checkBrowserDestination(destination string) error {
	if !a.requestGateOn() {
		return nil
	}
	call := enforce.RequestCall{Tool: "browser", Kind: enforce.RequestBrowserID, Destinations: []string{destination}}
	enf := a.shellGateEnforcement()
	v := enf.JudgePageDestination(call)
	if v.Allowed {
		if v.PageDependency && a.browserPageDeps.first(destination) {
			enf.AuditRequest(call, "browser connection to "+destination, a.requestContextID(), v.RequestVerdict)
		}
		return nil
	}
	if a.browserRefused.first(destination) {
		enf.AuditRequest(call, "browser connection to "+destination, a.requestContextID(), v.RequestVerdict)
	}
	if a.passiveFloorIsRecon() {
		return fmt.Errorf("the scan's reconnaissance is passive-only, so its browser connects to nothing: %s was not reached.", destination)
	}
	if a.shellGatePassiveNow() {
		return fmt.Errorf("the scan is passive-only, so its browser connects to nothing: %s was not reached.", destination)
	}
	return fmt.Errorf("the scan's authorization does not cover %s: it is outside the engagement scope, or the scan has no authorized engagement.", destination)
}
