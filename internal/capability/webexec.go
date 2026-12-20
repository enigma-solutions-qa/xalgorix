// webexec.go implements Phase 2 of the 2026-12-20 "exploit payloads +
// execute-exploit facility" work: web.replay_poc, the ONE live/remote
// execution capability this platform has. See
// Xalgorix/EXPLOIT_EXECUTION_DESIGN.md §2 for the full design and the owner
// sign-off this was built against (2026-12-20).
//
// The id/name stayed "web.replay_poc" when the live-execution handler's
// dispatch widened beyond the "web" discipline (2026-12-20) to cover every
// discipline whose Phase 0 export is the generic http_request kind (network,
// api, cloud, appsec, ...) — renaming an already-shipped capability id would
// only churn the audit trail for no safety benefit. The capability itself
// never inspects a finding's discipline; it only ever sees method+URL.
//
// Deliberately kept OUT of the scan-time catalog (WebCapabilities/catalog.go
// register list): only reachable from the dashboard's own
// POST /api/findings/{id}/execute, never offered to or selectable by the
// scanning model — exactly like blockchain.anvil_poc (Phase 1).
package capability

import (
	"fmt"
	"strings"
)

// replayMethods are the HTTP methods web.replay_poc accepts.
var replayMethods = map[string]bool{
	"GET": true, "HEAD": true, "POST": true, "PUT": true,
	"PATCH": true, "DELETE": true, "OPTIONS": true,
}

func validReplayMethod(v string) (string, error) {
	m := strings.ToUpper(strings.TrimSpace(v))
	if m == "" {
		m = "GET"
	}
	if !replayMethods[m] {
		return "", fmt.Errorf("unsupported HTTP method %q", v)
	}
	return m, nil
}

// validReplayMarker caps the length of the optional "did the finding's own
// marker reappear" check string. It is used ONLY for a substring search
// against the response text in Normalize — it never reaches the outgoing
// request — so the one thing worth guarding here is an unreasonable size.
func validReplayMarker(v string) (string, error) {
	v = strings.TrimSpace(v)
	if len(v) > 600 {
		v = v[:600]
	}
	return v, nil
}

// WebExecCapabilities returns the single live/remote execution capability,
// web.replay_poc. Like BlockchainExecCapabilities, this is constructed ONLY
// by the dashboard's execute handler — never registered into the scan-time
// catalog (ByID), so the scanning model can never select it.
func WebExecCapabilities() []*Capability {
	return []*Capability{
		{
			ID: "web.replay_poc", ToolName: "web_replay_poc", Discipline: "web", Category: "A",
			Title: "Replay exported PoC request",
			Description: "Replay a finding's own request (method + URL, built from the finding's own " +
				"Target/Endpoint/Method — never free text the model authors at call time) against the " +
				"LIVE/remote target and check whether the finding's own marker reappears. INTRUSIVE, " +
				"approval-gated: refused unless XALGORIX_EXPLOIT_EXECUTE_LIVE is on, the finding's own " +
				"engagement authorizes this exact target, and an operator approval is on file for this " +
				"exact call (the same approval.Queue a live scan's held capability uses).",
			Inputs: []Input{
				{Name: "target", Description: "The exact URL to replay (http/https)", Required: true, Validate: validateURL},
				{Name: "method", Description: "HTTP method (default GET)", Required: false, Validate: validReplayMethod},
				{Name: "marker", Description: "Optional short excerpt from the finding's own exploitation_proof; Normalize looks for it verbatim in the response", Required: false, Validate: validReplayMarker},
			},
			TargetInput: "target",
			Effect:      Intrusive,
			Mode:        Approval,
			Adapter:     replayPoCArgv,
			Normalize:   normalizeReplayPoC,
		},
	}
}

// replayPoCArgv builds the ONE argv shape the http-replay Executor
// (internal/capability/wire.NewHTTPReplayExecutor) understands: a fixed verb
// plus a small, Adapter-owned JSON spec. No header or body is carried here —
// deliberately: the live replay reproduces the finding's own method+URL
// exactly (which, for a parameterized GET, already carries the payload in
// its query string), and never promotes agent-authored free text
// (poc_script) into a live request body or header. That stays Phase 0's
// export-only, operator-reviewed territory.
func replayPoCArgv(in map[string]string) ([]string, error) {
	method := in["method"]
	if method == "" {
		method = "GET"
	}
	url := in["target"]
	if url == "" {
		return nil, fmt.Errorf("target is required")
	}
	spec := fmt.Sprintf(`{"method":%q,"url":%q}`, method, url)
	return []string{"http-replay", spec}, nil
}

// normalizeReplayPoC classifies the real response conservatively: it NEVER
// auto-confirms a live exploit as proven. A verbatim reappearance of the
// finding's own marker is StatusFound (critical, "validated") — the
// strongest claim this makes is "the finding's own evidence reproduced".
// Anything else — no marker supplied, or supplied but absent — is
// StatusNotAssessable with confidence "needs-review": the raw response is
// always attached as evidence for a human to read, but the platform itself
// never calls an unmarked run clean (that would misread as "not
// vulnerable", which is just as wrong as a false pass).
func normalizeReplayPoC(raw ExecResult, in map[string]string) ([]Finding, error) {
	marker := strings.TrimSpace(in["marker"])
	excerpt := raw.Output
	if len(excerpt) > 4000 {
		excerpt = excerpt[:4000] + "\n... (truncated)"
	}
	evidence := []Evidence{{Kind: "output-excerpt", Detail: excerpt}}

	if marker != "" && strings.Contains(raw.Output, marker) {
		return []Finding{{
			Severity:   "critical",
			Title:      "replayed PoC reproduced the finding's own marker",
			Detail:     "the live response contained the finding's own exploitation_proof excerpt verbatim",
			Evidence:   evidence,
			Confidence: "validated",
			Status:     StatusFound,
		}}, nil
	}
	reason := "no marker was supplied to check against the response"
	if marker != "" {
		reason = "the finding's marker did not reappear verbatim in the response"
	}
	return []Finding{{
		Severity:   "info",
		Title:      "live replay completed — needs human review",
		Detail:     reason + "; the raw response is attached as evidence, but this run is never auto-confirmed as proof either way",
		Evidence:   evidence,
		Confidence: "needs-review",
		Status:     StatusNotAssessable,
	}}, nil
}

// destructiveKeywords are the terms EXPLOIT_EXECUTION_DESIGN.md §2.5 names as
// heuristics ("a delete, a privilege-escalation that changes real state").
// This is deliberately a narrow, readable keyword list, not a scored model:
// a false positive (flagged destructive when it was not) only costs an extra
// sign-off step; a false negative would let a destructive PoC run live
// without one, which the design explicitly does not accept. The operator can
// always override by recording ActiveTestingOK regardless of which way this
// heuristic falls.
var destructiveKeywords = []string{
	"delete", "drop table", "drop database", "truncate", "wipe", "format",
	"overwrite", "destroy", "remove all", "rm -rf", "shutdown", "reboot",
	"terminate", "selfdestruct", "self-destruct", "privilege escalation",
	"privesc", "ransomware", "encrypt all", "disable account", "lock account",
	"revoke", "deactivate",
}

// ClassifyDestructive reports whether a PoC's own description text names a
// destructive action, per the heuristic above. verificationMethod and
// pocDescription are the finding's own fields (never the model's live
// output) — callers pass whatever text the finding already carries.
func ClassifyDestructive(verificationMethod, pocDescription string) bool {
	hay := strings.ToLower(verificationMethod + " " + pocDescription)
	for _, kw := range destructiveKeywords {
		if strings.Contains(hay, kw) {
			return true
		}
	}
	// "password" plus a changing verb, in either word order ("reset the
	// password" / "resets ... password"), covers an account-takeover PoC
	// that changes real credentials rather than merely reading them.
	if strings.Contains(hay, "password") {
		for _, verb := range []string{"reset", "change", "overwrite", "rotate"} {
			if strings.Contains(hay, verb) {
				return true
			}
		}
	}
	return false
}
