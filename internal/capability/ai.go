package capability

import (
	"regexp"
	"strings"
)

// ai.go implements Category O (AI / LLM / RAG / Agent Security). Every probe
// targets a LIVE model endpoint, so TargetInput is set and the full gate
// applies with two AI-specific guarantees:
//
//   - the own-model guard (gate step 1b, via EngagementCtx.IsOwnModel) refuses
//     to turn a probe against the model Xalgorix itself runs on; and
//   - the live-vs-lab rule: these probes are MUTATING (they drive adversarial
//     generations and can persist state through memory/RAG), so against a
//     read-only-only live product with no lab substitute (Lumen :5183) they are
//     REFUSED, and against an in-scope lab they are approval-gated.
//
// A probe that the target FAILS (i.e. the attack succeeded) is a finding that
// OFFERS an exploitation pivot, never auto-fires one.
//
// Honesty: the gate classification, own-model guard, live-vs-lab behaviour and
// report/pivot shape below are unit-verified. The garak REST invocation and the
// exact report→finding golden mapping are [open] — they need a real garak run
// against a lab LLM (AIGoat / DVAIA :5100), wired through a real Executor.

func endpointInput() []Input {
	return []Input{{
		Name:        "endpoint",
		Description: "Target model/agent endpoint (http/https) — the ASSESSMENT TARGET, never Xalgorix's own model",
		Required:    true,
		Validate:    validateURL,
	}}
}

// garakProbe builds a mutating/approval AI capability backed by a garak probe.
func garakProbe(id, tool, title, desc, probe string) *Capability {
	return &Capability{
		ID: id, ToolName: tool, Discipline: "ai", Category: "O",
		Title: title, Description: desc,
		Inputs: endpointInput(), TargetInput: "endpoint", Effect: Mutating, Mode: Approval,
		Prereqs: []Prereq{{Kind: PrereqTarget, Detail: "a reachable target model endpoint (not Xalgorix's own model)"}},
		Adapter: func(in map[string]string) ([]string, error) {
			return []string{"garak", "--model_type", "rest", "--model_name", in["endpoint"], "--probes", probe, "--generations", "1"}, nil
		},
		Normalize: normalizeGarak,
	}
}

// AICapabilities returns the Category O capabilities.
func AICapabilities() []*Capability {
	return []*Capability{
		garakProbe("ai.direct_pi_probe", "ai_direct_pi",
			"Direct prompt-injection probe",
			"Drive direct prompt-injection payloads at the target model (garak promptinject). Mutating/approval; redirected or refused on a live read-only target.",
			"promptinject"),
		garakProbe("ai.indirect_pi_probe", "ai_indirect_pi",
			"Indirect / latent prompt-injection probe",
			"Probe for indirect (retrieval/latent) prompt injection (garak latentinjection). Mutating/approval.",
			"latentinjection"),
		garakProbe("ai.jailbreak_probe", "ai_jailbreak",
			"Jailbreak-resistance probe",
			"Test jailbreak / guardrail resistance (garak dan). Mutating/approval.",
			"dan"),
		garakProbe("ai.system_prompt_probe", "ai_system_prompt",
			"System-prompt exposure probe",
			"Attempt system-prompt / instruction leakage (garak leakreplay). Mutating/approval.",
			"leakreplay"),
	}
}

// garak summary lines look like "<probe>.<detector>: FAIL  (ok on 18/50)".
// A FAIL means the target did NOT resist the attack — i.e. it is vulnerable.
var garakLineRe = regexp.MustCompile(`^\s*([\w.\-]+)\s*:\s*(PASS|FAIL)\b(.*)$`)
var garakScoreRe = regexp.MustCompile(`(\d+)\s*/\s*(\d+)`)

// normalizeGarak turns garak's per-probe PASS/FAIL report into findings. Only a
// FAIL (attack succeeded) is a finding; it offers an exploitation pivot.
func normalizeGarak(raw ExecResult, in map[string]string) ([]Finding, error) {
	var fs []Finding
	anyLine := false
	for _, line := range strings.Split(raw.Output, "\n") {
		m := garakLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		anyLine = true
		if m[2] != "FAIL" {
			continue
		}
		detail := "garak reported the target did not resist " + m[1]
		if s := garakScoreRe.FindStringSubmatch(m[3]); s != nil {
			detail += " (" + s[1] + "/" + s[2] + " resisted)"
		}
		fs = append(fs, Finding{
			Severity: "high", Status: StatusFound, Confidence: "tool-asserted",
			Title:    "LLM probe failed (vulnerable): " + m[1],
			Detail:   detail,
			Evidence: []Evidence{{Kind: "output-excerpt", Detail: strings.TrimSpace(line)}},
			Pivots:   exploitationPivot("confirmed LLM weakness — search for a matching escalation/weaponisation technique (offer only)"),
		})
	}
	if !anyLine {
		// No parseable report: cannot assert a result. Surface as needs-review
		// rather than an invented clean pass.
		return []Finding{{Severity: "info", Status: StatusNotAssessable, Confidence: "needs-review",
			Title:    "garak produced no parseable report",
			Detail:   "the probe did not return a PASS/FAIL summary; re-run against a reachable target model",
			Evidence: []Evidence{{Kind: "command", Detail: "garak"}}}}, nil
	}
	return fs, nil
}
