package capability

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// blockchain.go implements Category R (Blockchain & Smart Contract Security) —
// the capability-redesign exemplar. Per the profile's hard rule it is OFFLINE
// and LOCAL: static analysis of a supplied Solidity source and invariant fuzzing
// of a local contract in a sandbox. No live chain, no third-party/mainnet
// interaction, NO real transactions — ever. (Authorised read-only on-chain audit
// via an anvil fork is a separate engagement and is left [open] for the owner;
// the policy grants blockchain the `analyze` engagement only.) Both capabilities
// are read-only/passive; a confirmed issue OFFERS an exploitation pivot.

var identRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func validIdent(v string) (string, error) {
	if !identRe.MatchString(v) {
		return "", fmt.Errorf("not a valid identifier %q", v)
	}
	return v, nil
}

func solPathInput() []Input {
	return []Input{{Name: "path", Description: "Path to a local Solidity source file or project", Required: true, Validate: validFilePath}}
}

// BlockchainCapabilities returns the Category R capabilities.
func BlockchainCapabilities() []*Capability {
	return []*Capability{
		{
			ID: "blockchain.slither_scan", ToolName: "bc_slither", Discipline: "blockchain", Category: "R",
			Title:       "Solidity static analysis",
			Description: "Static-analyse a local Solidity contract for known vulnerability classes (slither). Read-only, offline — local samples only, never a live chain.",
			Inputs:      solPathInput(), TargetInput: "", Effect: ReadOnly, Mode: Passive,
			Prereqs: []Prereq{{Kind: PrereqTarget, Detail: "a local Solidity source/project is required"}},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"slither", in["path"], "--json", "-"}, nil
			},
			Normalize: normalizeSlither,
		},
		{
			ID: "blockchain.invariant_fuzz", ToolName: "bc_invariant_fuzz", Discipline: "blockchain", Category: "R",
			Title:       "Invariant fuzzing (local sandbox)",
			Description: "Fuzz a local contract's invariants in a sandbox (echidna). No live chain, no broadcasts; a falsified invariant offers an exploitation pivot.",
			Inputs: []Input{
				{Name: "path", Description: "Path to the local contract/project", Required: true, Validate: validFilePath},
				{Name: "contract", Description: "Contract name to fuzz", Required: true, Validate: validIdent},
			},
			TargetInput: "", Effect: ReadOnly, Mode: Passive,
			Prereqs: []Prereq{{Kind: PrereqTarget, Detail: "a local contract and an Echidna/Foundry invariant harness"}},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"echidna", in["path"], "--contract", in["contract"]}, nil
			},
			Normalize: normalizeInvariant,
		},
	}
}

type slitherReport struct {
	Success bool `json:"success"`
	Results struct {
		Detectors []struct {
			Check       string `json:"check"`
			Impact      string `json:"impact"`
			Confidence  string `json:"confidence"`
			Description string `json:"description"`
		} `json:"detectors"`
	} `json:"results"`
}

func slitherSeverity(impact string) string {
	switch strings.ToLower(impact) {
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	default:
		return "info" // Informational / Optimization
	}
}

// normalizeSlither parses slither --json output into findings; High-impact
// detectors offer an exploitation pivot.
func normalizeSlither(raw ExecResult, in map[string]string) ([]Finding, error) {
	out := strings.TrimSpace(raw.Output)
	if out == "" {
		return []Finding{{Severity: "info", Status: StatusNotAssessable, Confidence: "needs-review",
			Title: "slither produced no output", Detail: "ensure the source compiles (solc-select) and re-run",
			Evidence: []Evidence{{Kind: "command", Detail: "slither"}}}}, nil
	}
	var rep slitherReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		return []Finding{{Severity: "info", Status: StatusNotAssessable, Confidence: "needs-review",
			Title: "slither output was not parseable JSON", Detail: "re-run with --json - against a compiling source",
			Evidence: []Evidence{{Kind: "command", Detail: "slither"}}}}, nil
	}
	if len(rep.Results.Detectors) == 0 {
		return []Finding{{Severity: "info", Status: StatusClean, Confidence: "tool-asserted",
			Title: "slither reported no detector hits", Evidence: []Evidence{{Kind: "command", Detail: "slither"}}}}, nil
	}
	var fs []Finding
	for _, d := range rep.Results.Detectors {
		sev := slitherSeverity(d.Impact)
		f := Finding{
			Severity: sev, Status: StatusFound, Confidence: "tool-asserted",
			Title:    "slither: " + d.Check,
			Detail:   firstLine(d.Description),
			Evidence: []Evidence{{Kind: "output-excerpt", Detail: firstLine(d.Description)}},
		}
		if sev == "high" {
			f.Pivots = exploitationPivot("high-impact static finding (" + d.Check + ") — search for a matching exploitation/PoC technique (offer only)")
		}
		fs = append(fs, f)
	}
	return fs, nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return s
}

// normalizeInvariant reports a falsified invariant (echidna/forge) as a
// validated finding offering an exploitation pivot.
func normalizeInvariant(raw ExecResult, in map[string]string) ([]Finding, error) {
	low := strings.ToLower(raw.Output + "\n" + raw.Stderr)
	if strings.Contains(low, "falsified") || strings.Contains(low, "failed!") || strings.Contains(low, "[fail]") {
		return []Finding{{
			Severity: "high", Status: StatusFound, Confidence: "validated",
			Title:    "Invariant falsified",
			Detail:   "the fuzzer found an input sequence that breaks a declared invariant",
			Evidence: []Evidence{{Kind: "command", Detail: "echidna (invariant)"}},
			Pivots:   exploitationPivot("falsified invariant — a reproducing call sequence exists; weaponisation is a separate step (offer only)"),
		}}, nil
	}
	return []Finding{{Severity: "info", Status: StatusClean, Confidence: "validated",
		Title: "No invariant falsified in the fuzzing budget",
		Evidence: []Evidence{{Kind: "command", Detail: "echidna (invariant)"}}}}, nil
}
