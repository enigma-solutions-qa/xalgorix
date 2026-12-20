package capability

import (
	"encoding/json"
	"fmt"
	"math/rand"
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
		Title:    "No invariant falsified in the fuzzing budget",
		Evidence: []Evidence{{Kind: "command", Detail: "echidna (invariant)"}}}}, nil
}

// ---------------------------------------------------------------------------
// Phase 1 — local-only PoC execution against an ephemeral anvil instance.
//
// blockchain.anvil_poc is the single, deliberately narrow execution path for
// "exploit payloads + execute-exploit facility" Phase 1 (2026-12-20 owner
// decision; see Xalgorix/EXPLOIT_WORK_DESIGN.md). It takes an ALREADY-EXPORTED
// Foundry test file (produced by the Phase 0 payload-export endpoint — this
// Adapter never writes or generates test source itself) and runs it to a real
// conclusion against a throwaway local anvil chain that:
//   - listens only on 127.0.0.1, on a fresh ephemeral port chosen per run;
//   - is never given a --fork-url, so it starts from a blank chain and never
//     reaches a real network, mainnet, testnet, or RPC of any kind;
//   - is unconditionally killed at the end of the run (trap EXIT), win or lose.
//
// This is Intrusive (it really executes exploitation code, even though the
// blast radius is a throwaway local chain) and Approval-mode: Decide() in
// gate.go will refuse it outright unless the caller's EngagementCtx both
// declares HumanPresent (attended — the operator made this exact dashboard
// call) and has already granted approval for this one call (the dashboard's
// confirmation step, never a standing grant — see internal/web/exploit_execute.go).
// TargetInput is empty: this capability never takes a live/remote host, so
// Decide()'s scope check and the live-vs-lab engagement-policy step never
// apply to it — that boundary is enforced by the Authority func the web layer
// wires in (only discipline "blockchain" with target "" is ever authorized),
// not by anything here. Phase 2 (gated live/remote execution) is a separate,
// not-yet-built capability; nothing in this file reaches a non-local target.
func validTestFilePath(v string) (string, error) {
	p, err := validFilePath(v)
	if err != nil {
		return "", err
	}
	if !strings.HasSuffix(p, ".t.sol") {
		return "", fmt.Errorf("expected a Foundry test file (*.t.sol), got %q", p)
	}
	return p, nil
}

// BlockchainExecCapabilities returns the Phase 1 local-execution capability.
// Kept separate from BlockchainCapabilities (the passive/attended analysis
// capabilities an engagement scan selects) because this one is never offered
// to the model during a scan — it is reached only from the post-scan findings
// dashboard, one finding at a time, behind its own settings gate and
// confirmation step.
func BlockchainExecCapabilities() []*Capability {
	return []*Capability{
		{
			ID: "blockchain.anvil_poc", ToolName: "bc_anvil_poc", Discipline: "blockchain", Category: "R",
			Title:       "Run an exported PoC against a local anvil instance (no broadcast)",
			Description: "Executes an already-exported Foundry PoC test file against a fresh, ephemeral, LOCAL anvil chain (127.0.0.1-only; no --fork-url; killed at the end of the run). Replaces a textual exploitation claim with a real pass/fail run and captured output. Never connects to a live or test network and never broadcasts a transaction anywhere.",
			Inputs: []Input{
				{Name: "test_file", Description: "Absolute path to the exported Foundry PoC test file (*.t.sol) to run", Required: true, Validate: validTestFilePath},
				{Name: "contract", Description: "Test contract name inside test_file (the contract carrying the test function(s))", Required: true, Validate: validIdent},
			},
			TargetInput: "", Effect: Intrusive, Mode: Approval,
			Prereqs: []Prereq{{Kind: PrereqRuntime, Detail: "a local anvil/forge (Foundry) toolchain and solc are required"}},
			Adapter: func(in map[string]string) ([]string, error) {
				return anvilPoCArgv(in["test_file"], in["contract"])
			},
			Normalize: normalizeAnvilPoC,
		},
	}
}

// anvilPoCArgv builds the single guarded shell command Run() executes: start
// anvil on a random local-only port, poll until it answers, run forge test
// scoped to exactly the one exported file/contract against it, then kill
// anvil unconditionally (trap EXIT) and propagate forge's exit code. Both
// inputs were already validated (validTestFilePath/validIdent — fixed
// charsets, no shell metacharacters), so interpolating them into the script
// carries no injection risk; this Adapter is the only place that happens, and
// it never reads a model- or operator-authored string.
func anvilPoCArgv(testFile, contract string) ([]string, error) {
	if testFile == "" || contract == "" {
		return nil, fmt.Errorf("blockchain.anvil_poc: test_file and contract are required")
	}
	port := 20000 + rand.Intn(20000) //nolint:gosec // port selection, not a security boundary
	script := fmt.Sprintf(`set -u
PORT=%d
LOG=$(mktemp)
anvil --host 127.0.0.1 --port "$PORT" --silent --chain-id 31337 >"$LOG" 2>&1 &
APID=$!
trap 'kill "$APID" 2>/dev/null; wait "$APID" 2>/dev/null' EXIT
READY=0
for i in $(seq 1 40); do
  if curl -s -o /dev/null -m 1 "http://127.0.0.1:$PORT"; then READY=1; break; fi
  sleep 0.5
done
if [ "$READY" -ne 1 ]; then
  echo "XALGORIX_ANVIL_NOT_READY"
  cat "$LOG"
  exit 97
fi
cd /opt/blockchain-samples && forge test --match-path %q --match-contract %q --rpc-url "http://127.0.0.1:$PORT" -vvv
FORGE_EXIT=$?
echo "XALGORIX_FORGE_EXIT_CODE:$FORGE_EXIT"
exit $FORGE_EXIT
`, port, testFile, contract)
	return []string{"sh", "-c", script}, nil
}

// normalizeAnvilPoC turns the forge-against-anvil run into one Finding. A run
// that never got a live anvil to talk to is not_assessable (the environment
// could not be assessed, never a silent clean pass). Otherwise [PASS] on the
// PoC's own test function means the PoC executed successfully against the
// local chain — the exploit is confirmed to actually work, not just
// plausible — and [FAIL]/no PASS means it did not reproduce here.
func normalizeAnvilPoC(raw ExecResult, in map[string]string) ([]Finding, error) {
	out := raw.Output + "\n" + raw.Stderr
	if strings.Contains(out, "XALGORIX_ANVIL_NOT_READY") {
		return []Finding{{Severity: "info", Status: StatusNotAssessable, Confidence: "needs-review",
			Title:    "local anvil instance did not come up in time",
			Detail:   "the ephemeral local anvil chain never answered within the poll budget; the PoC was not run",
			Evidence: []Evidence{{Kind: "command", Detail: "anvil"}}}}, nil
	}
	if strings.Contains(out, "Compiler run failed") || strings.Contains(out, "Error (") {
		return []Finding{{Severity: "info", Status: StatusNotAssessable, Confidence: "needs-review",
			Title:    "exported PoC file failed to compile",
			Detail:   "forge could not compile the exported test file; the PoC may need a manual fix (e.g. a type mismatch) before it can run — see the excerpt",
			Evidence: []Evidence{{Kind: "output-excerpt", Detail: relevantExcerpt(out, "Error (", "Compiler run failed")}}}}, nil
	}
	passed := strings.Contains(out, "[PASS]")
	failed := strings.Contains(out, "[FAIL")
	switch {
	case passed && !failed:
		return []Finding{{
			Severity: "critical", Status: StatusFound, Confidence: "validated",
			Title:    "PoC executed successfully against a local anvil instance",
			Detail:   "forge test reported [PASS] for this PoC run against an ephemeral, local-only anvil chain (no live/remote target, no broadcast) — the exploit is confirmed to actually run, not merely plausible",
			Evidence: []Evidence{{Kind: "output-excerpt", Detail: relevantExcerpt(out, "[PASS]")}, {Kind: "artifact", Detail: in["test_file"]}},
		}}, nil
	case failed:
		return []Finding{{Severity: "info", Status: StatusNotAssessable, Confidence: "needs-review",
			Title:    "PoC did not reproduce against the local anvil instance",
			Detail:   "forge test reported a failure for this PoC run; the exported test file may need adjustment (imports, constructor args, or deployment order)",
			Evidence: []Evidence{{Kind: "output-excerpt", Detail: relevantExcerpt(out, "[FAIL")}}}}, nil
	default:
		return []Finding{{Severity: "info", Status: StatusNotAssessable, Confidence: "needs-review",
			Title:    "forge test produced no PASS/FAIL signal",
			Detail:   "could not determine the PoC's outcome from the run's output",
			Evidence: []Evidence{{Kind: "output-excerpt", Detail: firstLine(out)}}}}, nil
	}
}

// relevantExcerpt returns a bounded excerpt of out starting at the first of
// the given markers found, or the first line when none is present — so the
// evidence shown to the operator is the actual error/result line rather than
// an unrelated banner line that happened to come first in forge's output.
func relevantExcerpt(out string, markers ...string) string {
	const maxLen = 600
	best := -1
	for _, m := range markers {
		if i := strings.Index(out, m); i >= 0 && (best == -1 || i < best) {
			best = i
		}
	}
	if best == -1 {
		return firstLine(out)
	}
	end := best + maxLen
	if end > len(out) {
		end = len(out)
	}
	return strings.TrimSpace(out[best:end])
}
