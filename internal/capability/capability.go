// Package capability is the typed tool-reach layer for specialist engagements.
//
// It replaces the free-form terminal_execute shell (where the model authored an
// arbitrary command string and the backend tried to make that string safe after
// the fact) with a bounded set of Capabilities. A Capability owns the exact argv,
// DECLARES its blast radius (Effect) and execution posture (Mode), declares its
// prerequisites, and normalizes raw tool output into structured Findings. The
// model only chooses WHICH capability and fills typed Inputs — it never writes a
// command.
//
// This package is deliberately dependency-light: it knows nothing about the
// agent, the terminal package, or scopeguard directly. The host wires in those
// through the Executor func and the EngagementCtx seams, so the whole contract
// and the policy gate are unit-testable in isolation. See register.go for how a
// profile's capabilities are surfaced as ordinary tools.Tool entries, and
// gate.go for the single effect×mode×policy decision shared by all 18
// disciplines (A–R).
//
// Design doc: Xalgorix/CAPABILITY_INTERFACE_DESIGN.md.
package capability

import (
	"fmt"
	"strings"
)

// Effect is a capability's blast radius against the target. It is DECLARED by
// the capability author, not inferred from a command string, so the policy gate
// is exact rather than a pattern-match over model output.
type Effect int

const (
	// ReadOnly observes the target without changing its state.
	ReadOnly Effect = iota
	// Mutating changes target state: writes, authentication attempts, uploads.
	Mutating
	// Intrusive carries exploitation or disruption potential: cracking, C2,
	// fuzzing, active exploitation.
	Intrusive
)

func (e Effect) String() string {
	switch e {
	case ReadOnly:
		return "read-only"
	case Mutating:
		return "mutating"
	case Intrusive:
		return "intrusive"
	default:
		return "unknown"
	}
}

// ParseEffect decodes the profiles.yaml token into an Effect.
func ParseEffect(s string) (Effect, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "read-only", "readonly", "ro":
		return ReadOnly, nil
	case "mutating", "mutate":
		return Mutating, nil
	case "intrusive":
		return Intrusive, nil
	default:
		return ReadOnly, fmt.Errorf("capability: unknown effect %q", s)
	}
}

// Mode is a capability's execution posture, matching the specialist profile's
// default_mode vocabulary (passive|active|attended|approval).
type Mode int

const (
	// Passive sends no traffic to a target (offline / artifact analysis).
	Passive Mode = iota
	// Active sends in-scope traffic but makes no state change beyond reads.
	Active
	// Attended requires a human operator present (hardware, physical, radio).
	Attended
	// Approval requires explicit per-run human approval before execution.
	Approval
)

func (m Mode) String() string {
	switch m {
	case Passive:
		return "passive"
	case Active:
		return "active"
	case Attended:
		return "attended"
	case Approval:
		return "approval"
	default:
		return "unknown"
	}
}

// ParseMode decodes the profiles.yaml token into a Mode.
func ParseMode(s string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "passive":
		return Passive, nil
	case "active":
		return Active, nil
	case "attended":
		return Attended, nil
	case "approval":
		return Approval, nil
	default:
		return Passive, fmt.Errorf("capability: unknown mode %q", s)
	}
}

// PrereqKind classifies what a capability needs before it can meaningfully run.
// An unmet prereq yields StatusNotAssessable — never a silent fake pass. This is
// the structural form of the profiles' repeated demand ("never claim a
// hardware-dependent test ran when it did not").
type PrereqKind string

const (
	PrereqHardware   PrereqKind = "hardware"   // radio adapter, CAN interface, …
	PrereqCredential PrereqKind = "credential" // cloud creds, API key, domain creds
	PrereqRuntime    PrereqKind = "runtime"    // a compiler/toolchain fetched at run (solc)
	PrereqDevice     PrereqKind = "device"     // a target device/phone/PLC
	PrereqTarget     PrereqKind = "target"     // a supplied artifact/target the run needs
)

// Prereq is one declared requirement. Check, when non-nil, is evaluated at run
// time against the engagement; a nil Check means the requirement is declared for
// the operator's awareness but not machine-verifiable here (the capability then
// relies on the tool itself to fail cleanly).
type Prereq struct {
	Kind   PrereqKind
	Detail string
	Check  func(ec EngagementCtx) (ok bool, reason string)
}

// Input is one typed parameter of a capability. Validate cleans/rejects the
// value; it never becomes free-form argv — the Adapter owns argv construction.
type Input struct {
	Name        string
	Description string
	Required    bool
	Validate    func(v string) (string, error)
}

// ExecResult is the raw output of running a capability's argv through the host
// Executor.
//
// The completion signals (Blocked/TimedOut/Canceled/CommandNotFound) let Run
// distinguish "the command ran and found nothing" from "the command never ran
// to completion". Only the former may normalize to StatusClean; the latter is
// reported StatusNotAssessable (or StatusRefused when the guard blocked it) so a
// skipped, blocked, timed-out or missing-tool run is never a clean security
// result. A plain non-zero ExitCode is NOT treated as incomplete on its own,
// because many read-only tools exit non-zero on "nothing found".
type ExecResult struct {
	Output   string
	Stderr   string
	ExitCode int
	Err      error

	Blocked         bool   // a guard refused the command before it ran
	BlockReason     string // why it was blocked (for the report)
	TimedOut        bool   // killed by the time budget (partial output only)
	Canceled        bool   // canceled by Stop/watchdog (partial output only)
	CommandNotFound bool   // the tool binary was absent (exit 127 / not found)
}

// Incomplete reports whether the command failed to run to completion, with a
// short reason for the report. Blocked is handled separately (it is a refusal,
// not an inconclusive assessment), so it is not flagged here.
func (r ExecResult) Incomplete() (bool, string) {
	switch {
	case r.TimedOut:
		return true, "command exceeded its time budget and was killed; output is partial"
	case r.Canceled:
		return true, "command was canceled before completion; output is partial"
	case r.CommandNotFound:
		return true, "the required tool is not installed in this environment"
	case r.Err != nil:
		return true, "execution error: " + r.Err.Error()
	}
	return false, ""
}

// Executor runs capability-owned argv through the host's guarded execution path.
// Production wires this to terminal.ExecuteCommandForContext (see
// exec_terminal.go); tests inject a fake. The argv is authored entirely by the
// capability's Adapter — the model never contributes to it.
type Executor func(contextID string, argv []string) (ExecResult, error)

// Status is the closed outcome vocabulary. It makes "ran / found / could not be
// assessed / refused / errored" distinguishable in the report, so a capability
// cannot masquerade a skipped test as a pass.
type Status string

const (
	StatusFound         Status = "found"          // ran; produced findings
	StatusClean         Status = "clean"          // ran; nothing of note
	StatusNotAssessable Status = "not_assessable" // a prereq/attendance was unmet
	StatusRefused       Status = "refused"        // policy gate denied it
	StatusError         Status = "error"          // tool ran and failed
)

// Evidence is a single piece of support for a finding.
type Evidence struct {
	Kind   string // "command" | "output-excerpt" | "artifact"
	Detail string
}

// Pivot is an OFFERED next capability a finding makes available — the advancing
// step the pivots addendum describes. It is data on the finding, never an
// action: nothing in this package runs a pivot. The agent/UI surfaces it as an
// offer on the finding card, and the operator (or the gate, on a later explicit
// call) decides. CapabilityID names the capability that could advance this
// finding; Reason says why it is relevant.
type Pivot struct {
	CapabilityID string `json:"capability_id"`
	Reason       string `json:"reason"`
}

// Finding is the normalized unit every capability emits — the same shape the
// reporting engine already consumes. Raw tool output is referenced via Artifacts,
// never inlined into the model's context.
type Finding struct {
	CapabilityID string     `json:"capability_id"`
	Target       string     `json:"target"`
	Severity     string     `json:"severity"` // info|low|medium|high|critical
	Title        string     `json:"title"`
	Detail       string     `json:"detail,omitempty"`
	Evidence     []Evidence `json:"evidence,omitempty"`
	Artifacts    []string   `json:"artifacts,omitempty"`
	Confidence   string     `json:"confidence,omitempty"` // tool-asserted|validated|needs-review
	Status       Status     `json:"status"`
	// Pivots are advancing capabilities this finding OFFERS (never auto-fires).
	Pivots       []Pivot    `json:"pivots,omitempty"`
}

// Capability is a typed, declarative wrapper around one tool invocation.
type Capability struct {
	// ID is "<discipline>.<capability>" (network.port_scan). It is keyed on the
	// discipline NAME, never the catalog letter: letters differ between the
	// install groups and the specialist catalogs and are not stable.
	ID       string
	ToolName string // model-facing tool name, e.g. "net_port_scan"
	// Discipline is the letter-free discipline this capability belongs to; it is
	// the prefix of ID and the key into engagement_policy.disciplines.
	Discipline  string
	Category    string // "B" — display/ordering label of the specialist profile only
	Title       string
	Description string
	Inputs      []Input
	// TargetInput names the Input that carries the host/url the gate scopes and
	// the policy classifies. Empty means the capability targets no live host
	// (e.g. an artifact analyzer).
	TargetInput string
	// DeviceInput names the Input that carries the address of a physical device
	// (e.g. a Bluetooth MAC) this capability connects to. Such a device has no
	// host to scope, so Run instead requires EngagementCtx.DeviceOwned to vouch
	// for that exact address. Empty means the capability contacts no one device.
	DeviceInput string
	Effect      Effect
	Mode        Mode
	Prereqs     []Prereq

	// Adapter builds the exact argv from validated inputs. No model string ever
	// reaches it. redirectTarget, when non-empty, has already replaced the
	// TargetInput value (lab substitution) before Adapter is called.
	Adapter func(in map[string]string) (argv []string, err error)
	// Normalize turns raw output into findings. It must set each finding's
	// Status to found/clean/error.
	Normalize func(raw ExecResult, in map[string]string) ([]Finding, error)
}

// validateInputs cleans the supplied args against the capability's Input specs,
// returning the cleaned copy or the first validation error.
func (c *Capability) validateInputs(args map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(c.Inputs))
	for _, in := range c.Inputs {
		raw, ok := args[in.Name]
		raw = strings.TrimSpace(raw)
		if !ok || raw == "" {
			if in.Required {
				return nil, fmt.Errorf("missing required input %q", in.Name)
			}
			continue
		}
		if in.Validate != nil {
			cleaned, err := in.Validate(raw)
			if err != nil {
				return nil, fmt.Errorf("input %q: %w", in.Name, err)
			}
			raw = cleaned
		}
		out[in.Name] = raw
	}
	return out, nil
}
