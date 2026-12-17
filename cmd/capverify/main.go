// Command capverify is a read-only verification harness for the typed capability
// layer (internal/capability). It fires ONE named capability through the real
// policy gate -> adapter -> executor -> normalize path, with a direct os/exec
// executor, and reports the closed-vocabulary Status plus the gate Decision.
//
// It exists so the lab verification pass can exercise the SAME gate the live
// agent uses (Decide + Run) without the heavy agent runtime, and without ever
// touching the live dashboard. The model never contributes argv here either:
// the capability's own Adapter builds it from typed inputs.
//
// Approval posture mirrors the operator flag the container harness uses:
// XALGORIX_APPROVE_INTRUSIVE=1 sets HumanPresent + ApprovalGranted (attended).
// Unset, an intrusive capability is gated to not_assessable with the guard's
// reason and NO tool runs — so no evidence file is written for a blocked call.
//
// Scope is lab-only: InScope admits 127.0.0.1 / localhost / host.docker.internal
// / ::1 and refuses everything else, so an active capability aimed off-lab is
// refused by the same gate.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/capability"
)

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func labHost(target string) bool {
	switch capability.HostOf(target) {
	case "127.0.0.1", "localhost", "host.docker.internal", "::1", "[::1]":
		return true
	}
	return false
}

func main() {
	capName := flag.String("cap", "", "capability tool-name (e.g. doc_pdf_metadata) or id (document.pdf_metadata)")
	evidence := flag.String("evidence", "", "write evidence JSON to this path (only when a tool actually executed)")
	label := flag.String("label", "", "evidence label (defaults to the tool name)")
	timeoutS := flag.Int("timeout", 180, "executor timeout, seconds")
	hardware := flag.String("hardware", "", "comma-separated hardware kinds to report present (e.g. ics-interface) for device-gated caps; lab loopback sims only")
	var ins multiFlag
	flag.Var(&ins, "in", "typed input key=value (repeatable), e.g. -in file=/data/x.pdf")
	flag.Parse()

	c, ok := capability.ByToolName(*capName)
	if !ok {
		c, ok = capability.ByID(*capName)
	}
	if !ok {
		fmt.Fprintf(os.Stderr, "capverify: unknown capability %q\n", *capName)
		os.Exit(2)
	}

	args := map[string]string{}
	for _, kv := range ins {
		if p := strings.SplitN(kv, "=", 2); len(p) == 2 {
			args[p[0]] = p[1]
		}
	}

	approve := os.Getenv("XALGORIX_APPROVE_INTRUSIVE") == "1"

	hwSet := map[string]bool{}
	for _, h := range strings.Split(*hardware, ",") {
		if h = strings.TrimSpace(h); h != "" {
			hwSet[h] = true
		}
	}

	var ranArgv []string
	var ranRC int
	execr := func(_ string, argv []string) (capability.ExecResult, error) {
		ranArgv = argv
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*timeoutS)*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		var out, errb bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &errb
		runErr := cmd.Run()
		rc := 0
		if ee, isExit := runErr.(*exec.ExitError); isExit {
			rc = ee.ExitCode()
		} else if runErr != nil {
			// binary not found / timeout / spawn failure: a real executor error.
			ranRC = -1
			return capability.ExecResult{Output: out.String(), Stderr: errb.String(), ExitCode: -1, Err: runErr}, runErr
		}
		ranRC = rc
		// A nonzero tool exit (e.g. semgrep exit 1 == findings) is NOT an executor
		// error — hand the raw output to Normalize to classify.
		return capability.ExecResult{Output: out.String(), Stderr: errb.String(), ExitCode: rc}, nil
	}

	ec := capability.EngagementCtx{
		ContextID:    "capverify",
		HumanPresent: approve,
		InScope:      labHost,
		ApprovalGranted: func(_, target string) bool {
			return approve && labHost(target)
		},
		HardwarePresent:   func(k string) bool { return hwSet[k] }, // -hardware flag; lab loopback sims only
		DeviceOwned: func(_, addr string) bool { // same variable the bluetooth wrapper uses
			return approve && addr != "" && strings.EqualFold(addr, os.Getenv("BT_TARGET_MAC"))
		},
		CredentialPresent: func(string) bool { return false }, // no cloud/AD creds supplied
	}

	rr := capability.Run(c, args, ec, execr)

	report := map[string]any{
		"capability":   c.ID,
		"tool_name":    c.ToolName,
		"discipline":   c.Discipline,
		"category":     c.Category,
		"effect":       c.Effect.String(),
		"mode":         c.Mode.String(),
		"approved":     approve,
		"status":       string(rr.Status),
		"gate_action":  gateName(rr.Decision.Action),
		"gate_reason":  rr.Decision.Reason,
		"gate_target":  rr.Decision.Target,
		"executed":     ranArgv != nil,
		"argv":         ranArgv,
		"rc":           ranRC,
		"finding_count": len(rr.Findings),
		"findings":     rr.Findings,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(report)

	// Evidence is written ONLY when the capability actually executed a tool.
	// A gate-blocked call (not_assessable / refused) ran nothing, so it leaves no
	// evidence file — the honest "skipped is never passed" shape.
	if *evidence != "" && ranArgv != nil {
		lbl := *label
		if lbl == "" {
			lbl = c.ToolName
		}
		ev := map[string]any{
			"label":       lbl,
			"capability":  c.ID,
			"tool_name":   c.ToolName,
			"argv":        ranArgv,
			"rc":          ranRC,
			"status":      string(rr.Status),
			"gate_action": gateName(rr.Decision.Action),
			"effect":      c.Effect.String(),
			"mode":        c.Mode.String(),
			"approved":    approve,
			"recorded_at": time.Now().UTC().Format(time.RFC3339),
			"findings":    rr.Findings,
		}
		b, _ := json.MarshalIndent(ev, "", "  ")
		if werr := os.WriteFile(*evidence, b, 0o644); werr != nil {
			fmt.Fprintf(os.Stderr, "capverify: could not write evidence %s: %v\n", *evidence, werr)
		}
	}

	// Exit code conveys the outcome class for shell callers:
	//   0 found/clean (ran), 10 not_assessable, 11 refused, 12 error.
	switch rr.Status {
	case capability.StatusFound, capability.StatusClean:
		os.Exit(0)
	case capability.StatusNotAssessable:
		os.Exit(10)
	case capability.StatusRefused:
		os.Exit(11)
	default:
		os.Exit(12)
	}
}

func gateName(a capability.GateAction) string {
	switch a {
	case capability.ActAllow:
		return "allow"
	case capability.ActRedirect:
		return "redirect"
	case capability.ActRequireApproval:
		return "require_approval"
	case capability.ActRefuse:
		return "refuse"
	case capability.ActNotAssessable:
		return "not_assessable"
	default:
		return "unknown"
	}
}
