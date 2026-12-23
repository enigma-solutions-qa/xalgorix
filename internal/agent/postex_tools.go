package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/postex"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// Post-exploitation agent tool wiring.
//
// This file connects the internal/postex credential store + session gates to the
// running agent: it adapts the agent's own scope and intrusive-action policy to
// postex's ScopeChecker / ApprovalGate interfaces (so post-ex uses the SAME
// engagement-scope and passive/active rules as every other gated tool), and it
// registers postex_run_command as a gated agent tool — but only when the
// operator has explicitly opted in.
//
// Everything here is fail-closed:
//   - the feature is OFF unless XALGORIX_POSTEX_ENABLE is truthy;
//   - the store is unavailable unless XALGORIX_CREDSTORE_PASSPHRASE is set;
//   - the SSH transport refuses unknown host keys unless the operator explicitly
//     accepts them (XALGORIX_POSTEX_SSH_INSECURE_HOSTKEY);
//   - the scope adapter denies any host it cannot affirmatively place inside the
//     engagement, and never the operator's own machine / dashboard listener;
//   - the approval adapter denies every intrusive post-ex action in a passive or
//     recon/report-only scan.

const postexRunCommandTool = "postex_run_command"

// postexTruthy parses a boolean-ish env value (same spellings config uses).
func postexTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// ── scope adapter ─────────────────────────────────────────────────────────

// agentScopeChecker adapts the agent's scope logic to postex.ScopeChecker.
type agentScopeChecker struct{ a *Agent }

func (c agentScopeChecker) InScope(host string) bool { return c.a.postexHostInScope(host) }

// postexHostInScope reports whether host may be a post-exploitation target. It
// reuses the agent's existing scope primitives and is deliberately conservative
// (fail-closed): the operator's own machine/listener is never in scope, an
// engagement with no configured targets places nothing in scope, and a host is
// only in scope when it matches a target or is the same registrable
// organization as one.
func (a *Agent) postexHostInScope(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
		host = h
	}
	if len(a.targets) == 0 {
		return false // no engagement defined → nothing is in scope
	}
	// Positive-match only: a host is admitted ONLY when it matches a configured
	// target, is the same site, or shares a target's registrable domain. An IP
	// or any host we cannot tie to a target is out of scope (fail-closed) — an
	// operator who means to post-ex an internal host adds it as a target.
	matched := false
	hostReg := registrableDomain(host)
	for _, t := range a.targets {
		th, _ := targetHostPort(t)
		if th == "" {
			continue
		}
		if th == host || sameSiteHost(th, host) {
			matched = true
			break
		}
		if hostReg != "" && registrableDomain(th) == hostReg {
			matched = true
			break
		}
	}
	if !matched {
		return false
	}
	// Veto, evaluated only for a host that already matched the engagement so an
	// out-of-scope host never triggers DNS: never the operator's own machine,
	// loopback, or the dashboard listener, even if a target resolves there. This
	// is what keeps post-ex off 127.0.0.1:9137. IsLocalOrListener honors the
	// operator's AllowLocalTargets opt-in and intentionally permits RFC1918.
	return !scopeguard.IsLocalOrListener(a.localGuard, host)
}

// ── approval adapter ──────────────────────────────────────────────────────

// agentApprovalGate adapts the agent's intrusive-action policy to
// postex.ApprovalGate. A credentialed post-ex action is intrusive, so it is
// refused in any passive or recon/report-only scan — the same rule
// shouldBlockForActivityPolicy applies to active tools.
type agentApprovalGate struct{ a *Agent }

func (g agentApprovalGate) Approve(ctx context.Context, req postex.ActionRequest) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if g.a.postexIntrusiveBlocked() {
		return fmt.Errorf("%w: a passive / recon-only scan does not permit intrusive post-exploitation (%s on %s)",
			postex.ErrApprovalDenied, req.Action, req.Host)
	}
	return nil
}

// postexIntrusiveBlocked mirrors the passive-mode predicate in
// shouldBlockForActivityPolicy: intrusive actions are blocked in a passive scan
// and in a passive recon / report-only selection.
func (a *Agent) postexIntrusiveBlocked() bool {
	if normalizeActivityMode(a.scanIntensity) == activityModePassive {
		return true
	}
	if normalizeActivityMode(a.reconMode) == activityModePassive &&
		(a.discoveryMode || isReconReportOnlyPhaseSelection(a.allowedPhases)) {
		return true
	}
	return false
}

// ── store / transport construction ────────────────────────────────────────

// postexStore opens the encrypted credential store for this install. The
// passphrase comes from XALGORIX_CREDSTORE_PASSPHRASE; without it the store is
// unavailable (fail-closed) rather than silently unencrypted.
func (a *Agent) postexStore() (*postex.Store, error) {
	pass := os.Getenv("XALGORIX_CREDSTORE_PASSPHRASE")
	if strings.TrimSpace(pass) == "" {
		return nil, errors.New("XALGORIX_CREDSTORE_PASSPHRASE is not set")
	}
	dataDir := ""
	if a.cfg != nil {
		dataDir = a.cfg.DataDir
	}
	if dataDir == "" {
		return nil, errors.New("no data dir configured for the credential store")
	}
	return postex.OpenStoreWithPassphrase(filepath.Join(dataDir, postex.StoreFileName), pass)
}

// postexTransport builds the live SSH executor. Host-key verification is
// mandatory; until pinned host keys are configurable, the operator must
// explicitly accept unknown keys with XALGORIX_POSTEX_SSH_INSECURE_HOSTKEY.
func (a *Agent) postexTransport() (postex.SessionExecutor, error) {
	if !postexTruthy(os.Getenv("XALGORIX_POSTEX_SSH_INSECURE_HOSTKEY")) {
		return nil, errors.New("set XALGORIX_POSTEX_SSH_INSECURE_HOSTKEY=1 to accept unknown SSH host keys " +
			"(host-key pinning is not yet configurable)")
	}
	return postex.NewSSHTransport(postex.InsecureAcceptAnyHostKey())
}

// ── registration ──────────────────────────────────────────────────────────

// registerPostExTools registers the gated post-exploitation tools, but only
// when the operator has opted in and the store + transport are both available.
// When any precondition is missing it logs why and registers nothing, so the
// capability is never silently present.
func (a *Agent) registerPostExTools(reg *tools.Registry) {
	if !postexTruthy(os.Getenv("XALGORIX_POSTEX_ENABLE")) {
		return // feature off by default
	}
	store, err := a.postexStore()
	if err != nil {
		log.Printf("[postex] run_command not registered: %v", err)
		return
	}
	transport, err := a.postexTransport()
	if err != nil {
		log.Printf("[postex] run_command not registered: %v", err)
		return
	}
	scope := agentScopeChecker{a}
	approval := agentApprovalGate{a}
	reg.Register(&tools.Tool{
		Name: postexRunCommandTool,
		Description: "Run a command on a host you have already compromised during THIS engagement, over an " +
			"authenticated SSH session, using a credential from the scoped credential store. Intrusive and " +
			"gated: the host must be in engagement scope (never the operator's machine) and the scan must be " +
			"active. The credential secret is never shown and is scrubbed from the output.",
		Parameters: []tools.Parameter{
			{Name: "host", Description: "Compromised host to run on (in engagement scope).", Required: true},
			{Name: "credential_id", Description: "ID of a stored credential whose host matches.", Required: true},
			{Name: "command", Description: "Command to execute on the host.", Required: true},
			{Name: "port", Description: "SSH port (default 22).", Required: false},
		},
		Execute: func(args map[string]string) (tools.Result, error) {
			return a.runPostExCommand(store, scope, approval, transport, args)
		},
	})
	log.Printf("[postex] run_command registered (live SSH; host-key verification: insecure-accept-any)")
}

// runPostExCommand is the executor core, factored out of the tool closure so it
// is unit-testable with a mocked SessionExecutor and no env/SSH. It builds a
// gated session and runs the command; all gating happens inside the session.
func (a *Agent) runPostExCommand(store *postex.Store, scope postex.ScopeChecker, approval postex.ApprovalGate, exec postex.SessionExecutor, args map[string]string) (tools.Result, error) {
	host := strings.TrimSpace(args["host"])
	credID := strings.TrimSpace(args["credential_id"])
	command := args["command"]
	port := 0
	if p := strings.TrimSpace(args["port"]); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			port = n
		}
	}
	if host == "" || credID == "" || strings.TrimSpace(command) == "" {
		return tools.Result{Success: false, Error: "host, credential_id and command are required"}, nil
	}

	// Surface credentials written by another process (e.g. the dashboard) before
	// we look one up.
	_ = store.Reload()

	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	sess, err := postex.NewSession(store, scope, approval, host, port, postex.TransportSSH, credID, postex.WithExecutor(exec))
	if err != nil {
		// Gate/validation errors carry only redacted identifiers (never the secret).
		return tools.Result{Success: false, Error: err.Error()}, nil
	}
	res, err := sess.RunCommand(ctx, command)
	if err != nil {
		return tools.Result{Success: false, Error: err.Error(), Output: res.Stdout}, nil
	}
	out := res.Stdout
	if res.Stderr != "" {
		out += "\n[stderr]\n" + res.Stderr
	}
	return tools.Result{
		Success:  res.ExitCode == 0,
		Output:   out,
		Metadata: map[string]any{"exit_code": res.ExitCode, "host": host},
	}, nil
}
