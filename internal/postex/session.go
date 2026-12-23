package postex

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// ErrNotImplemented is returned by every Session action in this slice. The
// gating runs first; only the live execution is withheld. Its presence is the
// marker that no post-ex action can actually touch a host yet.
var ErrNotImplemented = errors.New("postex: live post-exploitation execution not implemented in this slice")

// Gate errors.
var (
	ErrOutOfScope      = errors.New("postex: host is out of engagement scope")
	ErrCredentialScope = errors.New("postex: credential is not scoped to this host")
	ErrApprovalDenied  = errors.New("postex: operator approval denied")
)

// Transport names how a Session reaches a compromised host. No transport is
// implemented in this slice.
type Transport string

const (
	TransportSSH   Transport = "ssh"
	TransportWinRM Transport = "winrm"
	TransportAgent Transport = "agent" // an implanted on-host agent
)

// ScopeChecker reports whether a host is inside the authorized engagement. The
// agent wires a real implementation backed by internal/scopeguard; the interface
// keeps this package unit-testable and free of that dependency.
type ScopeChecker interface {
	InScope(host string) bool
}

// ApprovalGate requests operator approval for an intrusive post-ex action. It
// returns nil to allow, or an error (ErrApprovalDenied or a context error) to
// refuse.
type ApprovalGate interface {
	Approve(ctx context.Context, req ActionRequest) error
}

// ActionRequest describes an intrusive action for the approval prompt. It names
// the action, host and credential ID and a redacted summary — never the secret.
type ActionRequest struct {
	Action       string // "run_command", "enum_database", …
	Host         string
	CredentialID string
	Summary      string
}

// ConnSpec is the fully-resolved connection detail handed to a SessionExecutor
// for a single action. Secret is the revealed credential material — it is held
// only for the duration of the call and must never be logged. Building a
// ConnSpec is the second sanctioned unseal point (after the store's encrypt
// path); it happens only after every gate in gate() has passed.
type ConnSpec struct {
	Host     string
	Port     int
	Username string
	Domain   string
	Kind     CredentialKind
	Secret   string
}

// CommandResult is the outcome of a remote command. Stdout/Stderr have already
// been scrubbed of the connecting secret by the Session before return.
type CommandResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// SessionExecutor performs the actual host operation for a gated action. It is
// injected (e.g. an *SSHTransport) so the Session itself carries no transport
// code and stays unit-testable. A nil executor means the action is not wired up
// and the Session returns ErrNotImplemented after running the gates.
type SessionExecutor interface {
	Run(ctx context.Context, conn ConnSpec, command string) (CommandResult, error)
}

// SessionOption configures a Session at construction.
type SessionOption func(*Session)

// WithExecutor wires a live executor (e.g. an *SSHTransport) so RunCommand
// actually executes. Without it, RunCommand runs the gates and returns
// ErrNotImplemented.
func WithExecutor(e SessionExecutor) SessionOption {
	return func(s *Session) { s.exec = e }
}

// Session is an authenticated handle to one compromised host. In this slice it
// is a non-executable handle: its action methods run the gates and then return
// ErrNotImplemented.
type Session struct {
	Host         string
	Port         int
	Transport    Transport
	CredentialID string

	store    *Store
	scope    ScopeChecker
	approval ApprovalGate
	exec     SessionExecutor
}

// NewSession builds a session handle bound to a store and the scope/approval
// gates. It validates that the named credential exists and is scoped to the
// session host; the session is not "opened" (nothing connects) in this slice.
func NewSession(store *Store, scope ScopeChecker, approval ApprovalGate, host string, port int, transport Transport, credentialID string, opts ...SessionOption) (*Session, error) {
	if store == nil || scope == nil || approval == nil {
		return nil, errors.New("postex: NewSession requires store, scope and approval")
	}
	if host == "" {
		return nil, errors.New("postex: session host is required")
	}
	cred, ok := store.Get(credentialID)
	if !ok {
		return nil, ErrNotFound
	}
	if cred.Host != host {
		return nil, fmt.Errorf("%w: credential %s is for %q, session targets %q",
			ErrCredentialScope, credentialID, cred.Host, host)
	}
	s := &Session{
		Host: host, Port: port, Transport: transport, CredentialID: credentialID,
		store: store, scope: scope, approval: approval,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s, nil
}

// gate runs, in order, the scope gate, the credential-scope gate and the
// approval gate for an intrusive action. It is the single choke point every
// post-ex action passes through. On success the action may proceed; in this
// slice the caller then returns ErrNotImplemented.
func (s *Session) gate(ctx context.Context, action string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// 1. Engagement scope.
	if !s.scope.InScope(s.Host) {
		return fmt.Errorf("%w: %s", ErrOutOfScope, s.Host)
	}
	// 2. Credential scope: the bound credential must still exist and still be
	// anchored to this host (it could have been deleted/edited since NewSession).
	cred, ok := s.store.Get(s.CredentialID)
	if !ok {
		return ErrNotFound
	}
	if cred.Host != s.Host {
		return fmt.Errorf("%w: credential %s is for %q, session targets %q",
			ErrCredentialScope, s.CredentialID, cred.Host, s.Host)
	}
	// 3. Operator approval — intrusive actions never run unattended. The request
	// carries only redacted identifiers.
	req := ActionRequest{
		Action:       action,
		Host:         s.Host,
		CredentialID: s.CredentialID,
		Summary:      fmt.Sprintf("%s via %s on %s using %s", action, s.Transport, s.Host, cred.summary()),
	}
	if err := s.approval.Approve(ctx, req); err != nil {
		return err
	}
	return nil
}

// RunCommand executes a command on the host. It runs the gates first; if a live
// executor is wired (WithExecutor) it connects with the bound credential and
// returns the command result with the connecting secret scrubbed from the
// output. With no executor it returns ErrNotImplemented after the gates.
func (s *Session) RunCommand(ctx context.Context, command string) (CommandResult, error) {
	if err := s.gate(ctx, "run_command"); err != nil {
		return CommandResult{}, err
	}
	if s.exec == nil {
		return CommandResult{}, ErrNotImplemented
	}
	cred, ok := s.store.Get(s.CredentialID)
	if !ok {
		return CommandResult{}, ErrNotFound
	}
	// Second sanctioned unseal point: reveal only after all gates passed, hold
	// the plaintext only for this call.
	secret := cred.Secret.Reveal()
	conn := ConnSpec{
		Host: s.Host, Port: s.Port, Username: cred.Username,
		Domain: cred.Domain, Kind: cred.Kind, Secret: secret,
	}
	res, err := s.exec.Run(ctx, conn, command)
	// Defense-in-depth: strip the connecting secret from any captured output so
	// a remote that echoes it (prompt, error, env dump) cannot leak it onward.
	res.Stdout = scrubSecret(res.Stdout, secret)
	res.Stderr = scrubSecret(res.Stderr, secret)
	if err != nil {
		return res, fmt.Errorf("postex: run_command on %s: %w", s.Host, err)
	}
	return res, nil
}

// scrubSecret replaces every occurrence of a non-empty secret in s with the
// redaction marker. Empty secret is a no-op.
func scrubSecret(s, secret string) string {
	if secret == "" || s == "" {
		return s
	}
	return strings.ReplaceAll(s, secret, redactionMarker)
}

// EnumDatabase will enumerate database schema/users through the session.
func (s *Session) EnumDatabase(ctx context.Context) (string, error) {
	if err := s.gate(ctx, "enum_database"); err != nil {
		return "", err
	}
	return "", ErrNotImplemented
}

// SearchSensitiveData will search the host filesystem for secrets/PII.
func (s *Session) SearchSensitiveData(ctx context.Context, query string) (string, error) {
	if err := s.gate(ctx, "search_sensitive_data"); err != nil {
		return "", err
	}
	return "", ErrNotImplemented
}

// HarvestCredentials will collect further credentials for pivoting, feeding them
// back into the store.
func (s *Session) HarvestCredentials(ctx context.Context) ([]Credential, error) {
	if err := s.gate(ctx, "harvest_credentials"); err != nil {
		return nil, err
	}
	return nil, ErrNotImplemented
}
