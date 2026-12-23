package postex

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
)

// Live SSH transport for post-exploitation command execution.
//
// SSHTransport implements SessionExecutor. It is never invoked directly: a
// Session built WithExecutor(transport) calls it only after every scope and
// approval gate has passed, and only then is the credential revealed. The
// transport holds the plaintext secret only for the duration of one Run call,
// never logs it, and the Session scrubs it from the returned output.
//
// Host-key verification is mandatory and explicit: NewSSHTransport requires a
// HostKeyPolicy, so there is no path to ssh.InsecureIgnoreHostKey by accident.
// A pentest against an unknown host can opt into InsecureAcceptAnyHostKey, which
// is loudly named and records the key it saw, but it is always a deliberate
// choice.

// Defaults for a Run when the caller does not override them.
const (
	defaultSSHDialTimeout = 15 * time.Second
	defaultSSHExecTimeout = 60 * time.Second
	defaultSSHMaxOutput   = 1 << 20 // 1 MiB per stream
	defaultSSHPort        = 22
)

// ErrUnsupportedCredential is returned when a credential kind cannot be used for
// SSH authentication.
var ErrUnsupportedCredential = errors.New("postex: credential kind not usable for ssh")

// HostKeyPolicy yields the ssh.HostKeyCallback the transport enforces.
type HostKeyPolicy interface {
	callback() ssh.HostKeyCallback
}

// pinnedHostKey accepts only a host key whose marshaled bytes match the pin.
type pinnedHostKey struct{ want []byte }

// PinnedHostKey verifies the server presents exactly key (trust-on-first-use or
// a key learned out of band). This is the secure policy.
func PinnedHostKey(key ssh.PublicKey) HostKeyPolicy {
	return pinnedHostKey{want: key.Marshal()}
}

func (p pinnedHostKey) callback() ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, presented ssh.PublicKey) error {
		if !bytes.Equal(presented.Marshal(), p.want) {
			return fmt.Errorf("postex: host key mismatch (got %s)", ssh.FingerprintSHA256(presented))
		}
		return nil
	}
}

// insecureAnyHostKey accepts any host key and records the last one seen.
type insecureAnyHostKey struct{ seen *ssh.PublicKey }

// InsecureAcceptAnyHostKey accepts whatever host key the server presents. It is
// deliberately verbose in name: use it only for an opportunistic pentest where
// the host key is genuinely unknown. The accepted key is captured in Seen so the
// caller can pin it for subsequent connections.
func InsecureAcceptAnyHostKey() *InsecureHostKeyRecorder {
	return &InsecureHostKeyRecorder{}
}

// InsecureHostKeyRecorder is the HostKeyPolicy returned by
// InsecureAcceptAnyHostKey; after a connection, Seen holds the host key.
type InsecureHostKeyRecorder struct{ Seen ssh.PublicKey }

func (r *InsecureHostKeyRecorder) callback() ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, presented ssh.PublicKey) error {
		r.Seen = presented
		return nil
	}
}

// SSHTransport is a live SSH SessionExecutor.
type SSHTransport struct {
	policy      HostKeyPolicy
	dialTimeout time.Duration
	execTimeout time.Duration
	maxOutput   int64
}

// SSHOption configures an SSHTransport.
type SSHOption func(*SSHTransport)

// WithDialTimeout sets the TCP+handshake dial timeout.
func WithDialTimeout(d time.Duration) SSHOption {
	return func(t *SSHTransport) { t.dialTimeout = d }
}

// WithExecTimeout caps how long a single command may run.
func WithExecTimeout(d time.Duration) SSHOption {
	return func(t *SSHTransport) { t.execTimeout = d }
}

// WithMaxOutput caps captured bytes per stream (stdout, stderr).
func WithMaxOutput(n int64) SSHOption {
	return func(t *SSHTransport) { t.maxOutput = n }
}

// NewSSHTransport builds a transport. A HostKeyPolicy is mandatory.
func NewSSHTransport(policy HostKeyPolicy, opts ...SSHOption) (*SSHTransport, error) {
	if policy == nil {
		return nil, errors.New("postex: NewSSHTransport requires a host-key policy")
	}
	t := &SSHTransport{
		policy:      policy,
		dialTimeout: defaultSSHDialTimeout,
		execTimeout: defaultSSHExecTimeout,
		maxOutput:   defaultSSHMaxOutput,
	}
	for _, o := range opts {
		o(t)
	}
	return t, nil
}

// authMethod builds the ssh.AuthMethod for a credential kind.
func authMethod(conn ConnSpec) (ssh.AuthMethod, error) {
	switch conn.Kind {
	case KindPassword:
		return ssh.Password(conn.Secret), nil
	case KindSSHPrivateKey:
		signer, err := ssh.ParsePrivateKey([]byte(conn.Secret))
		if err != nil {
			// Do not wrap: the error may embed key bytes in some versions.
			return nil, fmt.Errorf("%w: cannot parse private key", ErrUnsupportedCredential)
		}
		return ssh.PublicKeys(signer), nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedCredential, conn.Kind)
	}
}

// Run connects to conn and executes command, returning captured output. It
// honors ctx for both dial and execution, and the transport's exec timeout.
func (t *SSHTransport) Run(ctx context.Context, conn ConnSpec, command string) (CommandResult, error) {
	if err := ctx.Err(); err != nil {
		return CommandResult{}, err
	}
	auth, err := authMethod(conn)
	if err != nil {
		return CommandResult{}, err
	}
	port := conn.Port
	if port == 0 {
		port = defaultSSHPort
	}
	addr := net.JoinHostPort(conn.Host, strconv.Itoa(port))

	cfg := &ssh.ClientConfig{
		User:            conn.Username,
		Auth:            []ssh.AuthMethod{auth},
		HostKeyCallback: t.policy.callback(),
		Timeout:         t.dialTimeout,
	}

	// Dial with context so a cancel aborts the TCP connect.
	d := net.Dialer{Timeout: t.dialTimeout}
	tcp, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return CommandResult{}, fmt.Errorf("postex: dial %s: %w", addr, err)
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(tcp, addr, cfg)
	if err != nil {
		_ = tcp.Close()
		return CommandResult{}, fmt.Errorf("postex: ssh handshake %s: %w", addr, err)
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return CommandResult{}, fmt.Errorf("postex: ssh session: %w", err)
	}
	defer sess.Close()

	var stdout, stderr capBuffer
	stdout.max = t.maxOutput
	stderr.max = t.maxOutput
	sess.Stdout = &stdout
	sess.Stderr = &stderr

	// Bound execution by the exec timeout and the caller's context.
	runCtx, cancel := context.WithTimeout(ctx, t.execTimeout)
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- sess.Run(command) }()

	var runErr error
	select {
	case runErr = <-done:
	case <-runCtx.Done():
		// Best-effort interrupt, then tear down the connection.
		_ = sess.Signal(ssh.SIGKILL)
		_ = client.Close()
		<-done // let the goroutine observe the closed session and return
		return CommandResult{Stdout: stdout.String(), Stderr: stderr.String()}, runCtx.Err()
	}

	res := CommandResult{Stdout: stdout.String(), Stderr: stderr.String()}
	if runErr != nil {
		var exitErr *ssh.ExitError
		if errors.As(runErr, &exitErr) {
			// A non-zero exit is a normal result, not a transport failure.
			res.ExitCode = exitErr.ExitStatus()
			return res, nil
		}
		return res, fmt.Errorf("postex: command execution: %w", runErr)
	}
	return res, nil
}

// capBuffer is an io.Writer that keeps at most max bytes, discarding the rest.
// It never blocks the remote, so a flood of output cannot stall the session.
type capBuffer struct {
	buf bytes.Buffer
	max int64
}

func (c *capBuffer) Write(p []byte) (int, error) {
	if c.max <= 0 {
		return len(p), nil
	}
	remaining := c.max - int64(c.buf.Len())
	if remaining <= 0 {
		return len(p), nil // silently drop past the cap
	}
	if int64(len(p)) > remaining {
		c.buf.Write(p[:remaining])
		return len(p), nil
	}
	c.buf.Write(p)
	return len(p), nil
}

func (c *capBuffer) String() string { return c.buf.String() }
