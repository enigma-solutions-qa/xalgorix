package postex

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// execHandler produces canned output for a received command.
type execHandler func(command string) (stdout, stderr string, exit int)

// testServerAuth configures what the in-process server accepts.
type testServerAuth struct {
	user       string
	password   string        // password auth, if non-empty
	authorized ssh.PublicKey // public-key auth, if non-nil
}

// newTestSSHServer starts an in-process SSH server on a loopback port. It
// returns the host:port, the server's host public key (for pinning), and a stop
// func. No real network or external process is involved.
func newTestSSHServer(t *testing.T, auth testServerAuth, handle execHandler) (host string, port int, hostPub ssh.PublicKey, stop func()) {
	t.Helper()

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("host key: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}

	cfg := &ssh.ServerConfig{}
	if auth.password != "" {
		cfg.PasswordCallback = func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == auth.user && string(pass) == auth.password {
				return nil, nil
			}
			return nil, errors.New("denied")
		}
	}
	if auth.authorized != nil {
		cfg.PublicKeyCallback = func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() == auth.user && string(key.Marshal()) == string(auth.authorized.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("denied")
		}
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ta := ln.Addr().(*net.TCPAddr)

	go func() {
		for {
			nConn, err := ln.Accept()
			if err != nil {
				return // listener closed
			}
			go serveConn(nConn, cfg, handle)
		}
	}()

	return "127.0.0.1", ta.Port, hostSigner.PublicKey(), func() { _ = ln.Close() }
}

func serveConn(nConn net.Conn, cfg *ssh.ServerConfig, handle execHandler) {
	conn, chans, reqs, err := ssh.NewServerConn(nConn, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "only sessions")
			continue
		}
		ch, requests, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
			for req := range requests {
				if req.Type != "exec" {
					_ = req.Reply(false, nil)
					continue
				}
				var payload struct{ Command string }
				_ = ssh.Unmarshal(req.Payload, &payload)
				_ = req.Reply(true, nil)
				so, se, code := handle(payload.Command)
				_, _ = io.WriteString(ch, so)
				_, _ = io.WriteString(ch.Stderr(), se)
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(code)}))
				_ = ch.Close()
			}
		}()
	}
}

// liveSession builds a store+session wired with an SSH executor against the
// given server, using the supplied credential.
func liveSession(t *testing.T, host string, port int, cred Credential, policy HostKeyPolicy) *Session {
	t.Helper()
	path := t.TempDir() + "/" + StoreFileName
	st, err := OpenStore(path, testKey())
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	cred.Host = host
	id, err := st.Put(context.Background(), cred)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	tr, err := NewSSHTransport(policy, WithExecTimeout(2*time.Second), WithDialTimeout(2*time.Second))
	if err != nil {
		t.Fatalf("NewSSHTransport: %v", err)
	}
	sess, err := NewSession(st, allowScope{}, &recordingApproval{}, host, port, TransportSSH, id, WithExecutor(tr))
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	return sess
}

func TestSSH_PasswordAuthAndExec(t *testing.T) {
	host, port, hostPub, stop := newTestSSHServer(t,
		testServerAuth{user: "root", password: "s3cret-pw"},
		func(cmd string) (string, string, int) { return "ran: " + cmd + "\n", "", 0 })
	defer stop()

	cred := Credential{Kind: KindPassword, Username: "root", Secret: NewSecret("s3cret-pw")}
	sess := liveSession(t, host, port, cred, PinnedHostKey(hostPub))

	res, err := sess.RunCommand(context.Background(), "whoami")
	if err != nil {
		t.Fatalf("RunCommand: %v", err)
	}
	if res.Stdout != "ran: whoami\n" {
		t.Fatalf("stdout = %q", res.Stdout)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit = %d", res.ExitCode)
	}
}

func TestSSH_PublicKeyAuth(t *testing.T) {
	_, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("client key: %v", err)
	}
	clientSigner, err := ssh.NewSignerFromKey(clientPriv)
	if err != nil {
		t.Fatalf("client signer: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(clientPriv, "")
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	pemBytes := pem.EncodeToMemory(block)

	host, port, hostPub, stop := newTestSSHServer(t,
		testServerAuth{user: "deploy", authorized: clientSigner.PublicKey()},
		func(cmd string) (string, string, int) { return "ok", "", 0 })
	defer stop()

	cred := Credential{Kind: KindSSHPrivateKey, Username: "deploy", Secret: NewSecret(string(pemBytes))}
	sess := liveSession(t, host, port, cred, PinnedHostKey(hostPub))

	res, err := sess.RunCommand(context.Background(), "uptime")
	if err != nil {
		t.Fatalf("RunCommand: %v", err)
	}
	if res.Stdout != "ok" {
		t.Fatalf("stdout = %q", res.Stdout)
	}
}

func TestSSH_HostKeyPinMismatchRejected(t *testing.T) {
	host, port, _, stop := newTestSSHServer(t,
		testServerAuth{user: "root", password: "pw"},
		func(string) (string, string, int) { return "", "", 0 })
	defer stop()

	// Pin a DIFFERENT host key than the server actually has.
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	otherSigner, _ := ssh.NewSignerFromKey(otherPriv)

	cred := Credential{Kind: KindPassword, Username: "root", Secret: NewSecret("pw")}
	sess := liveSession(t, host, port, cred, PinnedHostKey(otherSigner.PublicKey()))

	_, err := sess.RunCommand(context.Background(), "id")
	if err == nil {
		t.Fatal("mismatched host key must be rejected")
	}
	if !strings.Contains(err.Error(), "host key mismatch") {
		t.Fatalf("expected host key mismatch, got %v", err)
	}
}

func TestSSH_InsecurePolicyRecordsKey(t *testing.T) {
	host, port, hostPub, stop := newTestSSHServer(t,
		testServerAuth{user: "root", password: "pw"},
		func(string) (string, string, int) { return "hi", "", 0 })
	defer stop()

	rec := InsecureAcceptAnyHostKey()
	cred := Credential{Kind: KindPassword, Username: "root", Secret: NewSecret("pw")}
	sess := liveSession(t, host, port, cred, rec)

	if _, err := sess.RunCommand(context.Background(), "id"); err != nil {
		t.Fatalf("RunCommand: %v", err)
	}
	if rec.Seen == nil || string(rec.Seen.Marshal()) != string(hostPub.Marshal()) {
		t.Fatal("insecure policy should record the host key it accepted")
	}
}

// TestSSH_SecretScrubbedFromOutput proves a remote echoing the password back
// cannot leak it through the returned CommandResult.
func TestSSH_SecretScrubbedFromOutput(t *testing.T) {
	const pw = "leak-me-if-you-can"
	host, port, hostPub, stop := newTestSSHServer(t,
		testServerAuth{user: "root", password: pw},
		// Malicious/misconfigured host echoes the password in both streams.
		func(string) (string, string, int) { return "stdout has " + pw, "stderr has " + pw, 0 })
	defer stop()

	cred := Credential{Kind: KindPassword, Username: "root", Secret: NewSecret(pw)}
	sess := liveSession(t, host, port, cred, PinnedHostKey(hostPub))

	res, err := sess.RunCommand(context.Background(), "env")
	if err != nil {
		t.Fatalf("RunCommand: %v", err)
	}
	if strings.Contains(res.Stdout, pw) || strings.Contains(res.Stderr, pw) {
		t.Fatalf("secret leaked in output: out=%q err=%q", res.Stdout, res.Stderr)
	}
	if !strings.Contains(res.Stdout, redactionMarker) {
		t.Fatalf("expected redaction marker in scrubbed output, got %q", res.Stdout)
	}
}

func TestSSH_NonZeroExit(t *testing.T) {
	host, port, hostPub, stop := newTestSSHServer(t,
		testServerAuth{user: "root", password: "pw"},
		func(string) (string, string, int) { return "", "boom", 7 })
	defer stop()

	cred := Credential{Kind: KindPassword, Username: "root", Secret: NewSecret("pw")}
	sess := liveSession(t, host, port, cred, PinnedHostKey(hostPub))

	res, err := sess.RunCommand(context.Background(), "false")
	if err != nil {
		t.Fatalf("non-zero exit should not be a transport error: %v", err)
	}
	if res.ExitCode != 7 {
		t.Fatalf("exit = %d, want 7", res.ExitCode)
	}
	if res.Stderr != "boom" {
		t.Fatalf("stderr = %q", res.Stderr)
	}
}

func TestSSH_ExecTimeout(t *testing.T) {
	host, port, hostPub, stop := newTestSSHServer(t,
		testServerAuth{user: "root", password: "pw"},
		func(string) (string, string, int) { time.Sleep(3 * time.Second); return "late", "", 0 })
	defer stop()

	tr, err := NewSSHTransport(PinnedHostKey(hostPub), WithExecTimeout(250*time.Millisecond), WithDialTimeout(2*time.Second))
	if err != nil {
		t.Fatalf("NewSSHTransport: %v", err)
	}
	path := t.TempDir() + "/" + StoreFileName
	st, _ := OpenStore(path, testKey())
	cred := Credential{Kind: KindPassword, Host: host, Username: "root", Secret: NewSecret("pw")}
	id, _ := st.Put(context.Background(), cred)
	sess, _ := NewSession(st, allowScope{}, &recordingApproval{}, host, port, TransportSSH, id, WithExecutor(tr))

	start := time.Now()
	_, err = sess.RunCommand(context.Background(), "sleep 3")
	if err == nil {
		t.Fatal("expected a timeout error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("timeout did not fire promptly: %v", time.Since(start))
	}
}

func TestSSH_UnsupportedCredentialKind(t *testing.T) {
	tr, _ := NewSSHTransport(InsecureAcceptAnyHostKey())
	_, err := tr.Run(context.Background(), ConnSpec{Host: "h", Port: 22, Kind: KindAPIToken, Secret: "x"}, "id")
	if !errors.Is(err, ErrUnsupportedCredential) {
		t.Fatalf("expected ErrUnsupportedCredential, got %v", err)
	}
}

func TestNewSSHTransport_RequiresPolicy(t *testing.T) {
	if _, err := NewSSHTransport(nil); err == nil {
		t.Fatal("nil host-key policy must be rejected")
	}
}

// compile-time: SSHTransport implements SessionExecutor.
var _ SessionExecutor = (*SSHTransport)(nil)
