package agent

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/postex"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
	"github.com/xalgord/xalgorix/v4/internal/tools"
)

// fakePostExExec is a mocked SessionExecutor so these tests need no live host.
type fakePostExExec struct {
	stdout, stderr string
	exit           int
	ran            bool
	lastCommand    string
}

func (f *fakePostExExec) Run(_ context.Context, _ postex.ConnSpec, command string) (postex.CommandResult, error) {
	f.ran = true
	f.lastCommand = command
	return postex.CommandResult{Stdout: f.stdout, Stderr: f.stderr, ExitCode: f.exit}, nil
}

func postexTestStore(t *testing.T, host, secret string) (*postex.Store, string) {
	t.Helper()
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	st, err := postex.OpenStore(filepath.Join(t.TempDir(), postex.StoreFileName), key)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	id, err := st.Put(context.Background(), postex.Credential{
		Kind: postex.KindPassword, Host: host, Username: "root", Secret: postex.NewSecret(secret),
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	return st, id
}

func postexAgent(targets []string, intensity string) *Agent {
	return &Agent{targets: targets, localGuard: scopeguard.Config{}, scanIntensity: intensity}
}

// stubResolver makes the scope veto's IsLocalOrListener DNS lookup hermetic:
// every name resolves to a public IP (not a local interface), so an in-scope
// hostname is admitted deterministically offline.
func stubResolver(t *testing.T) {
	t.Helper()
	prev := scopeguard.SetLookupHost(func(string) ([]string, error) {
		return []string{"93.184.216.34"}, nil
	})
	t.Cleanup(func() { scopeguard.SetLookupHost(prev) })
}

func TestPostexHostInScope(t *testing.T) {
	stubResolver(t)
	a := postexAgent([]string{"example.com"}, activityModeActive)
	cases := []struct {
		host string
		want bool
	}{
		{"example.com", true},
		{"api.example.com", true}, // same registrable org
		{"example.com:443", true}, // port stripped
		{"evil.com", false},       // other organization
		{"127.0.0.1", false},      // not a target (and loopback veto)
		{"10.0.0.5", false},       // not a configured target → out of scope
		{"", false},
	}
	for _, c := range cases {
		if got := a.postexHostInScope(c.host); got != c.want {
			t.Errorf("postexHostInScope(%q) = %v, want %v", c.host, got, c.want)
		}
	}

	// Fail-closed: no configured targets → nothing is in scope.
	empty := postexAgent(nil, activityModeActive)
	if empty.postexHostInScope("example.com") {
		t.Error("with no targets, nothing should be in scope")
	}
}

func TestPostexIntrusiveBlocked(t *testing.T) {
	if postexAgent(nil, activityModeActive).postexIntrusiveBlocked() {
		t.Error("active scan should permit intrusive post-ex")
	}
	if !postexAgent(nil, activityModePassive).postexIntrusiveBlocked() {
		t.Error("passive scan must block intrusive post-ex")
	}
	// passive recon + report-only selection also blocks.
	a := postexAgent(nil, activityModeActive)
	a.reconMode = activityModePassive
	a.discoveryMode = true
	if !a.postexIntrusiveBlocked() {
		t.Error("passive recon discovery must block intrusive post-ex")
	}
}

func TestAgentApprovalGate(t *testing.T) {
	active := agentApprovalGate{postexAgent(nil, activityModeActive)}
	if err := active.Approve(context.Background(), postex.ActionRequest{Action: "run_command", Host: "h"}); err != nil {
		t.Fatalf("active scan should approve: %v", err)
	}
	passive := agentApprovalGate{postexAgent(nil, activityModePassive)}
	err := passive.Approve(context.Background(), postex.ActionRequest{Action: "run_command", Host: "h"})
	if err == nil {
		t.Fatal("passive scan must deny approval")
	}
}

func TestRunPostExCommand_HappyPath(t *testing.T) {
	stubResolver(t)
	a := postexAgent([]string{"example.com"}, activityModeActive)
	store, id := postexTestStore(t, "example.com", "pw")
	exec := &fakePostExExec{stdout: "hello world", exit: 0}

	res, err := a.runPostExCommand(store, agentScopeChecker{a}, agentApprovalGate{a}, exec,
		map[string]string{"host": "example.com", "credential_id": id, "command": "whoami"})
	if err != nil {
		t.Fatalf("runPostExCommand: %v", err)
	}
	if !res.Success || res.Output != "hello world" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if !exec.ran || exec.lastCommand != "whoami" {
		t.Fatalf("executor not invoked correctly: ran=%v cmd=%q", exec.ran, exec.lastCommand)
	}
}

func TestRunPostExCommand_OutOfScopeNeverExecutes(t *testing.T) {
	a := postexAgent([]string{"example.com"}, activityModeActive)
	store, id := postexTestStore(t, "evil.com", "pw") // credential anchored off-target
	exec := &fakePostExExec{stdout: "should not run"}

	res, _ := a.runPostExCommand(store, agentScopeChecker{a}, agentApprovalGate{a}, exec,
		map[string]string{"host": "evil.com", "credential_id": id, "command": "id"})
	if res.Success {
		t.Fatal("out-of-scope host must not succeed")
	}
	if !strings.Contains(res.Error, "scope") {
		t.Fatalf("expected a scope error, got %q", res.Error)
	}
	if exec.ran {
		t.Fatal("executor must NOT run for an out-of-scope host")
	}
}

func TestRunPostExCommand_PassiveNeverExecutes(t *testing.T) {
	stubResolver(t)
	a := postexAgent([]string{"example.com"}, activityModePassive)
	store, id := postexTestStore(t, "example.com", "pw")
	exec := &fakePostExExec{stdout: "should not run"}

	res, _ := a.runPostExCommand(store, agentScopeChecker{a}, agentApprovalGate{a}, exec,
		map[string]string{"host": "example.com", "credential_id": id, "command": "id"})
	if res.Success {
		t.Fatal("passive scan must not succeed")
	}
	if exec.ran {
		t.Fatal("executor must NOT run in a passive scan")
	}
}

func TestRunPostExCommand_SecretScrubbed(t *testing.T) {
	stubResolver(t)
	const secret = "do-not-leak-this"
	a := postexAgent([]string{"example.com"}, activityModeActive)
	store, id := postexTestStore(t, "example.com", secret)
	exec := &fakePostExExec{stdout: "the password is " + secret, stderr: "also " + secret}

	res, err := a.runPostExCommand(store, agentScopeChecker{a}, agentApprovalGate{a}, exec,
		map[string]string{"host": "example.com", "credential_id": id, "command": "env"})
	if err != nil {
		t.Fatalf("runPostExCommand: %v", err)
	}
	if strings.Contains(res.Output, secret) {
		t.Fatalf("secret leaked into tool output: %q", res.Output)
	}
}

func TestRunPostExCommand_MissingArgs(t *testing.T) {
	a := postexAgent([]string{"example.com"}, activityModeActive)
	store, id := postexTestStore(t, "example.com", "pw")
	exec := &fakePostExExec{}
	res, _ := a.runPostExCommand(store, agentScopeChecker{a}, agentApprovalGate{a}, exec,
		map[string]string{"host": "example.com", "credential_id": id, "command": "  "})
	if res.Success || !strings.Contains(res.Error, "required") {
		t.Fatalf("expected a required-args error, got %+v", res)
	}
	if exec.ran {
		t.Fatal("executor must not run with missing args")
	}
}

func TestRegisterPostExTools_OffByDefault(t *testing.T) {
	t.Setenv("XALGORIX_POSTEX_ENABLE", "")
	a := &Agent{}
	reg := tools.NewRegistry()
	a.registerPostExTools(reg)
	if _, ok := reg.Get(postexRunCommandTool); ok {
		t.Fatal("post-ex tool must not be registered when the feature is off")
	}
}

func TestRegisterPostExTools_EnabledButNoPassphrase(t *testing.T) {
	t.Setenv("XALGORIX_POSTEX_ENABLE", "1")
	t.Setenv("XALGORIX_CREDSTORE_PASSPHRASE", "")
	a := &Agent{}
	reg := tools.NewRegistry()
	a.registerPostExTools(reg)
	if _, ok := reg.Get(postexRunCommandTool); ok {
		t.Fatal("post-ex tool must not register without a store passphrase (fail-closed)")
	}
}
