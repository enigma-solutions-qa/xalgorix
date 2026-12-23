package postex

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

// test gates
type allowScope struct{}

func (allowScope) InScope(string) bool { return true }

type denyScope struct{}

func (denyScope) InScope(string) bool { return false }

type recordingApproval struct {
	err  error
	last ActionRequest
	n    int
}

func (r *recordingApproval) Approve(_ context.Context, req ActionRequest) error {
	r.n++
	r.last = req
	return r.err
}

func seededStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), StoreFileName)
	st, err := OpenStore(path, testKey())
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	c := validCred()
	c.Host = "10.0.0.5"
	id, err := st.Put(context.Background(), c)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	return st, id
}

func TestNewSession_CredentialScopeMismatch(t *testing.T) {
	st, id := seededStore(t)
	_, err := NewSession(st, allowScope{}, &recordingApproval{}, "other-host", 22, TransportSSH, id)
	if !errors.Is(err, ErrCredentialScope) {
		t.Fatalf("expected ErrCredentialScope, got %v", err)
	}
}

func TestNewSession_UnknownCredential(t *testing.T) {
	st, _ := seededStore(t)
	_, err := NewSession(st, allowScope{}, &recordingApproval{}, "10.0.0.5", 22, TransportSSH, "missing")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestSession_GateOrder_ScopeFirst(t *testing.T) {
	st, id := seededStore(t)
	ap := &recordingApproval{}
	sess, err := NewSession(st, denyScope{}, ap, "10.0.0.5", 22, TransportSSH, id)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	_, err = sess.RunCommand(context.Background(), "id")
	if !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("out-of-scope host should be refused, got %v", err)
	}
	if ap.n != 0 {
		t.Fatal("approval must NOT be consulted when scope gate fails")
	}
}

func TestSession_ApprovalDeniedBlocks(t *testing.T) {
	st, id := seededStore(t)
	ap := &recordingApproval{err: ErrApprovalDenied}
	sess, _ := NewSession(st, allowScope{}, ap, "10.0.0.5", 22, TransportSSH, id)
	if _, err := sess.RunCommand(context.Background(), "id"); !errors.Is(err, ErrApprovalDenied) {
		t.Fatalf("denied approval should block, got %v", err)
	}
	// The approval request must carry a redacted summary, never the secret.
	assertNoLeak(t, "approval summary", ap.last.Summary)
	if ap.last.Action != "run_command" || ap.last.Host != "10.0.0.5" {
		t.Fatalf("approval request malformed: %+v", ap.last)
	}
}

func TestSession_GatesPassThenNotImplemented(t *testing.T) {
	st, id := seededStore(t)
	ap := &recordingApproval{}
	sess, _ := NewSession(st, allowScope{}, ap, "10.0.0.5", 22, TransportSSH, id)

	actions := []func() error{
		func() error { _, e := sess.RunCommand(context.Background(), "id"); return e },
		func() error { _, e := sess.EnumDatabase(context.Background()); return e },
		func() error { _, e := sess.SearchSensitiveData(context.Background(), "q"); return e },
		func() error { _, e := sess.HarvestCredentials(context.Background()); return e },
	}
	for i, act := range actions {
		if err := act(); !errors.Is(err, ErrNotImplemented) {
			t.Fatalf("action %d: expected ErrNotImplemented after gates pass, got %v", i, err)
		}
	}
	if ap.n != len(actions) {
		t.Fatalf("approval consulted %d times, want %d", ap.n, len(actions))
	}
}

func TestSession_CredentialRevokedAfterOpen(t *testing.T) {
	st, id := seededStore(t)
	ap := &recordingApproval{}
	sess, _ := NewSession(st, allowScope{}, ap, "10.0.0.5", 22, TransportSSH, id)
	// Operator deletes the credential after the handle was built.
	if err := st.Delete(context.Background(), id); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := sess.RunCommand(context.Background(), "id"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked credential should fail the gate, got %v", err)
	}
	if ap.n != 0 {
		t.Fatal("approval must not run once the credential is gone")
	}
}

func TestSession_ContextCancelled(t *testing.T) {
	st, id := seededStore(t)
	ap := &recordingApproval{}
	sess, _ := NewSession(st, allowScope{}, ap, "10.0.0.5", 22, TransportSSH, id)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := sess.RunCommand(ctx, "id"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context should abort before gates, got %v", err)
	}
	if ap.n != 0 {
		t.Fatal("approval must not run on a cancelled context")
	}
}
