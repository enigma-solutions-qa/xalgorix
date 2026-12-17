package engagement

import (
	"testing"
	"time"
)

func authd() *Authorization {
	return &Authorization{AuthorizedBy: "operator@example.com", Attestation: "RoE-2026-017", GrantedAt: time.Now()}
}

func TestAuthorizedRequiresBothScopeAndAuth(t *testing.T) {
	cases := []struct {
		name string
		e    *Engagement
		want bool
	}{
		{"scope + auth", &Engagement{Scope: Scope{Targets: []string{"host"}}, Authorization: authd()}, true},
		{"scope, no auth", &Engagement{Scope: Scope{Targets: []string{"host"}}}, false},
		{"auth, no scope", &Engagement{Authorization: authd()}, false},
		{"auth missing attestation", &Engagement{Scope: Scope{Targets: []string{"host"}}, Authorization: &Authorization{AuthorizedBy: "x"}}, false},
		{"empty-string target is not scope", &Engagement{Scope: Scope{Targets: []string{"  "}}, Authorization: authd()}, false},
	}
	for _, tc := range cases {
		if got := tc.e.Authorized(); got != tc.want {
			t.Errorf("%s: Authorized()=%v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestActivateGate(t *testing.T) {
	// No scope -> ErrNoScope, stays draft.
	e := &Engagement{Name: "x", Status: StatusDraft, Authorization: authd()}
	if err := e.Activate(); err != ErrNoScope {
		t.Fatalf("activate without scope = %v, want ErrNoScope", err)
	}
	if e.Status != StatusDraft {
		t.Error("engagement must stay draft when activation is refused")
	}
	// Scope but no auth -> ErrNotAuthorized.
	e2 := &Engagement{Name: "y", Status: StatusDraft, Scope: Scope{Targets: []string{"host"}}}
	if err := e2.Activate(); err != ErrNotAuthorized {
		t.Fatalf("activate without auth = %v, want ErrNotAuthorized", err)
	}
	if e2.Status != StatusDraft {
		t.Error("unauthorized engagement must stay draft")
	}
	// Both present -> Active.
	e3 := &Engagement{Name: "z", Status: StatusDraft, Scope: Scope{Targets: []string{"host"}}, Authorization: authd()}
	if err := e3.Activate(); err != nil {
		t.Fatalf("activate authorized = %v, want nil", err)
	}
	if e3.Status != StatusActive {
		t.Errorf("status = %q, want active", e3.Status)
	}
}

func TestAddScanDedup(t *testing.T) {
	e := &Engagement{Name: "e"}
	e.AddScan("s1")
	e.AddScan("s1") // dup
	e.AddScan("  ")  // ignored
	e.AddScan("s2")
	if len(e.ScanIDs) != 2 {
		t.Fatalf("scan ids = %v, want [s1 s2]", e.ScanIDs)
	}
}

func TestStoreCreateGetListRoundTrip(t *testing.T) {
	s := NewStore(t.TempDir())
	e := &Engagement{Name: "Acme external", Scope: Scope{Targets: []string{"https://host.docker.internal:3100"}}, Disciplines: []string{"A", "B"}}
	if err := s.Create(e); err != nil {
		t.Fatalf("create: %v", err)
	}
	if e.ID == "" || e.Status != StatusDraft || e.CreatedAt.IsZero() {
		t.Fatalf("create did not populate id/status/timestamps: %+v", e)
	}
	got, err := s.Get(e.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.Name != "Acme external" || len(got.Disciplines) != 2 || got.Scope.Targets[0] != "https://host.docker.internal:3100" {
		t.Fatalf("round-trip lost data: %+v", got)
	}
	// Second engagement, then list newest-first.
	time.Sleep(2 * time.Millisecond)
	e2 := &Engagement{Name: "Beta internal", Scope: Scope{Targets: []string{"10.0.0.1"}}}
	if err := s.Create(e2); err != nil {
		t.Fatalf("create 2: %v", err)
	}
	list, err := s.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("list len = %d, want 2", len(list))
	}
	if list[0].Name != "Beta internal" {
		t.Errorf("list should be newest-first, got %q first", list[0].Name)
	}
}

func TestCreateRequiresName(t *testing.T) {
	s := NewStore(t.TempDir())
	if err := s.Create(&Engagement{Name: "   "}); err == nil {
		t.Fatal("create with blank name should error")
	}
}

func TestListMissingDirIsEmpty(t *testing.T) {
	s := NewStore(t.TempDir()) // engagements/ subdir not created yet
	list, err := s.List()
	if err != nil {
		t.Fatalf("list on missing dir should not error: %v", err)
	}
	if len(list) != 0 {
		t.Fatalf("want empty list, got %d", len(list))
	}
}
