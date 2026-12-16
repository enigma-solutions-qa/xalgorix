package capability

import (
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/specialist"
)

// TestProfileBCapabilitiesResolve checks that every capability the catalog
// declares for Category B is actually implemented, with a matching effect/mode,
// so profiles.yaml and the Go implementations cannot silently drift.
func TestProfileBCapabilitiesResolve(t *testing.T) {
	cat, err := specialist.Builtin()
	if err != nil {
		t.Fatalf("builtin catalog: %v", err)
	}
	b, ok := cat.Lookup("B")
	if !ok {
		t.Fatal("profile B not found")
	}
	if len(b.Capabilities) != 9 {
		t.Fatalf("profile B has %d capabilities, want 9", len(b.Capabilities))
	}
	for _, ref := range b.Capabilities {
		c, ok := ByID(ref.ID)
		if !ok {
			t.Errorf("%s: no implementation", ref.ID)
			continue
		}
		if _, ok := ByToolName(ref.Tool); !ok {
			t.Errorf("%s: tool name %q not registered", ref.ID, ref.Tool)
		}
		if c.ToolName != ref.Tool {
			t.Errorf("%s: tool name drift: impl %q vs catalog %q", ref.ID, c.ToolName, ref.Tool)
		}
		wantEffect, err := ParseEffect(ref.Effect)
		if err != nil {
			t.Errorf("%s: bad effect %q: %v", ref.ID, ref.Effect, err)
		} else if c.Effect != wantEffect {
			t.Errorf("%s: effect drift: impl %v vs catalog %v", ref.ID, c.Effect, wantEffect)
		}
		wantMode, err := ParseMode(ref.Mode)
		if err != nil {
			t.Errorf("%s: bad mode %q: %v", ref.ID, ref.Mode, err)
		} else if c.Mode != wantMode {
			t.Errorf("%s: mode drift: impl %v vs catalog %v", ref.ID, c.Mode, wantMode)
		}
	}
}

// TestCatalogEngagementPolicyRedirects checks the live-vs-lab policy parsed from
// profiles.yaml redirects a mutating action off the live Demo Store mount.
func TestCatalogEngagementPolicyRedirects(t *testing.T) {
	cat, err := specialist.Builtin()
	if err != nil {
		t.Fatalf("builtin catalog: %v", err)
	}
	pol := NewEngagementPolicy(cat.EngagementPolicy.ReadOnlyHosts, cat.EngagementPolicy.LabSubstitutes)
	if !pol.IsReadOnlyOnly("host.docker.internal:3010") {
		t.Fatal("Demo Store mount not marked read-only-only")
	}
	sub, ok := pol.Substitute("host.docker.internal:3010")
	if !ok || sub != "host.docker.internal:3100" {
		t.Fatalf("substitute = %q (%v), want host.docker.internal:3100", sub, ok)
	}
	// A lab host must NOT be frozen read-only just because it shares the host.
	if pol.IsReadOnlyOnly("host.docker.internal:3100") {
		t.Fatal("juice-shop lab port wrongly marked read-only-only")
	}
}
