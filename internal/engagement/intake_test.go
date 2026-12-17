package engagement

import (
	"reflect"
	"testing"
)

func TestParseIntakeExtracts(t *testing.T) {
	in := ParseIntake("Do a passive web and network scan of https://shop.example.com and 10.0.0.5")
	if in.Mode != "passive" {
		t.Errorf("mode = %q, want passive", in.Mode)
	}
	if !reflect.DeepEqual(in.Disciplines, []string{"A", "B"}) {
		t.Errorf("disciplines = %v, want [A B]", in.Disciplines)
	}
	wantTargets := []string{"https://shop.example.com", "10.0.0.5"}
	if !reflect.DeepEqual(in.Targets, wantTargets) {
		t.Errorf("targets = %v, want %v", in.Targets, wantTargets)
	}
	if !in.Recognized {
		t.Error("should be recognized")
	}
}

func TestParseIntakeMultiWordDisciplines(t *testing.T) {
	in := ParseIntake("Run a red team adversary emulation with some social engineering and prompt injection against the LLM")
	// S (red team / adversary emulation), M (social engineering), O (prompt injection / llm)
	want := []string{"M", "O", "S"}
	if !reflect.DeepEqual(in.Disciplines, want) {
		t.Errorf("disciplines = %v, want %v", in.Disciplines, want)
	}
}

func TestParseIntakeNoFalseTargetsOrModeEscalation(t *testing.T) {
	// "scan" is not a target; no mode word -> mode stays empty (never escalated).
	in := ParseIntake("please scan the web app")
	if len(in.Targets) != 0 {
		t.Errorf("targets = %v, want none (no host in text)", in.Targets)
	}
	if in.Mode != "" {
		t.Errorf("mode = %q, want empty (text states none)", in.Mode)
	}
	if !reflect.DeepEqual(in.Disciplines, []string{"A"}) {
		t.Errorf("disciplines = %v, want [A]", in.Disciplines)
	}
}

func TestParseIntakeUnrecognized(t *testing.T) {
	in := ParseIntake("hello there, how are you")
	if in.Recognized {
		t.Error("nonsense request must not be recognized")
	}
	if len(in.Disciplines) != 0 || len(in.Targets) != 0 {
		t.Errorf("expected nothing extracted, got %+v", in)
	}
}

func TestIntakeDraftIsUnauthorized(t *testing.T) {
	in := ParseIntake("passive web scan of https://host.example.com")
	e := in.Draft("Example engagement")
	if e.Status != StatusDraft {
		t.Errorf("status = %q, want draft", e.Status)
	}
	if e.Authorized() {
		t.Fatal("an intake draft must NOT be authorized")
	}
	// Activation must still be refused until the operator authorizes.
	if err := e.Activate(); err != ErrNotAuthorized {
		t.Errorf("activate = %v, want ErrNotAuthorized", err)
	}
}

func TestTemplateApplyIsUnauthorizedDraft(t *testing.T) {
	tpl, ok := Builtin("web-passive")
	if !ok {
		t.Fatal("web-passive builtin missing")
	}
	e := tpl.Apply("Acme web", []string{"https://acme.example.com"})
	if e.Status != StatusDraft || e.Mode != "passive" || len(e.Disciplines) != 1 || e.Disciplines[0] != "A" {
		t.Fatalf("template applied wrong: %+v", e)
	}
	if e.Authorized() {
		t.Fatal("a template-built engagement must NOT be authorized")
	}
}

func TestBuiltinLookup(t *testing.T) {
	if _, ok := Builtin("WEB-PASSIVE"); !ok {
		t.Error("builtin lookup should be case-insensitive")
	}
	if _, ok := Builtin("nope"); ok {
		t.Error("unknown template must not resolve")
	}
	if len(BuiltinNames()) != 2 {
		t.Errorf("builtin names = %v, want 2", BuiltinNames())
	}
}
