package postex

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

const probe = "hunter2-SUPER-SECRET-pw"

// assertNoLeak fails if rendered contains the plaintext probe anywhere.
func assertNoLeak(t *testing.T, label, rendered string) {
	t.Helper()
	if strings.Contains(rendered, probe) {
		t.Fatalf("%s leaked the plaintext secret: %q", label, rendered)
	}
}

func TestSecret_Reveal(t *testing.T) {
	s := NewSecret(probe)
	if s.Reveal() != probe {
		t.Fatalf("Reveal = %q, want %q", s.Reveal(), probe)
	}
	if NewSecret("").Reveal() != "" {
		t.Fatal("empty secret should reveal empty")
	}
	if !NewSecret("").Empty() {
		t.Fatal("empty secret should report Empty()")
	}
	if NewSecret(probe).Empty() {
		t.Fatal("non-empty secret must not report Empty()")
	}
}

// TestSecret_NoLeakThroughFormatting is the core redaction guarantee: no fmt
// verb, String call, or JSON/text encode may reveal the plaintext.
func TestSecret_NoLeakThroughFormatting(t *testing.T) {
	s := NewSecret(probe)

	assertNoLeak(t, "String()", s.String())
	assertNoLeak(t, "%v", fmt.Sprintf("%v", s))
	assertNoLeak(t, "%s", fmt.Sprintf("%s", s))
	assertNoLeak(t, "%+v", fmt.Sprintf("%+v", s))
	assertNoLeak(t, "%#v", fmt.Sprintf("%#v", s))
	assertNoLeak(t, "%q", fmt.Sprintf("%q", s))
	// Pointer and slice/map wrappers that fmt walks recursively.
	assertNoLeak(t, "%v(&s)", fmt.Sprintf("%v", &s))
	assertNoLeak(t, "%#v(&s)", fmt.Sprintf("%#v", &s))
	assertNoLeak(t, "%v([]Secret)", fmt.Sprintf("%v", []Secret{s}))
	assertNoLeak(t, "%#v([]Secret)", fmt.Sprintf("%#v", []Secret{s}))
	assertNoLeak(t, "%v(map)", fmt.Sprintf("%v", map[string]Secret{"k": s}))

	j, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	assertNoLeak(t, "json.Marshal", string(j))

	txt, err := s.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText: %v", err)
	}
	assertNoLeak(t, "MarshalText", string(txt))

	// slog with the value both directly and as an attr.
	var buf bytes.Buffer
	lg := slog.New(slog.NewJSONHandler(&buf, nil))
	lg.Info("test", "cred", s)
	lg.Info("test2", slog.Any("cred", s))
	assertNoLeak(t, "slog", buf.String())

	// The redaction marker must actually be present (not just absent-of-probe
	// because the field was dropped).
	if !strings.Contains(s.String(), redactionMarker) {
		t.Fatalf("String() should contain the redaction marker, got %q", s.String())
	}
}

// TestSecret_UnmarshalNeverPopulates proves a generic JSON decode cannot smuggle
// material into a Secret.
func TestSecret_UnmarshalNeverPopulates(t *testing.T) {
	var s Secret
	if err := json.Unmarshal([]byte(`"`+probe+`"`), &s); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if s.Reveal() != "" {
		t.Fatalf("UnmarshalJSON must not populate the secret, got %q", s.Reveal())
	}
}
