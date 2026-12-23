package postex

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func validCred() Credential {
	return Credential{
		Kind:     KindPassword,
		Host:     "10.0.0.5",
		Port:     22,
		Username: "root",
		Secret:   NewSecret(probe),
	}
}

func TestCredential_Validate(t *testing.T) {
	if err := validCred().validate(); err != nil {
		t.Fatalf("valid credential rejected: %v", err)
	}

	cases := map[string]func(*Credential){
		"bad kind":     func(c *Credential) { c.Kind = "nonsense" },
		"empty host":   func(c *Credential) { c.Host = "  " },
		"empty secret": func(c *Credential) { c.Secret = NewSecret("") },
		"bad port":     func(c *Credential) { c.Port = 70000 },
	}
	for name, mut := range cases {
		c := validCred()
		mut(&c)
		if err := c.validate(); !errors.Is(err, ErrInvalidCredential) {
			t.Errorf("%s: expected ErrInvalidCredential, got %v", name, err)
		}
	}
}

func TestCredentialKind_Valid(t *testing.T) {
	for _, k := range []CredentialKind{KindPassword, KindSSHPrivateKey, KindAPIToken, KindPasswordHash, KindKerberosTicket, KindCookie, KindOther} {
		if !k.Valid() {
			t.Errorf("%q should be valid", k)
		}
	}
	if CredentialKind("made-up").Valid() {
		t.Error("unknown kind should be invalid")
	}
}

// TestCredential_NoLeak ensures a whole Credential never renders the secret.
func TestCredential_NoLeak(t *testing.T) {
	c := validCred()
	c.ID = "abc123"

	assertNoLeak(t, "String", c.String())
	assertNoLeak(t, "%v", fmt.Sprintf("%v", c))
	assertNoLeak(t, "%s", fmt.Sprintf("%s", c))
	assertNoLeak(t, "%+v", fmt.Sprintf("%+v", c))
	assertNoLeak(t, "%#v", fmt.Sprintf("%#v", c))
	assertNoLeak(t, "%v(ptr)", fmt.Sprintf("%v", &c))
	assertNoLeak(t, "%#v(ptr)", fmt.Sprintf("%#v", &c))
	assertNoLeak(t, "%v(slice)", fmt.Sprintf("%v", []Credential{c}))

	j, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	assertNoLeak(t, "json", string(j))

	// Sanity: the summary should still identify the credential usefully.
	if !strings.Contains(c.String(), "root@10.0.0.5:22") {
		t.Fatalf("summary missing identity: %q", c.String())
	}
}
