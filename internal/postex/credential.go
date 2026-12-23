package postex

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// CredentialKind classifies stored material so a consumer (and a future post-ex
// transport) knows how to use it.
type CredentialKind string

const (
	KindPassword       CredentialKind = "password"
	KindSSHPrivateKey  CredentialKind = "ssh_private_key"
	KindAPIToken       CredentialKind = "api_token"
	KindPasswordHash   CredentialKind = "password_hash"
	KindKerberosTicket CredentialKind = "kerberos_ticket"
	KindCookie         CredentialKind = "cookie"
	KindOther          CredentialKind = "other"
)

// validKinds is the closed set of accepted credential kinds.
var validKinds = map[CredentialKind]bool{
	KindPassword:       true,
	KindSSHPrivateKey:  true,
	KindAPIToken:       true,
	KindPasswordHash:   true,
	KindKerberosTicket: true,
	KindCookie:         true,
	KindOther:          true,
}

// Valid reports whether k is a recognized credential kind.
func (k CredentialKind) Valid() bool { return validKinds[k] }

// ErrInvalidCredential is returned by Put when a record fails validation.
var ErrInvalidCredential = errors.New("postex: invalid credential")

// Credential is one typed, scope-anchored credential record.
//
// The Secret field holds the sensitive material in sealed form; every display
// and serialization path redacts it (see Secret). Host is the scope anchor: the
// host/identifier the credential is valid for, consulted by the credential-scope
// gate so material captured on one host is not silently reused against another.
type Credential struct {
	ID        string         `json:"id"`
	Kind      CredentialKind `json:"kind"`
	Host      string         `json:"host"`
	Port      int            `json:"port,omitempty"`
	Username  string         `json:"username,omitempty"`
	Domain    string         `json:"domain,omitempty"`
	Secret    Secret         `json:"secret"`
	Source    string         `json:"source,omitempty"`
	Notes     string         `json:"notes,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
}

// validate checks the invariants the store enforces on Put. ID and CreatedAt are
// assigned by the store, so they are not required from the caller here.
func (c Credential) validate() error {
	if !c.Kind.Valid() {
		return fmt.Errorf("%w: unknown kind %q", ErrInvalidCredential, c.Kind)
	}
	if strings.TrimSpace(c.Host) == "" {
		return fmt.Errorf("%w: host is required (it is the scope anchor)", ErrInvalidCredential)
	}
	if c.Secret.Empty() {
		return fmt.Errorf("%w: secret is empty", ErrInvalidCredential)
	}
	if c.Port < 0 || c.Port > 65535 {
		return fmt.Errorf("%w: port %d out of range", ErrInvalidCredential, c.Port)
	}
	return nil
}

// summary renders a redacted one-line identity for logs and approval prompts:
// kind + user@host, never the secret.
func (c Credential) summary() string {
	who := c.Username
	if c.Domain != "" {
		who = c.Domain + "\\" + c.Username
	}
	host := c.Host
	if c.Port != 0 {
		host = fmt.Sprintf("%s:%d", c.Host, c.Port)
	}
	id := c.ID
	if id == "" {
		id = "(unsaved)"
	}
	if who == "" {
		return fmt.Sprintf("%s %s on %s", id, c.Kind, host)
	}
	return fmt.Sprintf("%s %s %s@%s", id, c.Kind, who, host)
}

// String implements fmt.Stringer with a redacted summary. Even though the Secret
// field redacts itself, implementing String here guarantees a tidy, secret-free
// rendering regardless of how fmt treats nested Stringer fields.
func (c Credential) String() string { return "postex.Credential{" + c.summary() + "}" }

// GoString implements fmt.GoStringer so %#v cannot reach into the Secret's
// unexported field.
func (c Credential) GoString() string { return c.String() }
