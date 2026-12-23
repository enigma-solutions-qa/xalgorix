package postex

import (
	"log/slog"
)

// redactionMarker is the single string every display/serialization path of a
// Secret resolves to. It carries no entropy from the wrapped plaintext.
const redactionMarker = "***REDACTED***"

// Secret wraps credential material (a password, key, token, hash, …) so that it
// cannot leak through a string conversion, a fmt verb, a JSON/text encode, or a
// structured log by accident.
//
// Every interface Go's formatting and serialization machinery consults is
// implemented to return redactionMarker — including GoString, without which the
// unexported field would be printed verbatim by the %#v verb. The plaintext is
// reachable ONLY through Reveal, the single explicit unseal point. Because the
// default of every other path is redaction, forgetting to redact yields a
// redacted value rather than a leak: the safe behaviour is the default.
//
// Secret is a value type; copying it copies the (sealed) plaintext. It is not
// itself safe for concurrent mutation, but it is immutable after construction.
type Secret struct {
	// v holds the plaintext. It is unexported and never serialized directly;
	// GoString ensures even %#v does not reach it.
	v string
}

// NewSecret seals plaintext material in a Secret.
func NewSecret(plaintext string) Secret { return Secret{v: plaintext} }

// Reveal returns the sealed plaintext. This is the ONE sanctioned unseal path;
// its callers should be auditable by grepping for ".Reveal(". In production the
// only intended callers are the store's encryption path and (in a later slice)
// the post-ex executor that authenticates a session.
func (s Secret) Reveal() string { return s.v }

// Empty reports whether the sealed material is the empty string.
func (s Secret) Empty() bool { return s.v == "" }

// String implements fmt.Stringer (covers %v and %s).
func (s Secret) String() string {
	if s.v == "" {
		return ""
	}
	return redactionMarker
}

// GoString implements fmt.GoStringer (covers %#v). Without this, %#v would print
// the unexported v field in the clear.
func (s Secret) GoString() string {
	if s.v == "" {
		return `postex.Secret("")`
	}
	return "postex.Secret(" + redactionMarker + ")"
}

// MarshalJSON implements json.Marshaler so encoding/json never emits the
// plaintext. An empty secret encodes as an empty JSON string.
func (s Secret) MarshalJSON() ([]byte, error) {
	if s.v == "" {
		return []byte(`""`), nil
	}
	return []byte(`"` + redactionMarker + `"`), nil
}

// UnmarshalJSON refuses to populate a Secret from JSON. The redaction marker is
// the only thing MarshalJSON ever emits, so any JSON input is either that marker
// (a no-op) or a value we must not treat as real material. Secrets enter the
// system through NewSecret / the store's decrypt path, never through a generic
// JSON decode of an envelope that redacted them on the way out.
func (s *Secret) UnmarshalJSON([]byte) error {
	s.v = ""
	return nil
}

// MarshalText implements encoding.TextMarshaler for text-aware encoders.
func (s Secret) MarshalText() ([]byte, error) {
	return []byte(s.String()), nil
}

// LogValue implements slog.LogValuer so structured logging redacts the secret.
func (s Secret) LogValue() slog.Value {
	return slog.StringValue(s.String())
}
