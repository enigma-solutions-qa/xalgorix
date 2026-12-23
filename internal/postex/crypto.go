package postex

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
)

// envelopeVersion is the on-disk format version for the encrypted store file.
const envelopeVersion = 1

// KDF identifiers recorded in the envelope.
const (
	kdfRaw      = "raw"
	kdfArgon2id = "argon2id"
)

// Argon2id parameters. These are deliberately modest so tests and a CLI stay
// responsive while still being well above Argon2id's recommended minimums.
const (
	argon2Time    = 1
	argon2MemKiB  = 64 * 1024 // 64 MiB
	argon2Threads = 4
	argon2SaltLen = 16
	keyLen        = 32 // AES-256
)

// ErrDecrypt indicates the store file could not be authenticated/decrypted:
// wrong key or passphrase, truncation, or tampering. The store never returns
// partially-decrypted data — a failed GCM tag is a hard error.
var ErrDecrypt = errors.New("postex: decryption failed (wrong key/passphrase or corrupt store)")

// argon2Params is the subset of KDF parameters stored in the envelope so a
// passphrase-mode file round-trips without out-of-band configuration.
type argon2Params struct {
	Time    uint32 `json:"time"`
	MemKiB  uint32 `json:"memory_kib"`
	Threads uint8  `json:"threads"`
}

// envelope is the only structure ever written to disk. Salt and KDF params are
// not secret; Ciphertext is the AES-256-GCM sealing of the records payload and
// is self-authenticating via its GCM tag.
type envelope struct {
	Version    int           `json:"version"`
	KDF        string        `json:"kdf"`
	Salt       []byte        `json:"salt,omitempty"`
	Argon2     *argon2Params `json:"argon2,omitempty"`
	Nonce      []byte        `json:"nonce"`
	Ciphertext []byte        `json:"ciphertext"`
}

// deriveKey runs Argon2id over the passphrase and salt, returning a 32-byte key.
func deriveKey(passphrase string, salt []byte, p argon2Params) [keyLen]byte {
	k := argon2.IDKey([]byte(passphrase), salt, p.Time, p.MemKiB, p.Threads, keyLen)
	var out [keyLen]byte
	copy(out[:], k)
	return out
}

// seal encrypts plaintext under key with AES-256-GCM and a fresh random nonce,
// returning the nonce and ciphertext (ciphertext includes the GCM tag).
func seal(key [keyLen]byte, plaintext []byte) (nonce, ciphertext []byte, err error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, nil, fmt.Errorf("postex: aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, fmt.Errorf("postex: gcm: %w", err)
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, fmt.Errorf("postex: nonce: %w", err)
	}
	ciphertext = gcm.Seal(nil, nonce, plaintext, nil)
	return nonce, ciphertext, nil
}

// open decrypts ciphertext produced by seal. A failed authentication returns
// ErrDecrypt with no plaintext.
func open(key [keyLen]byte, nonce, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("postex: aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("postex: gcm: %w", err)
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, ErrDecrypt
	}
	pt, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// encodeEnvelope marshals an envelope to its on-disk JSON bytes.
func encodeEnvelope(e envelope) ([]byte, error) {
	return json.MarshalIndent(e, "", "  ")
}

// decodeEnvelope parses on-disk JSON bytes into an envelope and validates its
// version.
func decodeEnvelope(data []byte) (envelope, error) {
	var e envelope
	if err := json.Unmarshal(data, &e); err != nil {
		return envelope{}, fmt.Errorf("postex: decode store envelope: %w", err)
	}
	if e.Version != envelopeVersion {
		return envelope{}, fmt.Errorf("postex: unsupported store version %d", e.Version)
	}
	return e, nil
}
