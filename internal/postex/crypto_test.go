package postex

import (
	"bytes"
	"errors"
	"testing"
)

func TestSealOpen_RoundTrip(t *testing.T) {
	var key [keyLen]byte
	for i := range key {
		key[i] = byte(i)
	}
	pt := []byte("some secret records payload")
	nonce, ct, err := seal(key, pt)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if bytes.Contains(ct, pt) {
		t.Fatal("ciphertext contains the plaintext")
	}
	got, err := open(key, nonce, ct)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("round-trip mismatch: %q", got)
	}
}

func TestOpen_WrongKey(t *testing.T) {
	var k1, k2 [keyLen]byte
	k2[0] = 1
	nonce, ct, err := seal(k1, []byte("data"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if _, err := open(k2, nonce, ct); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong key should give ErrDecrypt, got %v", err)
	}
}

func TestOpen_Tampered(t *testing.T) {
	var key [keyLen]byte
	nonce, ct, err := seal(key, []byte("data"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	ct[0] ^= 0xff
	if _, err := open(key, nonce, ct); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("tampered ciphertext should give ErrDecrypt, got %v", err)
	}
}

func TestDeriveKey_Deterministic(t *testing.T) {
	salt := []byte("0123456789abcdef")
	p := argon2Params{Time: argon2Time, MemKiB: argon2MemKiB, Threads: argon2Threads}
	a := deriveKey("pw", salt, p)
	b := deriveKey("pw", salt, p)
	if a != b {
		t.Fatal("same inputs must derive the same key")
	}
	c := deriveKey("different", salt, p)
	if a == c {
		t.Fatal("different passphrase must derive a different key")
	}
}
