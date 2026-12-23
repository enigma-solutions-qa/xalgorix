package postex

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func testKey() [keyLen]byte {
	var k [keyLen]byte
	for i := range k {
		k[i] = byte(i * 7)
	}
	return k
}

func TestStore_RoundTripWithKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), StoreFileName)
	st, err := OpenStore(path, testKey())
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	id, err := st.Put(context.Background(), validCred())
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if id == "" {
		t.Fatal("Put returned empty id")
	}

	// Reopen from disk with the same key and confirm the secret survives.
	st2, err := OpenStore(path, testKey())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got, ok := st2.Get(id)
	if !ok {
		t.Fatal("credential missing after reopen")
	}
	if got.Secret.Reveal() != probe {
		t.Fatalf("secret did not survive round-trip: %q", got.Secret.Reveal())
	}
	if got.Username != "root" || got.Host != "10.0.0.5" {
		t.Fatalf("fields corrupted: %+v", got)
	}
	if rv, ok := st2.Reveal(id); !ok || rv != probe {
		t.Fatalf("Reveal mismatch: %q ok=%v", rv, ok)
	}
}

func TestStore_PassphraseRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), StoreFileName)
	st, err := OpenStoreWithPassphrase(path, "correct horse battery staple")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	id, err := st.Put(context.Background(), validCred())
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	st2, err := OpenStoreWithPassphrase(path, "correct horse battery staple")
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if rv, ok := st2.Reveal(id); !ok || rv != probe {
		t.Fatalf("passphrase round-trip failed: %q ok=%v", rv, ok)
	}
}

func TestStore_WrongPassphrase(t *testing.T) {
	path := filepath.Join(t.TempDir(), StoreFileName)
	st, err := OpenStoreWithPassphrase(path, "right")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := st.Put(context.Background(), validCred()); err != nil {
		t.Fatalf("Put: %v", err)
	}
	_, err = OpenStoreWithPassphrase(path, "wrong")
	if !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong passphrase should give ErrDecrypt, got %v", err)
	}
}

// TestStore_NoPlaintextOnDisk is the at-rest guarantee: the probe must not
// appear anywhere in the encrypted file.
func TestStore_NoPlaintextOnDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), StoreFileName)
	st, _ := OpenStore(path, testKey())
	c := validCred()
	c.Notes = "captured from " + probe // secret echoed into another field too
	c.Secret = NewSecret(probe)
	if _, err := st.Put(context.Background(), c); err != nil {
		t.Fatalf("Put: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file: %v", err)
	}
	if bytes.Contains(data, []byte(probe)) {
		t.Fatalf("plaintext secret found on disk in %s", path)
	}
	if bytes.Contains(data, []byte("root")) {
		t.Fatal("plaintext username found on disk (payload not encrypted)")
	}
}

func TestStore_FilePerms0600(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions not meaningful on Windows")
	}
	path := filepath.Join(t.TempDir(), StoreFileName)
	st, _ := OpenStore(path, testKey())
	if _, err := st.Put(context.Background(), validCred()); err != nil {
		t.Fatalf("Put: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("store file mode = %o, want 600", perm)
	}
}

func TestStore_TamperDetected(t *testing.T) {
	path := filepath.Join(t.TempDir(), StoreFileName)
	st, _ := OpenStore(path, testKey())
	if _, err := st.Put(context.Background(), validCred()); err != nil {
		t.Fatalf("Put: %v", err)
	}
	data, _ := os.ReadFile(path)
	// Flip a byte inside the base64 ciphertext region (end of file is safe).
	data[len(data)-5] ^= 0x01
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	_, err := OpenStore(path, testKey())
	if err == nil {
		t.Fatal("tampered store should not open cleanly")
	}
}

func TestStore_DeleteAndList(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), StoreFileName)
	st, _ := OpenStore(path, testKey())

	a := validCred()
	a.Host = "host-a"
	b := validCred()
	b.Host = "host-b"
	idA, _ := st.Put(ctx, a)
	idB, _ := st.Put(ctx, b)

	if st.Len() != 2 {
		t.Fatalf("Len = %d, want 2", st.Len())
	}
	if got := st.ListForHost("host-a"); len(got) != 1 || got[0].ID != idA {
		t.Fatalf("ListForHost(host-a) = %+v", got)
	}
	if got := st.List(); len(got) != 2 {
		t.Fatalf("List len = %d", len(got))
	}

	if err := st.Delete(ctx, idB); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, ok := st.Get(idB); ok {
		t.Fatal("deleted credential still present")
	}
	if err := st.Delete(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleting absent id should give ErrNotFound, got %v", err)
	}

	// Deletion persisted across reopen.
	st2, _ := OpenStore(path, testKey())
	if st2.Len() != 1 {
		t.Fatalf("after reopen Len = %d, want 1", st2.Len())
	}
	if _, ok := st2.Get(idA); !ok {
		t.Fatal("surviving credential lost across reopen")
	}
}

func TestStore_PutValidates(t *testing.T) {
	path := filepath.Join(t.TempDir(), StoreFileName)
	st, _ := OpenStore(path, testKey())
	bad := validCred()
	bad.Secret = NewSecret("")
	if _, err := st.Put(context.Background(), bad); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("expected validation error, got %v", err)
	}
	// Nothing persisted → file need not exist / store empty.
	if st.Len() != 0 {
		t.Fatalf("invalid Put should not store anything, Len=%d", st.Len())
	}
}

func TestStore_DirCreatedSecurely(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions not meaningful on Windows")
	}
	base := t.TempDir()
	path := filepath.Join(base, "nested", "data", StoreFileName)
	st, err := OpenStore(path, testKey())
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	if _, err := st.Put(context.Background(), validCred()); err != nil {
		t.Fatalf("Put: %v", err)
	}
	fi, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o700 {
		t.Fatalf("data dir mode = %o, want 700", perm)
	}
}
