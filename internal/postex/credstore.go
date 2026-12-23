package postex

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/storage"
)

// StoreFileName is the conventional on-disk name for the encrypted credential
// store under the Xalgorix data directory. It is also added to the terminal
// tool's blocklist so the agent's own shell can never read it.
const StoreFileName = "postex-credentials.enc"

// ErrNotFound is returned when a credential ID is not present.
var ErrNotFound = errors.New("postex: credential not found")

// persistedCredential is the wire form written INSIDE the encrypted payload. It
// carries the secret as a plain string via Secret.Reveal — this is the store's
// one sanctioned use of Reveal, and it only ever feeds the AES-GCM seal, never
// disk or logs directly.
type persistedCredential struct {
	ID        string         `json:"id"`
	Kind      CredentialKind `json:"kind"`
	Host      string         `json:"host"`
	Port      int            `json:"port,omitempty"`
	Username  string         `json:"username,omitempty"`
	Domain    string         `json:"domain,omitempty"`
	Secret    string         `json:"secret"`
	Source    string         `json:"source,omitempty"`
	Notes     string         `json:"notes,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
}

func toPersisted(c Credential) persistedCredential {
	return persistedCredential{
		ID: c.ID, Kind: c.Kind, Host: c.Host, Port: c.Port,
		Username: c.Username, Domain: c.Domain, Secret: c.Secret.Reveal(),
		Source: c.Source, Notes: c.Notes, CreatedAt: c.CreatedAt,
	}
}

func fromPersisted(p persistedCredential) Credential {
	return Credential{
		ID: p.ID, Kind: p.Kind, Host: p.Host, Port: p.Port,
		Username: p.Username, Domain: p.Domain, Secret: NewSecret(p.Secret),
		Source: p.Source, Notes: p.Notes, CreatedAt: p.CreatedAt,
	}
}

// Store is an encrypted-at-rest, scope-anchored credential store. It holds the
// decrypted records in memory (guarded by mu) and re-seals the whole set to disk
// through storage.WriteAtomic (0600) on every mutation.
//
// The encryption key never leaves the Store; in passphrase mode the salt and KDF
// parameters are persisted in the file envelope so the file round-trips.
type Store struct {
	mu   sync.RWMutex
	key  [keyLen]byte
	recs map[string]Credential

	path string

	// passphrase mode retains these so save() can re-derive and re-stamp the
	// envelope; empty kdf means raw-key mode.
	kdf    string
	salt   []byte
	argon  argon2Params
	phrase string
}

// OpenStore opens (or creates) a store encrypted under a caller-supplied 32-byte
// key. KDF is recorded as "raw" with no salt. Used by tests and by callers that
// manage their own master key.
func OpenStore(path string, key [keyLen]byte) (*Store, error) {
	s := &Store{key: key, recs: map[string]Credential{}, path: path, kdf: kdfRaw}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

// OpenStoreWithPassphrase opens (or creates) a store whose key is derived from a
// passphrase via Argon2id. On an existing file the salt and parameters come from
// the envelope; on a new file a random 16-byte salt is generated at first save.
func OpenStoreWithPassphrase(path, passphrase string) (*Store, error) {
	if passphrase == "" {
		return nil, errors.New("postex: empty passphrase")
	}
	s := &Store{
		recs:   map[string]Credential{},
		path:   path,
		kdf:    kdfArgon2id,
		phrase: passphrase,
		argon:  argon2Params{Time: argon2Time, MemKiB: argon2MemKiB, Threads: argon2Threads},
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

// load reads the store at construction time. The atomic temp+rename write means
// a reader always sees a whole file, never a torn one, so the initial load needs
// no lock.
func (s *Store) load() error { return s.reloadLocked() }

// withLock runs fn while holding an exclusive flock on the sentinel file
// "<path>.lock". The sentinel's inode is stable across the temp+rename the save
// performs, so the lock actually excludes concurrent writers in other processes
// (the in-process sync.Mutex only covers this process). Mirrors
// internal/auth.Store.withLock.
func (s *Store) withLock(fn func() error) error {
	if err := storage.EnsureSecureDir(filepath.Dir(s.path)); err != nil {
		return err
	}
	lockPath := s.path + ".lock"
	f, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("postex: open lock %q: %w", lockPath, err)
	}
	defer f.Close()
	if err := acquireExclusiveFlock(int(f.Fd()), flockDeadline); err != nil {
		return err
	}
	defer releaseFlock(int(f.Fd()))
	return fn()
}

// reloadLocked replaces the in-memory record set with the on-disk truth. It is
// called at the start of every mutation (under the flock) so a concurrent
// writer's records in another process are never lost, and at construction. For
// passphrase mode the key is derived from the envelope salt/params; for raw mode
// the caller-supplied key is used as-is. A missing file leaves the store empty.
func (s *Store) reloadLocked() error {
	s.recs = make(map[string]Credential)
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("postex: read store: %w", err)
	}
	env, err := decodeEnvelope(data)
	if err != nil {
		return err
	}

	switch s.kdf {
	case kdfArgon2id:
		if env.KDF != kdfArgon2id || env.Argon2 == nil || len(env.Salt) == 0 {
			return fmt.Errorf("postex: store %q is not passphrase-encrypted", s.path)
		}
		s.salt = env.Salt
		s.argon = *env.Argon2
		s.key = deriveKey(s.phrase, s.salt, s.argon)
	case kdfRaw:
		if env.KDF != kdfRaw {
			return fmt.Errorf("postex: store %q expects a passphrase, not a raw key", s.path)
		}
	default:
		return fmt.Errorf("postex: unknown kdf %q", s.kdf)
	}

	pt, err := open(s.key, env.Nonce, env.Ciphertext)
	if err != nil {
		return err
	}
	var persisted []persistedCredential
	if err := json.Unmarshal(pt, &persisted); err != nil {
		return fmt.Errorf("postex: decode records: %w", err)
	}
	for _, p := range persisted {
		s.recs[p.ID] = fromPersisted(p)
	}
	return nil
}

// saveLocked re-seals the full record set and writes it atomically with mode
// 0600. Caller must hold s.mu and the sentinel flock (via withLock).
func (s *Store) saveLocked() error {
	persisted := make([]persistedCredential, 0, len(s.recs))
	for _, c := range s.recs {
		persisted = append(persisted, toPersisted(c))
	}
	// Deterministic order keeps the file stable across writes.
	sort.Slice(persisted, func(i, j int) bool { return persisted[i].ID < persisted[j].ID })

	plaintext, err := json.Marshal(persisted)
	if err != nil {
		return fmt.Errorf("postex: encode records: %w", err)
	}

	env := envelope{Version: envelopeVersion, KDF: s.kdf}
	if s.kdf == kdfArgon2id {
		if len(s.salt) == 0 {
			s.salt = make([]byte, argon2SaltLen)
			if _, err := rand.Read(s.salt); err != nil {
				return fmt.Errorf("postex: salt: %w", err)
			}
			s.key = deriveKey(s.phrase, s.salt, s.argon)
		}
		env.Salt = s.salt
		ap := s.argon
		env.Argon2 = &ap
	}

	nonce, ct, err := seal(s.key, plaintext)
	if err != nil {
		return err
	}
	env.Nonce, env.Ciphertext = nonce, ct

	out, err := encodeEnvelope(env)
	if err != nil {
		return fmt.Errorf("postex: encode envelope: %w", err)
	}
	if err := storage.EnsureSecureDir(filepath.Dir(s.path)); err != nil {
		return err
	}
	return storage.WriteAtomic(s.path, out)
}

// newID returns a random 16-byte hex identifier.
func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("postex: id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// Put validates and stores a credential, assigning a fresh ID and CreatedAt when
// the caller leaves them unset, then persists. It returns the stored ID.
func (s *Store) Put(ctx context.Context, c Credential) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := c.validate(); err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var outID string
	err := s.withLock(func() error {
		// Pick up any records written by another process before mutating, so a
		// concurrent writer's additions are never clobbered by our save.
		if err := s.reloadLocked(); err != nil {
			return err
		}
		if c.ID == "" {
			id, err := newID()
			if err != nil {
				return err
			}
			c.ID = id
		}
		if c.CreatedAt.IsZero() {
			c.CreatedAt = time.Now().UTC()
		}
		s.recs[c.ID] = c
		if err := s.saveLocked(); err != nil {
			_ = s.reloadLocked() // resync memory with disk; drop the failed change
			return err
		}
		outID = c.ID
		return nil
	})
	if err != nil {
		return "", err
	}
	return outID, nil
}

// Get returns the credential with the given ID. The returned Secret stays
// sealed; use Reveal for the plaintext.
func (s *Store) Get(id string) (Credential, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.recs[id]
	return c, ok
}

// List returns all credentials, ID-sorted. Secrets stay sealed, so the result is
// safe to hand to the dashboard or telemetry directly.
func (s *Store) List() []Credential {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Credential, 0, len(s.recs))
	for _, c := range s.recs {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ListForHost returns credentials whose Host scope anchor equals host.
func (s *Store) ListForHost(host string) []Credential {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Credential, 0)
	for _, c := range s.recs {
		if c.Host == host {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Delete removes a credential and persists. Deleting an absent ID returns
// ErrNotFound.
func (s *Store) Delete(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withLock(func() error {
		if err := s.reloadLocked(); err != nil {
			return err
		}
		if _, ok := s.recs[id]; !ok {
			return ErrNotFound
		}
		delete(s.recs, id)
		if err := s.saveLocked(); err != nil {
			_ = s.reloadLocked() // resync memory with disk; drop the failed change
			return err
		}
		return nil
	})
}

// Reveal returns the plaintext secret for a credential ID. This is the only
// Store method that unseals material; its callers should be auditable. Returns
// ok=false if the ID is unknown.
func (s *Store) Reveal(id string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.recs[id]
	if !ok {
		return "", false
	}
	return c.Secret.Reveal(), true
}

// Reload refreshes the in-memory set from disk under the sentinel lock, so a
// caller sees credentials written by another process. Reads (Get/List/Reveal)
// otherwise serve an in-process snapshot last synced at construction or the most
// recent mutation.
func (s *Store) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withLock(func() error { return s.reloadLocked() })
}

// Len returns the number of stored credentials.
func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.recs)
}
