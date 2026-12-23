# Post-Exploitation Session Model & Scoped Credential Store — Design

Status: **first slice implemented** (credential store + redaction + gating hooks).
Live post-ex execution is intentionally **not** in this slice — see
[Next slice](#next-slice-live-post-ex-session-execution).

## 1. Motivation & gap

Core Impact, after it compromises a host, deploys an agent onto that host and runs
post-exploitation modules *through* it: enumerate a database's schema / users, search
the filesystem for sensitive data, pivot further. It keeps a **credential store** so
material captured on one host can be reused against the next.

Xalgorix today has neither:

- no abstraction for an **authenticated session to a compromised host** (everything is
  framed as unauthenticated-or-session-cookie HTTP against a *web* target — see
  `internal/tools/httpclient/sessionauth.go`, which stores target web-app session
  headers per scan context, not host-level shell/DB credentials); and
- no **credential store** — captured passwords, keys and hashes have nowhere typed,
  encrypted and scope-bound to live.

This design closes that gap in two layers: a credential store (this slice) and a
post-exploitation session abstraction that consumes it (hooks now, execution next).

## 2. Non-goals / safety posture

- **No live SSH/WinRM/agent execution in this slice.** The `Session` type is a handle
  whose action methods run the scope + approval gates and then return
  `ErrNotImplemented`. This lets the gating be built and tested before any code can
  actually open a connection to a host.
- Credential material is **sensitive throughout**: never logged, never emitted in
  telemetry, never rendered in the dashboard, never written to disk in plaintext.
- Every credentialed post-ex action is **intrusive** and both **scope-gated** and
  **approval-gated** — it can never run against a host outside the authorized
  engagement, and never without operator approval.
- This is defense-in-depth on top of, not a replacement for, OS-level isolation of the
  scanner (unprivileged user, container/VM) — the same stance `internal/tools/secretenv.go`
  documents.

## 3. Credential store model

Package `internal/postex`.

### 3.1 Typed credential records

```go
type CredentialKind string // "password", "ssh_private_key", "api_token",
                           // "password_hash", "kerberos_ticket", "cookie", "other"

type Credential struct {
    ID        string          // stable, server-assigned (hex)
    Kind      CredentialKind
    Host      string          // scope: the host/identifier this credential is FOR
    Port      int             // optional
    Username  string
    Domain    string          // AD/Kerberos realm or domain, optional
    Secret    Secret          // the sensitive material — a sealed type (see 3.2)
    Source    string          // provenance: finding id / tool that captured it
    Notes     string
    CreatedAt time.Time
}
```

`Host` is the credential's **scope anchor**: the host or identifier the credential is
valid for. A post-ex session targeting host H may only draw credentials whose `Host`
matches H (or an operator-approved scope entry). This is what makes the store *scoped*.

### 3.2 Guaranteed redaction — the sealed `Secret` type

The single most important property: **a credential secret can never leak through a
string, format verb, JSON encode, or log call by accident.** We get this structurally
rather than by remembering to redact at every call site.

`Secret` wraps the plaintext in an unexported field and implements every interface Go's
formatting / serialization machinery consults, each returning the redaction marker:

- `String()`            → `fmt` `%v` / `%s`
- `GoString()`          → `fmt` `%#v` (otherwise the unexported field would print!)
- `MarshalJSON()`       → `encoding/json`
- `MarshalText()`       → `encoding`-aware encoders
- `LogValue()`          → `log/slog`

The plaintext is reachable **only** through one explicit, greppable method:
`Secret.Reveal()`. The store's encrypted-persistence path is the only production caller
of `Reveal()`; the (future) post-ex executor is the only other intended caller. Because
the default of every display/encode path is redaction, "forgetting to redact" produces a
redacted value, not a leak — the safe behaviour is the default.

`Credential` also implements `String()`/`GoString()` for a redacted one-line summary, and
`json.Marshal(Credential)` is safe because the `Secret` field redacts itself.

### 3.3 Encryption at rest

On-disk file: `<DataDir>/postex-credentials.enc` (DataDir defaults to `~/.xalgorix/data`).

- Plaintext payload = JSON array of records (secrets revealed) — **only ever** as the
  input to the AEAD seal, never touches disk.
- Cipher: **AES-256-GCM** (`crypto/aes` + `crypto/cipher`), random 96-bit nonce per write.
- Key: 32 bytes. Two sourcing modes:
  - **passphrase** (`OpenStoreWithPassphrase`): key = Argon2id(passphrase, random 16-byte
    salt) — `golang.org/x/crypto/argon2`. Salt + KDF params are stored in the envelope
    (they are not secret); the passphrase comes from `XALGORIX_CREDSTORE_PASSPHRASE`.
  - **raw key** (`OpenStoreWithKey`): caller supplies the 32-byte key directly (for tests
    and for callers that already manage a master key). KDF = `"raw"`, no salt.
- Envelope (the only thing on disk), itself non-secret except that it *contains* the
  ciphertext:

  ```json
  { "version":1, "kdf":"argon2id", "salt":"…b64…",
    "argon2":{"time":1,"memory_kib":65536,"threads":4},
    "nonce":"…b64…", "ciphertext":"…b64…" }
  ```

- File mode **0600**, parent dir **0700**, written via `internal/storage.WriteAtomic`
  (temp + fsync + chmod 0600 + rename) and `EnsureSecureDir` — the same primitives the
  auth-profile and LLM key stores use. A tampered or wrong-key file fails the GCM auth
  tag and returns an error rather than silently yielding garbage.

A wrong passphrase, a truncated file, or any bit-flip is detected by GCM and surfaces as
`ErrDecrypt` — the store never returns partially-decrypted records.

### 3.4 Store API

```go
func OpenStore(path string, key [32]byte) (*Store, error)
func OpenStoreWithPassphrase(path, passphrase string) (*Store, error)

func (s *Store) Put(ctx, Credential) (id string, err error) // validates, assigns ID, persists
func (s *Store) Get(id string) (Credential, bool)           // Secret stays sealed
func (s *Store) List() []Credential                         // Secret stays sealed
func (s *Store) ListForHost(host string) []Credential
func (s *Store) Delete(ctx, id string) error
func (s *Store) Reveal(id string) (plaintext string, ok bool) // the ONE unseal path
```

`List`/`Get` are safe to hand to the dashboard or telemetry directly: the returned
`Credential` values carry sealed `Secret`s, so any downstream encode/log redacts. No
separate "masked copy" step is required (contrast `internal/web/masks.go`, which must
remember to mask) — redaction is a property of the type.

Concurrency: an in-process `sync.RWMutex` guards the read-modify-write cycle; writes go
through `WriteAtomic`. Cross-process flock (as in `internal/auth/store.go`) is deferred to
the next slice — see below.

## 4. Post-exploitation session abstraction

A `Session` is an authenticated handle to one compromised host, over a named transport:

```go
type Transport string // "ssh", "winrm", "agent" (implanted), …

type Session struct {
    Host         string        // the compromised host (scope anchor)
    Port         int
    Transport    Transport
    CredentialID string        // which stored credential authenticates it
    // … opened-at, id, etc.
}
```

Planned post-ex **actions** (all intrusive, all gated) the session will expose in later
slices — the catalogue the gap analysis calls for:

- `RunCommand` — execute a command on the host.
- `EnumDatabase` — enumerate DB schema / users / roles through the session.
- `SearchSensitiveData` — walk the filesystem for secrets/PII.
- `HarvestCredentials` — collect further credentials (feeding them back into the store,
  `Source` set to this session) for pivoting.

In this slice each action method exists but runs **only the gates** and then returns
`ErrNotImplemented`. Nothing opens a socket.

## 5. Scope + approval gating — applied to every post-ex action

Two injected interfaces (no hard dependency on `internal/scopeguard` or the agent, so the
store/session are unit-testable and the agent wires the real implementations):

```go
type ScopeChecker interface {
    // InScope reports whether host is inside the authorized engagement.
    InScope(host string) bool
}
type ApprovalGate interface {
    // Approve requests operator approval for an intrusive action; returns an
    // error (ErrApprovalDenied or ctx error) if not granted.
    Approve(ctx context.Context, req ActionRequest) error
}
```

`ActionRequest` names the action, host, credential id (never the secret) and a
human-readable summary. Every session action runs, in order:

1. **Scope gate** — `ScopeChecker.InScope(session.Host)`. On top of this, the agent's
   existing `shouldBlockForOutOfScope` (`internal/agent/agent_guard.go`, via
   `scopeguard.IsLocalOrListener`) still fires unconditionally to keep the agent from
   pivoting into the operator's own box / dashboard listener. A post-ex action is refused
   if *either* gate rejects it.
2. **Credential-scope gate** — the chosen credential's `Host` must match the session host
   (or an approved scope entry). You cannot spray a credential captured on host A against
   host B without explicit approval.
3. **Approval gate** — `ApprovalGate.Approve(...)`. Credentialed post-ex actions are
   *intrusive* and never run without operator approval, mirroring how the dashboard gates
   state-changing operations. The approval summary carries only redacted identifiers.

The gate helpers (`GateAction`) are implemented and unit-tested in this slice even though
the actions they guard are not yet executable — so the security envelope is in place
before the capability is.

## 6. Telemetry / logging integration

- `Secret` redaction is structural, so events, tool results and notes that happen to
  carry a `Credential` or `Secret` are redacted with no extra work.
- The agent already has `redactSecrets` (`internal/agent/agent.go`) which registers
  operator-supplied auth values and scrubs them from emitted telemetry. When the executor
  lands, revealed secrets used to authenticate a session will be registered there too, so
  even a secret that reaches a subprocess's output is scrubbed from the clear.
- The terminal tool's blocklist (`internal/tools/terminal/terminal.go`) is extended with
  `postex-credentials.enc` so the agent's own shell can never `cat` the store, exactly as
  it already blocks `llm_keys.json` and `auth-profiles.json`.

## 7. Next slice: live post-ex session execution

What the executor slice needs, building on this one:

1. **Transport implementations** — SSH (`golang.org/x/crypto/ssh`) first; WinRM later. A
   `Dial(ctx, Session, Store)` that reveals the credential *once*, authenticates, and
   never holds the plaintext beyond the handshake.
2. **Wire the real gates** — an adapter from `internal/scopeguard` to `ScopeChecker`, and
   an `ApprovalGate` backed by the dashboard's approval flow / `XALGORIX_*` policy.
3. **Expose post-ex actions as gated agent tools** in `internal/agent` (new entries in the
   `Gated_Tools` set in `agent_guard.go`) so `shouldBlockForOutOfScope` and the activity
   policy cover them, and register revealed secrets with `redactSecrets`.
4. **Action modules** — `RunCommand`, then `EnumDatabase`, `SearchSensitiveData`,
   `HarvestCredentials`, each writing findings through the normal reporting path with
   secrets sealed.
5. **Cross-process locking** — promote the store to the sentinel-flock pattern from
   `internal/auth/store.go` if more than one process may write it.
6. **Key management hardening** — optional OS keyring; forbid a persisted raw key file
   sitting beside the ciphertext (passphrase mode is the recommended default).

## 8. Threat model summary

| Threat | Mitigation (this slice) |
| --- | --- |
| Secret leaks via log/format/JSON | Sealed `Secret` type; redaction is the default, `Reveal()` is the only unseal |
| Store readable at rest | AES-256-GCM, key from passphrase (Argon2id) or caller; 0600/0700 |
| Store tampered / wrong key | GCM auth tag → `ErrDecrypt`, no partial decrypt |
| Agent reads the store file via shell | terminal blocklist entry |
| Credential reused off-target | credential `Host` scope anchor + scope gate |
| Intrusive action without authorization | scope gate + approval gate on every action |
| Pivot into operator's own machine | agent's existing `shouldBlockForOutOfScope` still applies |
