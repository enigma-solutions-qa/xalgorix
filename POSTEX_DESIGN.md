# Post-Exploitation Session Model & Scoped Credential Store — Design

Status: **slices 1–3 implemented.**
Slice 1 — credential store + redaction + gating hooks. Slice 2 — live SSH
`RunCommand` execution behind the gates (see [SSH transport](#51-ssh-transport)).
Slice 3 — agent integration: real scope/approval adapters, `postex_run_command`
as a gated, default-off agent tool, and cross-process store locking (see
[Agent integration](#9-agent-integration-slice-3)).
`EnumDatabase` / `SearchSensitiveData` / `HarvestCredentials` and non-SSH
transports remain stubs — see [Next slice](#next-slice-remaining-post-ex-execution).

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
through `WriteAtomic`. **Cross-process safety (slice 3):** every mutation runs under an
exclusive `flock` on a stable sentinel file `<path>.lock` (the same sentinel pattern as
`internal/auth/store.go`, since `WriteAtomic`'s rename detaches the data file's inode), and
reloads the on-disk set *before* applying its change, so a concurrent writer in another
process (dashboard, CLI, resumed scan) is never clobbered. `Reload()` lets a long-lived
reader pick up a peer's writes; reads otherwise serve an in-process snapshot. The flock is
POSIX-only (build-tagged `lock_unix.go` / `lock_other.go`); the scanner's deployment target
is Linux.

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

`RunCommand` is now live over SSH (slice 2). The other action methods still run **only
the gates** and then return `ErrNotImplemented`.

Execution is injected, not built into the `Session`: `NewSession(..., WithExecutor(e))`
supplies a `SessionExecutor` (`*SSHTransport` today). With no executor, `RunCommand`
runs the gates and returns `ErrNotImplemented` — so a session is never accidentally
live, and the store/session stay transport-free and unit-testable.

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

The gate helpers are implemented and unit-tested, and `RunCommand` passes through all
three before it reveals a credential or opens a socket. The credential-scope gate is
re-checked at action time (not just at `NewSession`), so a credential deleted or
re-homed after the handle was built fails the gate — proven by
`TestSession_CredentialRevokedAfterOpen`.

### 5.1 SSH transport

`*SSHTransport` (`ssh.go`) implements `SessionExecutor` over `golang.org/x/crypto/ssh`:

- **Auth by kind** — `KindPassword` → `ssh.Password`; `KindSSHPrivateKey` → a parsed
  signer via `ssh.PublicKeys`. Other kinds return `ErrUnsupportedCredential`.
- **Mandatory host-key verification** — `NewSSHTransport` *requires* a `HostKeyPolicy`;
  there is no path to `ssh.InsecureIgnoreHostKey`. `PinnedHostKey(pub)` is the secure
  policy. `InsecureAcceptAnyHostKey()` is the deliberately verbose opt-in for an
  opportunistic pentest against an unknown host; it records the key it accepted so the
  caller can pin it next time.
- **Secret handling** — the credential is revealed only *after* the gates pass, held only
  for the one `Run` call, never logged. The `Session` then scrubs the connecting secret
  out of stdout/stderr (`scrubSecret`) so a remote that echoes it cannot leak it onward —
  proven by `TestSSH_SecretScrubbedFromOutput`.
- **Bounded** — context-aware dial, per-command exec timeout, and a per-stream output cap
  (`capBuffer`) so a flood of output cannot exhaust memory or stall the session. A
  non-zero remote exit is a normal `CommandResult{ExitCode:…}`, not a transport error.

All of this is tested hermetically against an in-process SSH server (`ssh_test.go`) — no
real network, no external process, no live host.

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

## 7. Next slice: remaining post-ex execution

Done so far: the credential store (slice 1), live SSH `RunCommand` (slice 2), and agent
integration + cross-process locking (slice 3). What remains:

1. **Host-key pinning config** — a known-hosts store so the SSH transport can pin keys
   instead of requiring the `XALGORIX_POSTEX_SSH_INSECURE_HOSTKEY` opt-in; `InsecureHostKeyRecorder`
   already captures the key seen on first connect for trust-on-first-use.
2. **Register revealed secrets with `redactSecrets`** (`internal/agent/agent.go`) so that
   even a secret reaching some other subprocess's output is scrubbed from telemetry, not
   only the post-ex session's own output (which `scrubSecret` already covers).
3. **More transports** — WinRM and an implanted-agent transport, same `SessionExecutor`
   contract and the same mandatory host-identity verification.
4. **Action modules** — `EnumDatabase`, `SearchSensitiveData`, `HarvestCredentials`
   (feeding captured material back into the store with `Source` set), each writing
   findings through the normal reporting path with secrets sealed, and each exposed as its
   own gated agent tool alongside `postex_run_command`.
5. **Key management hardening** — optional OS keyring; forbid a persisted raw key file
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
| Secret revealed too early / held too long | revealed only after gates pass, held only for one `Run` call, never logged |
| Secret echoed back by a compromised host | `scrubSecret` strips it from stdout/stderr before return |
| SSH man-in-the-middle / wrong host | mandatory `HostKeyPolicy`; no `InsecureIgnoreHostKey` path; `PinnedHostKey` is secure, the insecure opt-in is loudly named |
| Credential revoked after session built | credential-scope gate re-checked at action time, not just at `NewSession` |
| Runaway remote output / hung command | per-stream output cap + per-command exec timeout + context cancel |
| Live post-ex running unintended | feature off unless `XALGORIX_POSTEX_ENABLE`; store needs a passphrase; unknown SSH host keys refused unless explicitly accepted — all fail-closed |

## 9. Agent integration (slice 3)

`internal/agent/postex_tools.go` wires the store and session gates to the running
agent, reusing the agent's *own* scope and activity-policy logic rather than a parallel
notion of scope:

- **`agentScopeChecker`** → `postex.ScopeChecker`. `postexHostInScope` is fail-closed: it
  rejects the operator's machine / loopback / RFC1918 / dashboard listener via
  `scopeguard.IsLocalOrListener` (the same guard `shouldBlockForOutOfScope` uses — this is
  what keeps post-ex off `127.0.0.1:9137`), rejects everything when no targets are
  configured, and otherwise admits a host only when it matches a target or is the same
  registrable organization (`otherOrganizationHost`, `sameSiteHost`, `registrableDomain` —
  all reused from `target_scope.go`). An operator who genuinely needs to post-ex an
  internal host uses the existing `AllowLocalTargets` opt-in, which `IsLocalOrListener`
  already honors.
- **`agentApprovalGate`** → `postex.ApprovalGate`. `postexIntrusiveBlocked` mirrors the
  passive-mode predicate of `shouldBlockForActivityPolicy`: a credentialed post-ex action
  is intrusive, so it is denied in any passive scan or passive recon/report-only selection.
- **`postex_run_command`** is registered as an agent tool **only** when
  `XALGORIX_POSTEX_ENABLE` is truthy *and* the passphrase-encrypted store opens *and* an
  SSH transport is available (unknown host keys require
  `XALGORIX_POSTEX_SSH_INSECURE_HOSTKEY=1` until pinning is configurable). Any missing
  precondition logs the reason and registers nothing — the capability is never silently
  present. Its `Execute` builds a gated `Session` (`WithExecutor` an `*SSHTransport`) and
  runs the command; all gating happens inside `Session.gate`, and the output is already
  secret-scrubbed. The executor is injected, so the handler is unit-tested with a mock and
  no live host.

The only edit outside the `postex`/`postex_tools` files is a single registration call in
`agent.go`.
