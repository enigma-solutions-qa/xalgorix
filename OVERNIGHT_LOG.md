# OVERNIGHT_LOG — Xalgorix / Enigma Security

**Operator:** overnight autonomous engineer (one session).
**Branch:** `overnight/integration` (new, cut off `feat/specialist-profiles-ar` @ `56e90687`).
**Worktree:** `/home/merlin/claude-code-work/xalgorix-overnight` (isolated; no other session's tree is touched).
**Baseline SHA:** `56e90687`.
**Image name:** `xalgorix-extended` (live `:latest` = `bc3c3e9a25eb`; `:hardening` = `239eb88bf828`; `xalgorix-verify:full`, `xalgorix-webterm:arui` also present).
**Rollback container:** none created this session (no live swap performed — see P7).
**Toolchain note:** no host `go` — builds/tests run inside the `golang:1.26` container; runtime test/verify results below marked `[container-owed]` where not yet executed.

Honesty markers used throughout: `[live]` in the deployed image · `[branch]` committed on a branch, not live · `[file]` written, not committed · `[open]` blocked, with unblock condition.

---

## Concurrency baseline — branch/worktree ownership (snapshot 00:32Z)

Do not mutate anything another session owns. All of the following are live worktrees of the shared repo; `overnight/integration` is mine.

| Branch | Tip | Last moved | Owner (inferred) — do not touch |
|---|---|---|---|
| `feat/specialist-profiles-ar` | `56e90687` | 39 min ago | my baseline source; active |
| `feat/wifi-bt-split` | `6c0d6afa` | **8 min ago** | A–S re-letter; actively moving |
| `feat/ar-chatbot-ui` | `272a5e9c` | 19 min ago | Enigma rebrand + P2 UI + blockchain Q; active |
| `feat/hardening-gates` | `a0d2c491` | 59 min ago | hardening/gates |
| `feat/reporting-engine` | `74055f96` | 29 h ago | reporting (R0→R3); quiet |
| `feat/credential-login-cookie-harvest` | `698da0dd` | 2 d ago | PR #976 cred-login; quiet |
| `feat/enigma-rebrand` | `65e462eb` | 25 h ago | rebrand; quiet |
| `feat/sidebar-oplinks` | `e88972d9` | 30 h ago | sidebar oplinks; quiet |
| `feat/wireless-adapter-picker` | `a0e252ed` | 9 h ago | Wi-Fi adapter picker; quiet |
| `main` (this repo) | `69b2b01d` | 3 d ago | never touch |

Note: the separate clone at `/home/merlin/claude-code-work/Xalgorix` has its own `main` @ `88bf3a2` (hardening docs, deployed). Two distinct clones; this log concerns the worktree-set repo.

**Decision log**
- `00:30Z — work on new branch overnight/integration off 56e90687, not on any feat/* branch — because 8 of 9 feat branches are owned by concurrent sessions and 3 moved within the hour — reversible: yes (delete branch)`

---

## Brief-SHA diff — the 8 commits `55a3d0e..56e90687`

The brief's expected SHAs `d9d711d` (cap pilot), `585c538` (methodology), `55a3d0e` (C pilot) are **all ancestors** of `56e90687`. The branch is 8 commits ahead:

| SHA | Summary |
|---|---|
| `6bbcfa53` | feat(capability): read-only `exploit_lookup` (searchsploit/msf/nuclei) |
| `7a497e4b` | feat(web): `GET /api/findings/{id}/exploit-candidates` (read-only) |
| `904160b0` | feat(ui): "Find exploits" row action + candidate panel |
| `5f144dec` | test(methodology): lock discipline B (Network) into the per-discipline seam |
| `f462f0e4` | test(methodology): lock discipline N (AI/LLM/RAG/Agent) into the seam |
| `b967a401` | test(methodology): lock all non-web disciplines (D–R) into the seam |
| `4cfb4ec0` | fix(web): discipline-aware current-phase + phase gate (found by lab verify) |
| `56e90687` | test(web): fix copylocks vet warning in specialist persist round-trip |

**Consequence:** a prior run already executed a large slice of the brief's Phase 3/4. Reconcile before building.

---

## Explicit confirmations the work order asked for

**1. Is methodology A–R fully built at HEAD? → YES (verified, not rebuilt).**
`internal/methodology/disciplines.go` defines all 18 disciplines A–R, each with its own disjoint phase-ID block: A=web `1..22`, B=`100`, C=`200` (Wi-Fi **and** Bluetooth, combined), D=`300`, E=`400`, F=`500`, G=`600`, H=`700`, I=`800`, J=`900`, K=`1000`, L=`1100`, M=`1200`, N=`1300`, O=`1400`, P=`1500`, Q=`1600`, R=`1700`. It is **wired**, not just defined:
- backend phase-selection: `internal/web/scan_query.go:1336 methodologyPhasesForScan` → `methodology.Methodologies[id]`; `internal/web/specialist_select.go:24` validates the discipline.
- agent: `internal/agent/discipline_methodology.go`, `phase_scope.go:126 AnyPhaseName`, `planner.go`, `agent_guard.go`, `hooks.go`, `completion.go`.
- UI render: `webui/src/components/phase-progress.tsx:112` ("a single-discipline scan passes its own methodology phases"), `scan-detail.tsx`, `types/api.ts`.
- reporting: `internal/reporting/methodology.go`.
- locked by tests: `internal/methodology/{disciplines,registry,validphase}_test.go` (+ `b967a401`/`f462f0e4`/`5f144dec` lock D–R, N, B).
`[branch]` built+wired on baseline. `[container-owed]` runtime green: test execution needs the `golang:1.26` container.

> **Lettering divergence (important):** this branch is **A–R (18), C = combined Wi-Fi+Bluetooth**. The brief's "A–S (19), Bluetooth owns `1801`, C owns `201`" describes the state *after* merging `feat/wifi-bt-split`. On baseline, C's block base is `200` (first phase `201`), which matches "C owns `201..`", but D–S do not yet exist as the brief numbers them — they are A–R here.

**2. Is exploit-lookup landed, and does it cover scanner→Finding→exploit, or only lookup? → LOOKUP ONLY (passive/read-only).**
`internal/capability/exploit_lookup.go` is explicitly "a READ-ONLY, PASSIVE lookup capability." Given a finding it queries `searchsploit --json`, `msf search`, and `nuclei`, dedupes, and returns `ExploitCandidate`s. Each candidate carries **its own** declared `Effect`/`Mode` (searchsploit/msf → `intrusive`/`approval`; nuclei → `read-only`/`active`) and a **non-executing** staging command (`searchsploit -x` *examines* the file; it does not run it). Surfaced read-only via `GET /api/findings/{id}/exploit-candidates` + a "Find exploits" UI panel.
A grep for any capability that actually *executes* an exploit (`EffectExploit`/`auto-fire`/`execute…exploit`/`poc`) across `internal/capability` + `internal/scopeguard` returned **nothing**.
→ The full end-to-end loop (scanner → Finding → **LLM builds PoC → gated execute → verified result**) is a **genuine delta**, not done. `[branch]` lookup/candidate staging landed. `[open]` execution loop.

**3. Where does the A–S re-letter live, and does it rebase cleanly onto `56e90687`? → `feat/wifi-bt-split`; rebases CLEANLY, but HELD.**
Tested in a **throwaway detached** scratch worktree (shared ref `feat/wifi-bt-split` @ `6c0d6afa` left untouched and re-verified unchanged). All 10 unique commits (`4cfb4ec0..6c0d6afa`) replayed onto `56e90687` with **rc=0, zero conflicts**. The 10 commits split Wi-Fi/Bluetooth into C+D, re-letter the catalog A→S, and entangle two hardening commits (`a0d2c491`, `86b6011d`).
→ Clean rebase ≠ green tests. The branch moved **8 min before** my snapshot and the brief marks it **HELD** for concurrent edits. **Not landed unattended.** Exact (owner-run) command recorded in MORNING_REPORT. `[branch]` on `feat/wifi-bt-split`. `[open]` land: needs green tests in scratch + no concurrent movement.

**4. Session/branch/worktree ownership → mapped above.** Nothing another session owns has been mutated.

---

## §7 Open-items matrix (from the 2026-12-14 report, reconciled against `56e90687`)

| # | §7 item | Status | Evidence / note |
|---|---|---|---|
| 1 | Extended image built+verified+swapped (2026-12-13); left: record verify in `COVERAGE_MATRIX.md` App.A; re-check testssl/redfang/firmwalker install; prune old `xalgorix-prev-*` | **partial** | image built/live (`xalgorix-extended:latest` present); `COVERAGE_MATRIX.md` **absent** from baseline → `[open]` App.A record; install re-check + prune `[container-owed]` |
| 2 | Hub card tags match current behavior | **absent (external)** | hub cards = owner's memory notes, not in this repo tree → owner/`[open]` |
| 3 | Credential-login PR #976 — 2 blocking review items, rebuild embedded UI | **on-other-branch** | `feat/credential-login-cookie-harvest` @ `698da0dd`, owned by another session → do not touch |
| 4 | Hub content fixes (Mythril on blockchain card; supply-chain default; halmos from blockchain wrapper) | **absent (external)** | hub-card content = memory, not repo → owner/`[open]` |
| 5 | Remove duplicate `XALGORIX_LLM` in dashboard container config | **to-verify** | touches live dashboard container env; also coupled to the `-e XALGORIX_LLM=ollama/orcacyber-pentest` run override → delicate; assessed read-only in P6, not changed unattended |
| 6 | Pin installers + generate SBOM at build end | **partial/live** | per `Xalgorix` main `88bf3a2`, Tasks 5+6 (SBOM, pins) already landed on hardening; re-confirm at next build `[container-owed]` |
| 7 | Identity (I): DC VM for real AD attacks | **owner/open** | hardware/owner → `[open]` unblock: owner provisions a domain-controller VM |
| 8 | Exploit-dev (N): human-written agent-security scenarios | **owner/open** | `[open]` unblock: a person authors tool-abuse/memory-poisoning scenarios |
| 9 | LocalStack token for cloud (E) IAM audit | **owner/open** | `[open]` unblock: owner decides the token |
| 10 | Add ttyd/tmux to `verify.sh` once overlay folds into main image | **blocked-on-prereq** | `[open]` unblock: overlay fold-in must land first |

## Rev-4 queue matrix

| Item | Status | Evidence |
|---|---|---|
| (a) validate B capability pilot on lab | **code present, lab-owed** | B's network capabilities + gate present on baseline; shadow-mode lab validation `[container-owed]` |
| (b) methodology C end-to-end pilot (code done @ `55a3d0e`, lab rebuild owed) | **code done, lab-owed** | C phase block `201..` wired (confirmation 1); lab-image rebuild to see the 7-phase grid `[container-owed]` |
| (c) fan out capability Bucket-1 + remaining methodologies | **methodologies done; caps partial** | methodology A–R done (conf. 1); capabilities = `exploit_lookup` (lookup only) + B network caps; Bucket-1 typed caps for A/D/H/N/O exploit loops are the real open delta |

---

## P1 reconciliation (blockchain R as reference pattern) — BLOCKED, see below

- blockchain SKILL.md + profiles.yaml are **NOT uncommitted** (brief is stale): committed on `feat/ar-chatbot-ui` @ `272a5e9c` (2 files: `internal/specialist/profiles.yaml` +20, `.../auditing-solidity-smart-contracts/SKILL.md` +168). The SKILL.md **already exists** on baseline; `272a5e9c` only extends it. Cherry-pickable as a single small commit (pending clean apply).
- **`blockchain-samples/Vulnerable.sol` does not exist** in the baseline tree (no `*.sol`, no `blockchain-samples/`). The brief's P1 execution target is **absent**. → `[open]` unblock: the sample contract must be provided (or located inside the extended image).
- Running the full fetch→slither→LLM→Echidna/Foundry PoC→anvil-fork execute→verified `Finding{}` loop additionally needs: the tool-bearing extended image, an anvil fork, and a **configured LLM provider** for the analysis step. → `[container-owed]` + `[open]`.

---

_Session continues below; P-phase progress and decisions appended as they happen._
