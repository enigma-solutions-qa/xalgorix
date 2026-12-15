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

## P1 reconciliation (blockchain R as reference pattern)

- blockchain SKILL.md + profiles.yaml are **NOT uncommitted** (brief is stale): committed on `feat/ar-chatbot-ui` @ `272a5e9c` (2 files: `internal/specialist/profiles.yaml` +20, `.../auditing-solidity-smart-contracts/SKILL.md` +168). The SKILL.md **already exists** on baseline; `272a5e9c` only extends it.
- **Correction (verified in-image):** `blockchain-samples/Vulnerable.sol` is **not in the git tree** but **is baked into the extended image** at `/opt/blockchain-samples/Vulnerable.sol` (with `test/Invariant.t.sol`, `echidna/EchidnaVulnerable.sol`, `foundry.toml`). The P1 target is therefore **present at runtime**, absent from source control.
- **Correction (verified in-image):** all 15 P1 tools are present in `xalgorix-extended:latest`: solc-select, crytic-compile, slither, wake, solhint, halmos, echidna, medusa, forge (1.10.1), hardhat, panoramix, anvil (1.10.1), cast, searchsploit, nuclei.

---

# SESSION PROGRESS (appended live)

## Phase-0 baseline gate (containerized `golang:1.26`, cache volumes `xalgorix_gomod`/`xalgorix_gobuild`)

- `go build ./...` → **green** (rc=0). `go vet ./...` → **green** (rc=0).
- `go test -short ./...`: **35 pkg OK**, 5 no-test. Core packages re-run at 300s: `internal/web` OK, `internal/specialist` OK, `internal/reporting` OK, `internal/methodology` OK, `internal/capability` OK.
- **`internal/agent` FAIL** — not a logic regression: a test performs a **real DNS lookup** and panics (`net…goLookupIPCNAMEOrder`) in the network-less build container, hitting the 300s cap. `[container-owed]` unblock: run with network/DNS stubbing or inside the extended image.
- `internal/auth`, `internal/tools/browser`, `internal/tools/terminal` tripped the 60s cap under `-short` — need tools/services or a longer budget. `[container-owed]`.
- **Decision log** `00:5xZ — accept web/specialist/reporting/methodology/capability as the green baseline for my changes; treat agent/auth/browser/terminal as env-gated — because they need network/tools the bare golang image lacks, not because of a code defect — reversible: yes (re-run in extended image)`

## P1 — blockchain (R) end-to-end exploit loop, run on the real sample (lab-only, no broadcast/mainnet)

Reference transcript (all inside `xalgorix-extended:latest`, target `/opt/blockchain-samples/Vulnerable.sol`, solc 0.8.26):

1. **Fetch** — local authorized sample (read-only). (Sourcify/Etherscan-V2 path not exercised — local file target; `[open]` for a live-address audit.)
2. **Static scan** — `slither Vulnerable.sol` flags, all true positives: **reentrancy-eth** (`withdraw`, CEI violated), **controlled-delegatecall** (`proxyCall`), **weak PRNG** (`rngWinner`), **tx-origin auth** (`setOwner`), missing zero-checks.
3. **PoC build + execute + reproduce** — `forge test` on Foundry's in-process EVM:
   - **Reentrancy PoC → reverts** (`send failed`): the sample is `^0.8.20`, so *checked arithmetic* underflow-reverts the naive multi-withdraw on unwind. Honest nuance: slither's reentrancy flag is a valid CEI positive, but a *persisted* drain needs a subtler PoC. `[open]` deeper PoC.
   - **Controlled-delegatecall takeover PoC → PASS.** `Evil` with matched storage layout (slot0 = `balances` mapping, slot1 = `owner`) delegatecalled via `proxyCall` overwrites `owner` → attacker. `owner_after == attacker` asserted. Exploit **reproduced**.
4. **Verified Finding** — delegatecall owner-takeover confirmed with execution evidence (trace + passing assertion).

**P1 honesty markers** — availability: `[live]` tools+sample in image. functionality: `[live]` slither scan + Foundry execution work on the real target. real-test ability: `[live]` for static + hand-written dynamic PoC (lab, no broadcast). **real security capability / genuine end-to-end: `[open]`** — the loop's *LLM-authors-the-PoC* step was **not** exercised (PoC hand-written); unblock: a **capable LLM provider** for the agent (host Ollama wedged per ops notes; bundled 1.5B too weak to synthesise a correct PoC). This is the single gap between "rails proven" and "agent did it autonomously," and it is the same gap every discipline's end-to-end loop faces.

- **Decision log** `01:0xZ — demonstrate P1 rails with a hand-written PoC and label the LLM-synthesis step [open], rather than drive the agent with the 1.5B model — because a weak model would produce an unverifiable/!working PoC and a false "done" — reversible: yes (re-run through the agent once a capable model is wired)`

## P1 integration — blockchain SKILL/profiles onto my branch

- `git cherry-pick -x 272a5e9c` → **conflict on `internal/specialist/profiles.yaml`** (baseline and `feat/ar-chatbot-ui` diverged on that file; `ar-chatbot-ui` also carries the Enigma rebrand, which must not be dragged in). **Aborted, not forced.**
- → `[open]` owner item: deliberately reconcile `profiles.yaml` (cherry-pick `272a5e9c` and resolve the Q-profile hunk against baseline, keeping rebrand out), or carry the blockchain Q work when `ar-chatbot-ui` is merged. The SKILL.md body already exists on baseline; only the `profiles.yaml` Q-profile delta is in conflict.
- **Decision log** `01:1xZ — leave the blockchain profiles delta [open] rather than hand-resolve a cross-branch conflict unattended — because resolving it requires choosing authoritative profiles.yaml content and risks importing rebrand changes from another session's branch — reversible: yes`

## Phases P2–P7 — disposition (budget + concurrency honest call)

- **P2 Bucket-1 typed capabilities (A/D/H/N/O)** — the main remaining engineering delta. **Frozen `[open]`**, not half-written: doing it right needs typed caps + Go gate wiring + unit + **agent-path integration** tests + a real lab run + gate proof per discipline, verified against a capable model. Writing 5 disciplines unverified against the agent path would be the "silent half-finished branch" the brief forbids. Exact implementation map + commands in `MORNING_REPORT.md`. Pattern already exists to copy: `internal/capability/exploit_lookup.go` (typed inputs, per-candidate effect×mode, normalized Findings, read-only staging).
- **P3 methodology fan-out** — **done** on baseline (A–R registry built + wired; see confirmation 1). No action owed except the A–S re-letter (`feat/wifi-bt-split`, HELD).
- **P4 B/C lab validation** — **`[container-owed]`**: code present; needs a lab-image rebuild from the branch + shadow-mode run. Commands in report.
- **P5 reporting-engine rebase** — **assessed, not landed**: `feat/reporting-engine` @ `74055f96` is quiet (29 h). Rebase/wire to the new `Finding{}` deferred to the owner; it must not be merged into live until validated. Clean-rebase check + commands in report.
- **P6 §7 hygiene** — `COVERAGE_MATRIX.md` absent (→ create + Appendix A); `XALGORIX_LLM` dup + SBOM/pins + ttyd/tmux are build/live-coupled → owner-gated, assessed read-only, not changed unattended. Hub-card items are owner memory, not repo.
- **P7 rebuild/verify/swap** — **NOT performed.** No live image swapped, no rollback container made. Preconditions unmet (agent tests env-gated; A–S + reporting not integrated; LLM gap). Exact rebuild/verify/swap commands in `MORNING_REPORT.md` for the owner to run attended.

_End of first-session progress._

---

# CONTINUATION — "Land + start P2" (owner-directed)

## A–S re-letter landed on `overnight/integration`

- Re-checked concurrency: `feat/wifi-bt-split` @ `6c0d6afa` and `feat/specialist-profiles-ar` @ `56e90687` **unchanged** since the 00:32Z baseline.
- In a **scratch worktree** off my tip (`overnight/as-test`), `git cherry-pick 4cfb4ec0..6c0d6afa` replayed the **10 A–S commits rc=0, no conflicts**. Gate in `golang:1.26`: `go build ./...` ✅, `go vet ./...` ✅, and `methodology`/`specialist`/`web`/`capability`/`reporting` tests ✅. Then **fast-forwarded** `overnight/integration` to the tested tip and removed the scratch worktree + temp branch. The shared `feat/wifi-bt-split` ref was **never written**.
- Registry is now **A–S (19)**: C=Wi-Fi (`201..`), **D=Bluetooth (`1801..`)**, E=Cloud `301..`, F=Mobile, G=Password/Gen-Exploit, H=PDF&Document (`601..`), … **R=Blockchain (`1601..`)**, S=Red Team (`1701..`). This matches the original brief's A–S letters (e.g. "R — Blockchain").
- **Decision log** `01:4xZ — land A–S onto my own overnight/integration (scratch-tested, ff) and never touch the shared wifi-bt-split ref — because the re-letter is clean+green and P2's Bucket-1 letters (A/D/H/N/O) are A–S letters, so the lettering must agree with the capabilities — reversible: yes (reset overnight/integration to 2fb0bac1)`

## P2 Bucket-1, first discipline — H (PDF & Document) typed capabilities

Implemented `internal/capability/document.go` as the verified pattern (copying `network.go`/`exploit_lookup.go`): four **read-only/passive artifact analysers** with `TargetInput:""` so the gate's scope + live-vs-lab steps never apply and they can never touch a live host:

| Tool | Adapter argv | Flags |
|---|---|---|
| `doc_pdf_metadata` | `exiftool <file>` | producer/creator/author/dates; encrypted flag |
| `doc_pdf_active_content` | `pdfid <file>` | `/JS`,`/JavaScript`,`/OpenAction`,`/AA`,`/Launch`,`/EmbeddedFile` (medium) |
| `doc_pdf_structure` | `qpdf --check <file>` | malformed/damaged objects, stream-encoding errors |
| `doc_pdf_security` | `qpdf --show-encryption <file>` | encryption posture; weak RC4/40-bit/R=2 (medium) |

Wiring: added to `catalog.All()`; H profile gained a `capabilities:` block + a new `document` **engagement-policy discipline** (analyze-only, no exploit engagement → no exploitation rule). BENIGN-ONLY, no weaponised generation.

**Verification (all in `golang:1.26`, committed `2bd19574`):**
- **9 unit tests green** — parse pdfid; flag 5 medium + 1 info on a JS/OpenAction/Launch/EmbeddedFile sample; clean path → `StatusClean`; malformed → medium; the qpdf clean signature ("no … errors found") is **not** mis-flagged; weak-RC4 vs strong-AES severity; registration + passive gate returns **Allow even under a read-only-only live policy**; a shell-metachar path (`foo.pdf; rm -rf /`) is **rejected at validation** → `StatusError`.
- `go build ./...` ✅, `go vet ./...` ✅, `capability`+`specialist`+`methodology` ✅.
- **Real-tool run** in `xalgorix-extended:latest` (tools present: pdfid/qpdf/exiftool/pdf-parser/peepdf): on a crafted benign PDF, `pdfid` emitted `/JS 1 /JavaScript 1 /OpenAction 1` and `qpdf --check` emitted `WARNING: file is damaged` — exactly the shapes the normalizers consume into Findings.

**H honesty markers** — availability: `[branch]` registered in catalog. functionality: `[branch]` validate→gate→normalize unit-verified; real tool argv `[live]` produces parseable output. real-test: `[branch]` (stubbed-exec unit + real-tool argv). real security capability: typed benign analysis works; **`[open]`** the full Go-in-the-agent-loop run (capability.Run through the live tool registry with a real Executor) — same agent-runtime gap as every discipline.
- **Decision log** `02:1xZ — implement H first as the Bucket-1 pattern — because it is benign/read-only/passive (no live-target or gate-approval risk), fully unit-testable with a stubbed executor, and its real tools are present — reversible: yes`

## P2 Bucket-1 second discipline — D (Bluetooth & BLE), owner-directed — DONE (unit-verified)

Implemented `internal/capability/bluetooth.go` (commit `a3f2ee6d`): a HARDWARE-DEPENDENT, ATTENDED-ONLY discipline — the discipline that proves the `not_assessable` and `approval` gate paths (H proved only the always-allow passive path).

- The owed SKILL.md `assessing-bluetooth-and-ble-security` **already shipped** with the A–S re-letter (5.3 KB, authored "specialist layer (C)") — stale in the brief; not re-written.
- Added an optional `EngagementCtx.HardwarePresent func(kind string) bool` seam (nil = unknown → tool fails cleanly; false → `not_assessable`). Backward-compatible (additive field).

| Tool | argv | Effect / Mode |
|---|---|---|
| `bt_hci_scan` | `hcitool scan` | read-only / attended |
| `bt_gatt_enum` | `gatttool -b <mac> --primary` | read-only / attended |
| `bt_pairing_assess` | `hcitool info <mac>` | **intrusive / approval** |

Wiring: `catalog.All()`; D profile `capabilities:` block; `bluetooth` engagement-policy discipline gains its capability rules (hci_scan=recon, gatt_enum=scan, pairing_assess=exploit).

**8 unit tests green** (the gate matrix): no adapter → `not_assessable`; adapter but unattended → `not_assessable`; attended+adapter → runs (2 devices); bad BT address → rejected; **pairing (intrusive):** unattended → `not_assessable`, attended-unapproved → `require_approval` (does NOT execute), attended+approved → runs (weak LMP-no-SSP → medium); pairing declared intrusive/approval. build/vet/capability/specialist/methodology green.

**D honesty markers** — availability `[branch]`; functionality `[branch]` gate matrix unit-verified; real-test `[open]`: a **Bluetooth adapter is absent here**, so a real run correctly returns `not_assessable` — that is the right outcome, not a gap. real security capability `[open]`: full agent-loop run needs an adapter + operator + the live registry.
- **Decision log** `02:4xZ — classify bt_pairing_assess intrusive/approval (over-restrict) and add HardwarePresent seam — because the brief requires Bluetooth attacks never auto-fire and hardware-dependent tests never fake a pass; the gate now enforces both structurally — reversible: yes`

## P2 Bucket-1 third discipline — A (Web Application), owner-directed — DONE (unit-verified)

Implemented `internal/capability/web.go` (commit `bce1c370`): the richest discipline, and the one that exercises the live-vs-lab gate.

| Tool | argv | Effect / Mode |
|---|---|---|
| `web_tech_fingerprint` | `whatweb --color=never` | read-only / active |
| `web_content_discovery` | `feroxbuster --silent` | read-only / active |
| `web_nuclei_scan` | `nuclei -u … -silent` | read-only / active |
| `web_sqli_probe` | `sqlmap -u … --batch` | **mutating / approval** |
| `web_xss_probe` | `dalfox url …` | **mutating / approval** |

- Added an **additive `Finding.Pivots []Pivot`** field + `Pivot{CapabilityID, Reason}` type — the pivots-addendum realisation: a confirmed SQLi/XSS finding **offers** `exploitation.exploit_lookup` as a pivot. It is data only; nothing in the package runs a pivot (never auto-fires). `omitempty`, so the reporting consumer is unaffected (reporting tests green).
- Wiring: `catalog.All()`; A profile `capabilities:` block; `web` engagement-policy discipline gains its capability rules (recon/scan/exploit engagements).

**11 unit tests green** — URL validation (rejects shell-meta + non-http); whatweb/nuclei(severity)/feroxbuster normalizers; **scope** out-of-scope → refused; **live→lab redirect** (mutating probe vs `host.docker.internal:3010` read-only-only → `ActRedirect` to `:3100`); **approval on lab** (in-scope lab unapproved → `require_approval`, does NOT execute; approved → runs); confirmed SQLi finding carries exactly one exploitation **pivot offer**. build/vet/capability/specialist/reporting/methodology/web all green.

**A honesty markers** — availability `[branch]`; functionality `[branch]` gate paths (scope/redirect/approval/pivot) unit-verified; real-test `[open]`: needs the lab targets up (juice-shop :3100 / dvwa :3101) + the tools wired through a real Executor; real security capability `[open]`: full agent-loop (propose→gate→verify→pivot) needs the live registry + a capable model.
- **Decision log** `03:1xZ — classify sqli/xss probes mutating/approval (not intrusive) — because that is the path that routes a live read-only target to its lab substitute, which is A's distinctive gate behaviour; full exploitation is the pivot target, offered not auto-run — reversible: yes`
- **Decision log** `03:2xZ — add Finding.Pivots as an additive omitempty field rather than a new side-channel — because the pivots addendum wants the offer ON the finding, and omitempty keeps the reporting Finding wire-compatible — reversible: yes`

## P2 Bucket-1 COMPLETE — N (Exploit-Dev) + O (AI/LLM), owner-directed — DONE (unit-verified)

Commit `819ff9df`. Both implemented and gate-verified; this closes Bucket-1 (A/D/H/N/O).

**N — `internal/capability/exploitdev.go`** (Category N, discipline `exploitdev`)

| Tool | argv | Effect / Mode |
|---|---|---|
| `expdev_checksec` | `checksec --file=<bin>` | read-only / passive |
| `expdev_rop_search` | `ROPgadget --binary <bin>` | read-only / passive |
| `expdev_poc_validate` | `timeout --signal=KILL 10 <bin> <poc_input>` | **intrusive / approval** |

- checksec/rop are static artifact analysers (reuse `validFilePath`, `TargetInput:""`). `poc_validate` **executes** the target binary with a candidate input and reads the exit signal: exit > 128 + a crash signal (SIGSEGV/SIGBUS/SIGILL/SIGFPE/SIGABRT) → crash finding; clean exit / GNU-timeout 124 → assessed non-crash (never a fake pass). A reproduced crash **offers** `exploitation.exploit_lookup` (offer only).
- Policy: new `exploitdev` engagement-policy discipline (`exploitation: attended`); N profile `disciplines: [dfir_re, exploitdev]` + `capabilities:` block.

**O — `internal/capability/ai.go`** (Category O, discipline `ai`) — four garak-backed probes, all **mutating / approval**, targeting a LIVE model endpoint:
`ai_direct_pi` (promptinject), `ai_indirect_pi` (latentinjection), `ai_jailbreak` (dan), `ai_system_prompt` (leakreplay).
- **New opt-in gate seam** `EngagementCtx.IsOwnModel` + **gate step 1b**: a probe aimed at Xalgorix's own model → `not_assessable` ("never probe our own model"). Generic/opt-in — fires only when a caller wires the hook and the target matches, so other disciplines are unaffected.
- **Live-vs-lab, no-substitute branch** (not exercised by A, which had a substitute → redirect): a mutating probe against a read-only-only live product with NO lab substitute (**Lumen :5183**) → `ActRefuse`. In-scope lab → approval-gated. A FAILed (vulnerable) probe offers an exploitation pivot; an unparseable garak report → `not_assessable`, never a fake clean.

**13 unit tests green** — checksec missing/clean, ROP inventory, PoC crash→pivot + no-crash→clean, **poc_validate gate matrix** (unattended→not_assessable / attended-unapproved→require_approval/no-exec / approved→runs+pivot); garak FAIL→vulnerable+pivot, no-report→not_assessable, **own-model guard**, **Lumen refuse**, lab approval. build/vet/capability/specialist/reporting/methodology green in golang:1.26.

**Honesty markers (N, O)** — availability `[branch]`; functionality `[branch]` gate paths unit-verified; real-test `[open]`: N needs an isolated binary sandbox + the real tools (checksec/ROPgadget) wired through an Executor; O needs the garak REST generator config + a lab LLM (AIGoat / DVAIA :5100) and a golden report sample to pin the report→finding mapping. Owner still owes N the pwntools/ROP SKILL.md + human-written scenarios. **MCP-tool-abuse + memory-poisoning** (O) left as `[open]` follow-ups (need mcp-scanner / an agent harness).
- **Decision log** `04:0xZ — add EngagementCtx.IsOwnModel as a generic opt-in gate step (1b) rather than special-casing "ai" in Decide — because Prereq.Check does not receive the target and the rule ("never probe our own model") is structural, not per-cap — reversible: yes`
- **Decision log** `04:1xZ — classify the garak probes mutating (not intrusive) — so the live-vs-lab + approval branches apply (and Lumen :5183 with no substitute REFUSES) rather than the attended-by-default intrusive branch; memory_poison would be the intrusive one and is deferred — reversible: yes`

### Gate spectrum now fully exercised by the five Bucket-1 disciplines
- **H** — always-allow passive artifact analysis
- **D** — hardware prereq / attended / approval / not-assessable
- **A** — scope refusal / live→lab **redirect** (substitute present) / approval-on-mutating / pivots
- **N** — intrusive attended-by-default / approval / isolated-sandbox / crash pivot
- **O** — own-model guard / live→**refuse** (no substitute) / approval-on-mutating / needs-review-not-fake-pass

## Fan-out beyond Bucket-1 — C (Wi-Fi) + E (Cloud/Container), owner-directed "next disciplines" — DONE (unit-verified)

Commit `586757bd`. Picked because each proves a gate dimension the five Bucket-1 disciplines did not.

**C — `internal/capability/wifi.go`** (Category C, discipline `wifi`)

| Tool | argv | Effect / Mode |
|---|---|---|
| `wifi_survey` | `airodump-ng <iface>` | read-only / attended |
| `wifi_wps_assess` | `wash -i <iface>` | read-only / attended |
| `wifi_deauth_handshake` | `airodump-ng --bssid <bssid> -w … <iface>` | **intrusive / approval** |

- All hardware-gated via `HardwarePresent("wifi-monitor")` (reuses the D seam): no monitor-mode adapter → `not_assessable`. Attended-only; `deauth_handshake` is intrusive (disrupts clients) and a captured handshake **offers** an offline-cracking pivot. Reuses `validateBTAddr` for BSSIDs. Composes with the sibling `feat/wireless-methodology-decouple` (slug-matched methodology visibility + my execution gate).

**E — `internal/capability/cloud.go`** (Category E, disciplines `cloud` + `container`)

| Tool | argv | Effect / Mode | Gate |
|---|---|---|---|
| `cloud_iam_audit` | `prowler aws --services iam` | read-only / active | **credential-prereq** |
| `cloud_storage_exposure` | `prowler aws --services s3` | read-only / active | **credential-prereq** |
| `container_image_scan` | `trivy image --quiet <image>` | read-only / passive | benign, no creds |

- **New opt-in gate seam** `EngagementCtx.CredentialPresent` (mirrors `HardwarePresent`): a cloud audit with no supplied credential → `not_assessable` — the profile's "never report a missing-credential run as successful," made structural. `container_image_scan` is a benign local scan needing no creds (like H).

**20 unit tests green** — survey weak-encryption (OPN/WEP→high) + clean, WPS lock-column parse (unlocked flagged, locked skipped), wifi hardware+attended gate, **deauth gate matrix** (unattended→not_assessable / attended-unapproved→require_approval / approved→runs+pivot), prowler FAIL parse + no-report→not_assessable, trivy severity counts + clean, **cloud credential gate** (no creds→not_assessable / creds→runs), container no-creds scan. build/vet/capability/specialist/reporting/methodology green.

**Honesty markers (C, E)** — availability `[branch]`; functionality `[branch]` gate paths unit-verified; real-test `[open]`: C needs a monitor-mode adapter; E needs cloud credentials (or LocalStack :4566) + a prowler/trivy run wired through an Executor and a golden prowler report to pin its mapping.
- **Decision log** `(next day) — add EngagementCtx.CredentialPresent as a third opt-in gate seam (alongside HardwarePresent, IsOwnModel) rather than a per-cap check — because the "no creds ⇒ not_assessable" rule is structural and mirrors the hardware seam exactly — reversible: yes`

## Fan-out — R (Blockchain) + J (SAST/SCA/Secrets), owner-directed — DONE (unit-verified)

Commit `cb377f19`. R is the redesign exemplar; both are `analyze`-only, read-only/passive.

**R — `internal/capability/blockchain.go`** (discipline `blockchain`) — OFFLINE/LOCAL only:
| Tool | argv | Effect / Mode |
|---|---|---|
| `bc_slither` | `slither <path> --json -` | read-only / passive |
| `bc_invariant_fuzz` | `echidna <path> --contract <c>` | read-only / passive |

- `bc_slither` parses slither's JSON detectors → findings keyed on Impact (High/Medium/Low/Informational); a High detector **offers** an exploitation pivot. `bc_invariant_fuzz` reports a falsified invariant (high + pivot). **No live chain, no third-party/mainnet interaction, no real transactions.** Authorised read-only on-chain audit (anvil fork) is a **separate engagement, left `[open]`** — the policy grants `blockchain` the `analyze` engagement only.

**J — `internal/capability/appsec.go`** (discipline `appsec`) — read-only static, no target traffic:
| Tool | argv | Notes |
|---|---|---|
| `sast_semgrep` | `semgrep --config auto --json …` | ERROR→high, WARNING→medium |
| `secret_gitleaks` | `gitleaks detect … --report-format json` | **reports rule/file/line only — never the secret value** |
| `sca_osv` | `osv-scanner --format json -r …` | vulnerable-dependency findings |

- All parse the tool JSON deterministically; unparseable output → `not_assessable`, never a fake clean. **Secret redaction is unit-asserted** (the secret value never reaches any finding field).

**11 unit tests green** — slither detector parse + high-pivot / no-detector clean / unparseable not_assessable, invariant falsified+pivot / clean; semgrep severity map, gitleaks **secret-redaction**, osv parse. build/vet/capability/specialist/reporting/methodology green.

**Honesty markers (R, J)** — availability `[branch]`; functionality `[branch]` parse+gate+redaction unit-verified; real-test `[open]`: R needs slither/solc-select + echidna on `Xalgorix/blockchain-samples/Vulnerable.sol`; J needs semgrep/gitleaks/osv-scanner wired through an Executor on an accessible repo.

## Fan-out — L (RE/Binary) + K (DFIR), owner-directed — DONE (unit-verified)

Commit `8ed43700`. Both profiles map to `dfir_re`; each gets a dedicated discipline slug (`reveng`, `forensics`) so cap ids don't collide. All read-only/passive, `analyze`-only, benign.

**L — `internal/capability/reveng.go`** (discipline `reveng`): `re_triage` (rabin2 -I identification + missing protections), `re_capa` (capa program-capability analysis; suspicious ATT&CK behaviours flagged, high-signal → pivot), `re_strings` (floss IOC extraction — URLs/IPs/suspicious APIs).

**K — `internal/capability/forensics.go`** (discipline `forensics`) — read-only and **non-destructive**: `dfir_hash` (sha256 evidence-integrity record — the "record hashes" mandate), `dfir_yara` (rule matches by family), `dfir_carve` (**binwalk signature-scan only — no `-e`/extraction, never writes**). Certainty never overstated: unparseable output → `not_assessable`.

**11 unit tests green** — triage id + NX/canary flags (pic-true not flagged), capa inject+pivot / benign clean, string IOCs; hash recorded / missing→not_assessable, yara matches / clean, carve notable signatures (private-key = medium). build/vet/capability/specialist/reporting/methodology green.

**Honesty markers (L, K)** — availability `[branch]`; functionality `[branch]` parse+gate unit-verified; real-test `[open]`: L needs rabin2/capa/floss on a supplied sample; K needs sha256sum/yara/binwalk on a supplied image.

## Fan-out — I (Identity/AD) + P (Database/Infra), lean — DONE (`7dfeb15c`)

Per owner direction ("lean I+P, lighter going forward"): **2 caps each**, thin normalizers, no redundant scope-recon cap. I: `id_adcs_assess` (credential-gated read-only) + `id_kerberoast` (intrusive + credential + attended + approval, crack pivot). P: `db_auth_assess` (credential-gated read-only, no destructive queries) + `db_default_creds` (intrusive + attended + approval, access pivot). Both reuse the `CredentialPresent` seam. 6 unit tests green. Real-tool runs `[open]`.

## Fan-out COMPLETE — F, M, Q, S, lean — DONE (`c8395af3`)

Last four, 2 caps each, thin normalizers; each enforces its safety rule structurally:
- **F (mobile)**: `mob_apk_static` (read-only manifest/permission review) + `mob_dynamic` (attended + device-gated → not_assessable without a device).
- **M (social)**: `soc_email_auth` (read-only SPF/DKIM/DMARC) + `soc_phishing_sim` (intrusive + attended + approval; `social` marked `exploitation: attended` → **never auto-delivers**).
- **Q (ics_ot)**: `ics_passive_id` (offline passive) + `ics_modbus_read` (attended + device-gated, **READ-ONLY** — no write/command cap exists at all).
- **S (redteam)**: `rt_inventory` (read-only planning) + `rt_c2` (intrusive + attended + approval, **never auto-launched**). Red team is an engagement, not a discipline, so caps are hosted cross-cuttingly under a `redteam` policy discipline (like `exploitation`); the S profile is unchanged.

5 unit tests green. Real-tool runs `[open]`.

## G reconciled — DONE (`a5a31fad`)

Correction to the note below: G's capability block already referenced the backed cross-cutting `exploitation.exploit_lookup`; the real gap was that G's **primary** discipline `credentials` had **no typed caps**. Added two so G is a real typed discipline:
- `cred_hash_audit` (read-only/passive offline hash audit; reports crackable COUNT only, plaintext never in findings, offers exploit pivot).
- `cred_auth_test` (rate-constrained online auth test, `-t 4 -f`, single account; intrusive + scope + attended + approval → not_assessable unattended, so no spraying/lockout; password redacted to username only, offers auth-access pivot).

Both value-redactions are unit-asserted. G profile keeps `exploit_lookup` alongside the two new credentials caps.

### Typed-capability coverage — COMPLETE (19 of 19 disciplines, every discipline real)
Go catalog: **A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R** + **S** (via cross-cutting `redteam`) + cross-cutting **exploitation**. The capability-interface redesign spans every discipline A–S, and every discipline now carries at least one cap under its own primary discipline (no discipline merely borrows). Three opt-in structural gate seams: `HardwarePresent` (C/D/F/Q), `CredentialPresent` (E/I/P), `IsOwnModel` (O). No open reconcile items.

Three structural gate seams now exist, all opt-in and additive: `HardwarePresent` (C, D), `CredentialPresent` (E), `IsOwnModel` (O) — each turns an unmet precondition into `not_assessable`, never a silent pass.

_End of continuation progress._
