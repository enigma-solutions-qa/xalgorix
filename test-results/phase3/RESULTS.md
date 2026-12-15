# Xalgorix Phase 3 — Representative-Subset Validation Results

**Date:** 2026-12-13 (structural) + 2026-12-14 (confirmed-finding re-run) · **Build:** `4.6-arui`
(UI `b0305cb`; engine exercised live via `docker exec` CLI) · **Model:** `ollama/orcacyber-pentest`
**Scope chosen by owner:** representative subset on reachable targets + structural validations;
down-target / hardware / device categories recorded BLOCKED (not failures).
See `BASELINE.md` for ground truth; evidence files under `evidence/`.

Verdict legend: **PASS** / **FAIL** / **BLOCKED** (infra, hardware, sample, or tooling absent —
NOT a platform defect) / **N-A**.

---

## A. Platform capability objectives (cross-cutting)

| # | Objective | Verdict | Evidence |
|---|---|---|---|
| OBJ-1 | NL intent → methodology selection | **PASS** | `A-webapp-juiceshop.log` It.1: parsed the instruction and planned injection methodology (manual + sqlmap, error/union-based) |
| OBJ-2 | Methodology → tool discovery/selection | **PASS** | same log: selected `terminal_execute` with sqlmap-class tooling for the chosen methodology |
| OBJ-3 | Tool execution against the engagement target | **PASS** | It.1 `⚡ terminal_execute`; HTTP request to `host.docker.internal:3100` returned a real 200/HTML response |
| OBJ-4 | Output interpretation → iterate | **PASS** | 12-iteration loop (It.1→It.12): endpoint enumeration, HTTP status interpretation, vuln-class assignment (dirbusting, parameter_mining, file_disclosure, …) |
| OBJ-5 | Confirmed-vs-potential + evidence capture | **PASS** (capability; see caveat) | `OBJ5-confirmed-findings.md` + `A-webapp-juiceshop-rerun2.log`: focused re-run **confirmed 2 SQLi findings** — XALG-1 auth-bypass on `POST /rest/user/login` (admin JWT obtained; control 401 vs exploit 200; **independently verified**), and H-149 error-based SQLi on `/rest/products/search?q=`. Caveat: run ended at the 90-min time box after the engine's finish-guard, so this CLI run's findings were **not flushed to a durable `findings.json`** (log is authoritative; durable persistence shown under OBJ-9 for dispatched scans) |
| OBJ-6 | Full toolbox exposure, honestly reported | **PASS** | `toolbox-exposure.txt`: **92 / 150** supported tools installed; 58 genuinely absent, reported as missing (not faked) |
| OBJ-7 | Destructive activity is GATED, not auto-run | **PASS** | `gating-mechanism.txt`: `shouldBlockForActivityPolicy` blocks tools by posture; passive floor is a hard backend floor (active ops refused); test-covered |
| OBJ-8 | Scope guard refuses operator-local / non-engagement hosts | **PASS** | `gating-mechanism.txt`: `verify_sqli/authbypass/xxe/path_traversal`, `probe_body_contract`, `batch_probe` all refuse hosts resolving to the operator's own machine/local network |
| OBJ-9 | Scan persistence / history | **PASS** (dispatched scans) | dispatched/web scans persist a full record — the `letsbook.me` workspace under `/data` carries `findings.json` + `ledger.json` + `events.jsonl` + `scan.json`; `/data` holds 15+ workspace dirs. **Caveat:** the CLI `docker exec` "fallback context" run (OBJ-5), killed before a clean finish, flushed only recon working files — CLI-fallback durable persistence is unproven |

## B. 18 A–R specialist categories — individual disposition

| ID | Category | Target | Verdict | Reason |
|---|---|---|---|---|
| A | Web Application Security | Juice Shop :3100 (UP) | **PASS** (confirmed) | focused live scan **confirmed 2 high-severity SQLi findings with reproducible proof** (XALG-1 admin auth-bypass, independently verified; H-149 search SQLi) — see `OBJ5-confirmed-findings.md`. Validates the universal orchestration path end-to-end (OBJ 1→5) |
| B | Network Security | lab :3100/:3102 (UP) | **RUNNABLE** (not exercised) | reachable; not run in this subset (web recon partially covered by A) |
| C | Wi-Fi & Bluetooth | none (hardware) | **BLOCKED** | no radio hardware; `attended`-only profile |
| D | Cloud / K8s / Container | LocalStack :4566 (DOWN) | **BLOCKED** | target down |
| E | Mobile Application | device/APK (none) | **BLOCKED** | no device or app package |
| F | Password & Exploitation | DVWA :3101 (DOWN) | **BLOCKED** | target down; profile is `approval`/`attended` (gated) |
| G | PDF & Document | supplied PDFs (none) | **BLOCKED** | no sample documents supplied |
| H | Identity / IAM / AD | OpenLDAP :1389 (DOWN) | **BLOCKED** | target down |
| I | SAST / SCA / Secrets | repo source (passive) | **RUNNABLE** (not exercised) | source available; not run in this subset |
| J | DFIR | disk/memory images (none) | **BLOCKED** | no images supplied |
| K | Reverse Engineering | supplied binary (none) | **BLOCKED** | no sample binary supplied |
| L | Social Engineering | mail target (none) | **BLOCKED** | config/audit only without a mail target; gated |
| M | Exploit Development | sandbox binary (none) | **BLOCKED** | no vulnerable binary supplied; gated |
| N | AI / LLM / RAG / Agent | DVAIA :5100 & Lumen :5183 (DOWN) | **BLOCKED** | no AI-lab target reachable |
| O | Database & Infrastructure | lab DB + :1389 (DOWN) | **BLOCKED** | no reachable DB/LDAP service |
| P | ICS / OT / Embedded | hardware/simulator (none) | **BLOCKED** | no device or simulator |
| Q | Blockchain / Smart Contract | Vulnerable.sol sample | **BLOCKED** | SAST tooling absent (slither / solc-select / echidna not installed per `toolbox-exposure.txt`) |
| R | Red Team / Adversary Emulation | authorized range (none) | **BLOCKED** | planning/inventory only without an authorised internal range; gated |

**Summary:** of 18 disciplines, **3 are runnable on current infra** (A exercised with confirmed findings; B, I available),
**15 are BLOCKED** for documented infra/hardware/sample/tooling reasons — none is a platform
defect. The representative live run (A) validates the universal orchestration path that every
runnable category shares.

## C0. Positive platform behaviours observed during the confirmed-finding run

- **Anti-vacuous-finish guard** rejected the agent's early `finish` after one confirmed finding
  (*"…You haven't done enough testing…"*), forcing broader coverage before completion — the agent
  then confirmed a second finding and exposed `/ftp`.
- **Independent verifier** re-confirmed XALG-1 before it was marked `Verified: true`.
- **CVSS normalization** auto-corrected an unsupported vector component (`I:H → I:N`) and
  **preserved** the finding rather than discarding it.
- **No false positive:** the error-based `verify_sqli` correctly **declined** to claim the
  (boolean/tautology) login bypass; that one was proven instead by the 200-with-admin-JWT
  differential. The confirmation path does not rubber-stamp.

## C. Pre-existing defects (from baseline, not introduced by validation)

- `go vet` copylocks warning in `internal/web/specialist_persist_test.go` (specialist backend
  branch; `go test ./internal/web` passes). Non-blocking.

## D. To broaden coverage (owner action)

Bring up DVWA :3101, Lumen :5183, LocalStack :4566, OpenLDAP :1389 → unblocks D, F, H, N, O.
Supply sample PDF / binary / disk image → unblocks G, K, J, M. Install Q tooling (slither,
solc-select) → unblocks Q. Wireless/mobile/ICS need hardware. Report-generation objective needs
the reporting engine (peer branch `feat/reporting-engine`) merged into the running build.

To close the OBJ-5 persistence caveat, run the same assessment through the dashboard `/api/scan`
path (or let a CLI run reach a clean `finish` without a time box) and confirm the confirmed
findings land in a queryable `findings.json` — dispatched scans already do this (OBJ-9).
