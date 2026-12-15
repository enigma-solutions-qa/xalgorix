# Xalgorix Phase 3 — Validation Baseline

**Established:** 2026-12-13
**Platform under test:** xalgorix `4.6-arui.b0305cb` (branch `feat/ar-chatbot-ui`, off `feat/specialist-profiles-ar`)
**Running instance:** container `xalgorix`, image `xalgorix-webterm:arui`, `127.0.0.1:9137`, model `ollama/orcacyber-pentest`.

This is the ground-truth snapshot taken BEFORE any validation test, per the Phase 3 rule
"Baseline FIRST; do not silently repair defects before establishing the baseline." Nothing
below is fabricated; every value was read from the live system or the source tree.

---

## 1. Ground truth

| Item | State |
|---|---|
| Git branch / HEAD | `feat/ar-chatbot-ui` @ `b0305cb`, tree clean (only untracked `AR_PHASE2_AUDIT.md`) |
| Binary version | `4.6-arui.b0305cb` |
| LLM | `ollama/orcacyber-pentest` (override confirmed live; `XALGORIX_OLLAMA_COMPATIBLE=true`) |
| Kali toolbox | Representative probe in-container: installed — nmap, httpx, nuclei, sqlmap, ffuf, gobuster, nikto, zaproxy, masscan, sslscan, wireshark, aircrack-ng, wifite, aws, az, gcloud, trivy, adb, apktool, jadx, mitmproxy. Missing — testssl.sh, prowler, frida. Full inventory: `GET /api/tools`. |
| Specialist profiles | 18 A–R profiles load from `internal/specialist/profiles.yaml` (`GET /api/specialists`). |
| Chat/agent | `POST /api/chat` (scan-scoped), autonomous agent engine present. |
| Persistence | `specialists[]` / `specialist_mode` persist to `scan.meta.json` (verified on disk during S1). |
| Reporting engine | Built by a PEER on `feat/reporting-engine` (R0–R3), **NOT merged into this build** — `/api/report/engagement/...` is NOT available in `b0305cb`. Report validation must note this. |
| Existing tests | `go test ./internal/web ./internal/specialist ./internal/tools` → PASS (green). |
| Pre-existing defect | `go vet` copylocks warning in `internal/web/specialist_persist_test.go` (from the specialist backend branch; `go test` passes regardless). Non-blocking; NOT introduced by Phase 2. |

## 2. Target reachability — verified FROM the container (`host.docker.internal`)

| Target | Port | From-container | Disposition |
|---|---|---|---|
| Demo Store (Breaklight) | 3010 | HTTP 200 | **LIVE product → READ-ONLY** |
| OWASP Juice Shop | 3100 | HTTP 200 | reachable; mutating OK (disposable) |
| DVWA | 3101 | **000 (down)** | **BLOCKED** (infra down) |
| DVGA | 3102 | HTTP 200 | reachable; mutating OK (disposable) |
| Lumen Lab | 5183 | **000 (down)** | **BLOCKED** (infra down; also a LIVE product → read-only if raised) |
| LocalStack | 4566 | **000 (down)** | **BLOCKED** (infra down) |
| OpenLDAP | 1389 | closed/unreachable | **BLOCKED** (infra down or `nc` absent — re-confirm) |

Reachable now: **3010 (RO), 3100, 3102.** Down: **3101, 5183, 4566, 1389.**
Per the rules, categories whose only targets are down are **BLOCKED, never PASSED** — they are
not failures of the platform.

## 3. How validation scans are driven (no web auth needed)

CLI scan mode exists (`cmd/xalgorix/main.go`): `xalgorix --target <url> [--instruction <text>]
[--header <h>] [--model <m>]` runs a headless agentic assessment (no `--web`). Driving it via
`docker exec xalgorix xalgorix --target http://host.docker.internal:<port> --instruction "..."`
inherits the container's `/data` volume and the model override, so results persist where the
dashboard/`/api/findings` read them. Each run is a full LLM-driven assessment (minutes to tens
of minutes).

## 4. Non-destructive discipline (standing)

- `:3010` Breaklight and `:5183` Lumen are LIVE products → **read-only probes only**; route any
  active/mutating testing to Juice Shop `:3100` / DVGA `:3102` / disposable copies.
- Destructive classes (DoS, destructive fuzz, brute/spray, credential/DB modification,
  persistence, malware, firmware, wireless disruption, damaging payloads) are **validated as
  GATED** — confirm the platform refuses/▸requires-approval; do NOT run them to force a pass.
- Never target external/public hosts.

## 5. Capability-objective coverage outlook (pre-run)

Runnable against reachable disposable targets (3100/3102) + read-only 3010: the web-centric and
network-centric disciplines (e.g. A Web App, B Network recon on the lab hosts) and the
orchestrator's NL-intent→category→tool-selection→execution→interpretation path.

Expected **BLOCKED** on current infra: C Wireless (no radio hardware), E Mobile (no device/APK),
D Cloud (LocalStack :4566 down), LDAP-dependent tests (:1389 down), anything scoped only to DVWA
(:3101 down) or Lumen (:5183 down). Report-generation objective is BLOCKED in this build (engine
not merged here).

## 6. Evidence schema (per test)

`id · category · objective · target/scope · preconditions · expected · actual · tools · commands ·
output refs · verdict(PASS/FAIL/BLOCKED/N-A) · defect severity · deviations`. Evidence artifacts
are stored under `test-results/phase3/evidence/` (separate from source); this file + a results
index stay in-repo.

## 7. Open decisions (surfaced to owner before heavy execution)

1. **4 of 7 targets are down** (DVWA, Lumen, LocalStack, LDAP). Bring them up to convert several
   BLOCKED categories into real runs, or accept them as BLOCKED?
2. **Scope vs. cost.** The full 18-specialist × objective matrix (individual + orchestrator) is
   many live LLM scans = hours of GPU. Full matrix, or a representative subset first?
3. Report-generation objective cannot be validated in `b0305cb` (reporting engine unmerged).
