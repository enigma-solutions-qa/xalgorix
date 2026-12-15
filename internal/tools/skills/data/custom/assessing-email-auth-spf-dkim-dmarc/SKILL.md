---
name: assessing-email-auth-spf-dkim-dmarc
description: Assessing an organization's email authentication posture (SPF, DKIM, DMARC, MTA-STS, BIMI)
  and spoofability during authorized social-engineering-readiness reviews, and preparing approved
  phishing-simulation configuration, using dig/checkdmarc and swaks, without sending to unsuspecting
  recipients.
domain: cybersecurity
subdomain: social-engineering-security
tags:
- social-engineering
- email-security
- spf-dkim-dmarc
- phishing-readiness
version: '1.0'
author: Enigma Security specialist layer (L)
license: Apache-2.0
---

# Assessing Email Authentication (SPF/DKIM/DMARC) and Spoofability

## When to Use

- During an authorized review of an organization's email security posture, or to prepare an
  approved phishing-simulation campaign.
- When the engagement profile is **L — Social Engineering Security Assessment**. This covers the
  email-infrastructure/readiness side; delivery to people is strictly gated (below).

## Hard constraints — read first

- **Never deliver to unsuspecting recipients.** Real campaigns, credential collection, and
  pretexting require written authorization and an agreed recipient scope. The default here is
  posture assessment + configuration — not sending.
- Posture checks are **passive** (public DNS). Any test send goes only to an agreed, owned mailbox
  you control, to validate configuration — not to staff without sign-off.
- Evilginx and credential-harvesting proxies stay behind their explicit build flag and require
  separate approval; this skill does not use them.

## Prerequisites (verify against the tool registry)

- **dig**/`host`: raw DNS lookups for SPF/DKIM/DMARC/MTA-STS/BIMI records.
- **checkdmarc**: parse + validate SPF/DMARC and flag issues.
- **swaks**: craft a test message to an OWNED mailbox to observe how auth/alignment is evaluated.
- `openssl s_client` / `testssl.sh` (profile B) for inbound TLS / MTA-STS enforcement checks.

## Methodology

### 1. Enumerate the published records (passive)

```bash
dig +short TXT example.com                         # SPF (v=spf1 ...)
dig +short TXT _dmarc.example.com                  # DMARC policy
dig +short TXT selector._domainkey.example.com     # DKIM (needs the selector)
dig +short TXT _mta-sts.example.com; dig +short TXT default._bimi.example.com
checkdmarc example.com
```

Record each record verbatim and any that are missing.

### 2. Evaluate the posture

Flag:
- **SPF**: missing; ends in `+all`/`?all` (permissive) instead of `-all`/`~all`; too many DNS
  lookups (>10 → permerror); overly broad includes.
- **DKIM**: no signing / no discoverable selector; weak key (<1024-bit).
- **DMARC**: missing; `p=none` (monitor only — spoofable in practice); no/!aligned `rua`/`ruf`
  reporting; `sp`/`pct` weakening enforcement; relaxed vs. strict alignment.
- **MTA-STS/TLS-RPT**: absent (inbound downgrade risk). **BIMI** only meaningful with enforced DMARC.

The combination that matters for spoofing: a domain with no DMARC or `p=none` is practically
spoofable even if SPF/DKIM exist, because nothing instructs receivers to reject failures.

### 3. Validate behavior (owned mailbox only)

```bash
# Send a crafted test to a mailbox YOU control, then read the Authentication-Results header
swaks --to you@owned-test.example --from spoofed@example.com --server <agreed-relay>
```

Inspect `Authentication-Results` (spf/dkim/dmarc = pass/fail) and whether a failing message is
rejected, quarantined, or delivered. This confirms the published policy's real effect — without
touching staff.

### 4. Prepare an approved simulation (config only)

If a sanctioned phishing simulation is authorized, prepare GoPhish configuration (sending profile,
landing page, template, and the AGREED recipient group) and the detection/reporting plan — but do
not launch delivery here; launching to recipients is the attended, approved step.

## Confirming Findings

- A missing/permissive record is a confirmed posture finding from DNS alone.
- "Spoofable" is confirmed by the owned-mailbox test showing a forged-from message is accepted
  (DMARC not enforced) — quote the `Authentication-Results` header.
- Distinguish a weak published policy from a demonstrated accepted spoof.

## Evidence Requirements

- The verbatim DNS records, checkdmarc output, and (if performed) the owned-mailbox test's headers
  and delivery outcome. For a prepared simulation: the config + recipient scope + the authorization.

## Reporting

Manifest vocabulary (OK / NONZERO / TIMEOUT / SKIPPED). Separate: posture assessed (passive) →
behavior validated (owned mailbox) → simulation prepared (not sent). Explicitly record that no
delivery to real recipients occurred without sign-off.

## Known Limitations

- DKIM can't be fully enumerated without the selector(s); note which were checked.
- Receiver behavior varies; the owned-mailbox test reflects one receiver's enforcement.
- Actual human susceptibility requires an approved, attended simulation — out of scope here beyond
  preparation.
