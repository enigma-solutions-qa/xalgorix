---
name: auditing-passwords-and-controlled-auth-testing
description: Auditing password policy, hash storage and credential exposure, and performing controlled,
  rate- and account-constrained authentication testing during authorized engagements, using John the
  Ripper, Hashcat and Hydra against explicit targets, never uncontrolled spraying or lockout testing.
domain: cybersecurity
subdomain: password-exploitation-security
tags:
- passwords
- authentication
- hash-cracking
- credential-testing
version: '1.0'
author: Enigma Security specialist layer (F)
license: Apache-2.0
---

# Auditing Passwords and Controlled Authentication Testing

## When to Use

- During an authorized assessment of password policy, credential storage, or an authentication
  endpoint you are contracted to test.
- When the engagement profile is **F — Password Security and General Exploitation**. Complements
  `performing-hash-cracking-with-hashcat` with policy review and controlled online-auth testing.

## Constraints — read first

- **Online attacks need explicit target, account list, AND rate/lockout constraints.** No
  uncontrolled password spraying, no account-lockout testing without approval (it causes
  denial-of-service and locks real users). Agree the exact accounts, rate, and stop conditions
  first.
- Offline hash auditing requires hashes you are authorized to hold; never write recovered
  credentials into persistent engagement memory, and redact them in output.
- Credentials and wordlists are supplied/seeded; use provided material, not someone's real password
  for another service.

## Prerequisites (verify against the tool registry)

- **John the Ripper** / **Hashcat**: offline hash auditing (Hashcat uses GPU — serialize with other
  GPU work on this host).
- **Hydra**: controlled online auth testing (rate-limited).
- **SecLists**: wordlists/rules (verify the specific list exists).
- Hash identifiers (`hashid`/`hash-identifier`) to pick the right mode.

## Methodology

### 1. Policy review (passive)

Assess the authentication policy from documentation/behavior: minimum length/complexity, rotation,
reuse/history, lockout threshold + window, MFA availability/enforcement, and whether common/breached
passwords are blocked (e.g. checked against a breach corpus). Weak or missing policy is a finding on
its own.

### 2. Hash identification + storage review

```bash
hashid '<sample-hash>'        # identify algorithm
```

Assess storage: is it a slow, salted, modern KDF (bcrypt/scrypt/argon2) or weak/unsalted
(MD5/SHA1/NTLM)? Unsalted/fast hashing is a finding independent of whether you crack anything.

### 3. Controlled offline auditing

```bash
# Pick the mode for the identified algorithm, use an agreed wordlist + rules.
hashcat -m <mode> hashes.txt wordlist.txt -r rules/best64.rule   # GPU; serialize usage
john --format=<fmt> --wordlist=wordlist.txt hashes.txt
```

The goal is to MEASURE resistance: what fraction crack with a realistic wordlist+rules in the agreed
time box? Report the rate and the weak-password prevalence, not just individual plaintexts (which
you redact).

### 4. Controlled online auth testing (approval + constraints)

```bash
# Example: a small, agreed account set, low rate, stop before lockout threshold.
hydra -L users.txt -p '<single-agreed-password>' <target> http-post-form \
  "/login:user=^USER^&pass=^PASS^:F=invalid" -t 1 -W 2    # low threads, wait; respect lockout
```

Prefer a single password across many accounts (password-spray style) ONLY within the agreed rate
and below lockout — and only with explicit approval. Confirm the endpoint's own rate-limiting/MFA
behavior as a finding (present and effective, or absent).

## Confirming Findings

- Weak policy / weak hashing / missing rate-limiting are config findings provable without cracking.
- A cracked credential or successful controlled login is confirmed by the result — but report the
  systemic measure (X% weak, no lockout, no MFA) and redact actual secrets.
- Distinguish a tool running from an auth bypass/weak-credential proven.

## Evidence Requirements

- Policy details, hash algorithm/storage assessment, the agreed constraints, the crack
  rate/coverage (not raw plaintexts), and the endpoint's observed rate-limit/lockout/MFA behavior.

## Reporting

Manifest vocabulary (OK / NONZERO / TIMEOUT / SKIPPED). Separate: policy reviewed → hashing assessed
→ offline audit measured → (approved) online test performed. List what was NOT done for lack of
approval/constraints (e.g. lockout testing deliberately skipped).

## Known Limitations

- Online testing is deliberately constrained; absence of a crack is not proof of strong passwords,
  only of the time-boxed effort — state the box.
- GPU contention on this host (a resident model) limits Hashcat throughput; serialize and report.
- Never performs destructive lockout/DoS testing; recommend it as a separately-scoped, approved
  exercise if required.
