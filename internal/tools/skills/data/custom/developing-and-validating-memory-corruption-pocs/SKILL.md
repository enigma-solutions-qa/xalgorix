---
name: developing-and-validating-memory-corruption-pocs
description: Researching memory-corruption vulnerabilities and validating proof-of-concept exploitability
  on isolated, authorized targets — crash discovery via fuzzing, triage and root-cause, mitigation
  analysis, and controlled PoC construction — using AFL++, GDB with pwndbg, pwntools, Ropper and
  ROPgadget, never deploying against unrelated systems.
domain: cybersecurity
subdomain: exploit-development
tags:
- exploit-development
- memory-corruption
- fuzzing
- rop
version: '1.0'
author: Enigma Security specialist layer (M)
license: Apache-2.0
---

# Developing and Validating Memory-Corruption PoCs

## When to Use

- During authorized vulnerability research on a supplied target binary/service, typically after
  reverse engineering (profile K) surfaced a candidate bug.
- When the engagement profile is **M — Exploit Development and Binary Exploitation**, to assess
  whether a defect is exploitable and produce a controlled proof-of-concept.

## Hard constraints — read first

- **Isolated, authorized targets ONLY.** Work in a sandbox/VM with no network to unrelated systems.
  Never deploy an exploit against anything outside the authorized, isolated scope.
- The goal is **exploitability assessment + PoC validation**, not weaponization for third parties.
  Anything that would modify a real target's state needs human approval.
- Keep the target and its inputs immutable copies; hash artifacts.

## Prerequisites (verify against the tool registry)

- **AFL++** (`afl-fuzz`, `afl-cmin`/`tmin`): coverage-guided fuzzing + corpus/crash minimization.
- **GDB** + **pwndbg** (or GEF): crash triage, memory/register/heap inspection.
- **pwntools**: PoC scripting (cyclic patterns, packing, process/remote I/O).
- **Ropper** / **ROPgadget**: gadget discovery for ROP where mitigations require it.
- `checksec` (profile K) for the target's protections; a matching libc if ret2libc is relevant.

## Methodology

### 1. Characterize the target

Record arch/bits, protections (NX, canary, PIE, RELRO, ASLR on the host), input channel
(stdin/args/file/socket), and the candidate defect from RE. The mitigation set dictates the
technique and the realistic ceiling of a PoC.

### 2. Reach a crash (fuzzing)

```bash
afl-fuzz -i corpus/ -o out/ -- ./target @@      # @@ = input file; seed a realistic corpus
afl-cmin -i out/queue -o min_corpus -- ./target @@
afl-tmin -i crash -o crash.min -- ./target @@    # minimize a crashing input
```

Prefer a minimized, reproducible crashing input over a raw one. If the bug is already known from RE,
construct a targeted trigger instead of blind fuzzing.

### 3. Triage + root-cause

```bash
gdb ./target          # pwndbg: run with the crash input; inspect $pc/$sp, backtrace, heap
# Use a cyclic pattern to find the offset to control:
#   pwndbg> cyclic 200   ; run   ; cyclic -l <faulting value>
```

Classify: stack vs. heap overflow, UAF, double-free, OOB r/w, format string, integer issue.
Establish exactly what the attacker controls (return address? a pointer? a size?) and the
reliability (deterministic vs. heap-state-dependent).

### 4. Mitigation analysis + technique selection

Map controllable primitives against the protections: canary (need a leak/bypass), NX (→ ROP/
ret2libc), PIE/ASLR (→ an info leak first), RELRO (GOT overwrite viability). State honestly where a
mitigation blocks a full PoC — a controlled-crash or limited-primitive proof is a legitimate result.

```bash
ROPgadget --binary ./target | grep ': pop rdi'    # find gadgets when ROP is required
ropper --file ./target --search "pop rdi"
```

### 5. Controlled PoC

```python
# pwntools skeleton — local, isolated target
from pwn import *
elf = context.binary = ELF('./target')
io = process('./target')          # local sandbox only
payload = b'A'*offset + p64(gadget) + ...   # built from the measured offset/primitives
io.sendline(payload); io.interactive()
```

Validate the intended effect (e.g. controlled `$pc`, a reliable crash, or a sandboxed proof action)
and record reliability (N/10). Stop at the minimum needed to prove exploitability — no payloads
aimed beyond the isolated target.

## Confirming Findings

- A crash is a bug; **exploitability** is the claim — prove the controlled primitive (e.g. "offset
  72 overwrites the saved return address; with NX+no-PIE a 3-gadget ROP yields controlled
  execution in the sandbox") with the PoC and its success rate.
- Distinguish a fuzzer crash from a validated, reproducible PoC; report mitigation-blocked cases as
  "crash only / not exploitable under current mitigations".

## Evidence Requirements

- Target protections, the minimized crashing input, the triage (controlled value + offset), the
  technique rationale, the PoC script, and the reliability measure — all from the isolated sandbox.

## Reporting

Manifest vocabulary (OK / NONZERO / TIMEOUT / SKIPPED). Separate: crash found → root-caused →
primitive established → PoC validated (reliability). State explicitly what mitigations prevented and
that all work stayed in the isolated, authorized target.

## Known Limitations

- Host ASLR/library versions affect reliability; note the environment and avoid overclaiming
  real-world impact.
- Some bugs are not exploitable under modern mitigations — report that as the finding, not a
  failure.
- No deployment beyond the sandbox; real-target exploitation (if ever authorized) is a separate,
  approved, attended step.
