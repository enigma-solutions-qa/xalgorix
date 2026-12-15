---
name: analyzing-binaries-with-ghidra-and-radare2
description: Reverse-engineering executables and firmware during authorized analysis — triage and
  protections, disassembly and decompilation, string/symbol/capability extraction, and controlled
  dynamic inspection — using Ghidra, radare2/rizin, GDB with pwndbg, checksec, capa and FLOSS, on
  supplied binaries in an isolated sandbox.
domain: cybersecurity
subdomain: reverse-engineering
tags:
- reverse-engineering
- binary-analysis
- disassembly
- firmware
version: '1.0'
author: Enigma Security specialist layer (K)
license: Apache-2.0
---

# Analyzing Binaries with Ghidra and radare2

## When to Use

- During an authorized review of a supplied binary, library, or firmware image.
- When the engagement profile is **K — Reverse Engineering and Binary Analysis**. For turning a
  discovered memory-safety bug into a PoC, hand off to profile M (exploit development).

## Scope — read first

- Analyze **supplied/authorized** binaries only. Static analysis is passive; any dynamic execution
  happens in an **isolated sandbox** (no network, disposable), never on the host or a production
  system — treat the sample as potentially hostile.
- Hash the sample first; keep originals immutable.

## Prerequisites (verify against the tool registry)

- **radare2**/**rizin** (`r2`, `rabin2`, `rizin`), optionally **Cutter** (GUI): triage,
  disassembly, analysis.
- **Ghidra** (`analyzeHeadless` for scripted decompilation): decompiler.
- **checksec**: binary protections. **capa**: capability detection. **FLOSS**: obfuscated/stack
  string recovery.
- **GDB** + **pwndbg** for dynamic inspection (sandbox). **binwalk** (profile J) for firmware
  extraction.

## Methodology

### 1. Triage + protections

```bash
sha256sum sample.bin | tee sample.sha256
file sample.bin; rabin2 -I sample.bin      # format, arch, bits, endianness, stripped?
checksec --file=sample.bin                  # NX, canary, PIE, RELRO, Fortify
rabin2 -z sample.bin                        # strings in data sections
```

Record format/arch, whether stripped, and the mitigation posture (these frame both difficulty and
any later exploitability assessment).

### 2. Capabilities + strings

```bash
capa sample.bin        # mapped capabilities (networking, crypto, process injection, persistence)
floss sample.bin       # decoded/stack/obfuscated strings static strings miss
```

`capa` quickly orients you to what the binary CAN do; `floss` surfaces hidden URLs, commands, keys.

### 3. Static disassembly + decompilation

```bash
r2 -A sample.bin        # auto-analyze; then: afl (functions), s main; pdf (disasm), axt (xrefs)
# Ghidra headless for decompiled C:
analyzeHeadless /tmp/proj proj -import sample.bin -postScript DecompileToC.java
```

Map entry points, interesting functions (from capa/strings/xrefs), input-handling routines, and
any dangerous sinks (`system`, `exec*`, unchecked `memcpy`/`strcpy`, format strings, `popen`).
Trace how external input reaches them.

### 4. Controlled dynamic inspection (sandbox)

```bash
gdb ./sample            # with pwndbg: break at input-handling, inspect memory/registers/args
```

Confirm statically-identified behavior at runtime in the sandbox: argument handling, branch
conditions, decrypted config, or a crash on malformed input (which is a lead for profile M).

### 5. Firmware

```bash
binwalk -e firmware.bin     # extract filesystem/components, then analyze binaries within
```

Look for hardcoded creds/keys, backdoor/debug interfaces, outdated vulnerable components, and
insecure update verification.

## Confirming Findings

- Report what the binary demonstrably does (capability + the code path), not speculation. A
  suspicious capability from `capa` is a lead; confirm it in the disassembly/decompilation or
  sandbox run.
- A crash on malformed input is a reverse-engineering finding (and a handoff to M for
  exploitability), not an exploit by itself.
- Distinguish "decompiled/ran" (tool working) from "behavior/vulnerability confirmed".

## Evidence Requirements

- Sample hash, format/arch, protections, capa/floss output, the relevant decompiled function(s) and
  xrefs, and any sandbox observations (with the exact input/crash).

## Reporting

Manifest vocabulary (OK / NONZERO / TIMEOUT / SKIPPED). Separate: tool executed → structure analyzed
→ behavior/weakness identified → confirmed (static) / reproduced (sandbox). Note what needed source
or deeper dynamic work.

## Known Limitations

- Heavy obfuscation/packing/anti-debug reduces confidence — state it and note the packer.
- Decompilation is an approximation; verify critical conclusions against disassembly.
- Exploit development/PoC is profile M; this skill stops at identifying and characterizing the
  weakness.
