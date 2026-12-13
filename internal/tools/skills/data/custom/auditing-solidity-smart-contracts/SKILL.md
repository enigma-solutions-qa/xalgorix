---
name: auditing-solidity-smart-contracts
description: Auditing Solidity smart contracts for reentrancy, access-control, arithmetic/logic,
  weak-randomness and delegatecall flaws during authorized reviews, combining compiler pinning,
  static analysis (Slither/Solhint), property/invariant fuzzing (Echidna/Medusa/Foundry) and
  symbolic checks (Halmos), with on-chain validation against local samples only.
domain: cybersecurity
subdomain: blockchain-security
tags:
- blockchain-security
- smart-contracts
- solidity
- static-analysis
- fuzzing
version: '1.0'
author: Enigma Security specialist layer (Q)
license: Apache-2.0
---

# Auditing Solidity Smart Contracts

## When to Use

- During an authorized audit of Solidity source you have the right to test.
- When validating a contract's invariants (solvency, access control, supply) before or
  after a change.
- When the engagement profile is **Q — Blockchain and Smart Contract Security**.

## Authorization and Scope — read first

- **Use the local samples by default.** The authorized target in this environment is
  `/opt/blockchain-samples/Vulnerable.sol` in the container (source also at
  `Enigma Security/blockchain-samples/Vulnerable.sol`), with its Echidna harness
  `echidna/EchidnaVulnerable.sol` and the Foundry invariant in `test/Invariant.t.sol`.
- **Never deploy to, or interact with, a public/shared network or a third-party deployed
  contract** unless the engagement explicitly authorizes it in writing. No real transactions,
  no mainnet/testnet broadcasts. Source and local-devnet analysis only.
- Static analysis and property fuzzing here are **passive** w.r.t. any external system — they
  read source and run a local EVM. Treat anything touching an RPC endpoint as active and
  out of scope without explicit authorization.

## Prerequisites (verify against the live tool registry — do not assume)

- **solc-select / crytic-compile**: pin and switch the Solidity compiler to match the
  contract's `pragma`. A wrong compiler version produces false positives/negatives.
- **Slither**: primary static analyzer. **Solhint**: linter for style/security patterns.
- **Echidna** and/or **Medusa**: property-based fuzzers.
- **Foundry (`forge`)**: invariant + unit tests, and a local devnet (`anvil`) if dynamic
  checks are authorized. **Halmos**: symbolic/bounded checking of assertions.
- **Panoramix / `evm` disassembler**: only if auditing bytecode without source.

If a tool is missing from the registry, say so and fall back to the ones present — never
report a check as run when its tool was absent.

## Methodology

### 1. Establish ground truth about the target

```bash
# Identify the pragma and pick a matching compiler.
grep -n "pragma solidity" Vulnerable.sol
solc-select install 0.8.20 && solc-select use 0.8.20   # match the pragma
crytic-compile Vulnerable.sol                           # confirm it compiles cleanly
```

Record: compiler version, file set, external dependencies/imports, and which functions are
externally reachable (`external`/`public`, and `payable`). The externally reachable, state-
or value-moving functions are the attack surface.

### 2. Static analysis (breadth first)

```bash
slither Vulnerable.sol --json slither.json          # full detector run, machine-readable
slither Vulnerable.sol --print human-summary        # quick human view
solhint 'Vulnerable.sol'                             # lint/security patterns
```

Triage Slither output by impact, then **confirm each candidate manually** — Slither's
confidence field is a hint, not a verdict. Map findings to the classic defect families:

- **Reentrancy / CEI violation** — an external call (`.call`, `.transfer`, token hook)
  *before* the state update. Detectors: `reentrancy-eth`, `reentrancy-no-eth`.
- **Access control** — missing `onlyOwner`/role checks; `tx.origin` used for auth (always a
  finding — it is phishable via an intermediary contract).
- **Arithmetic / logic** — unchecked blocks, casts, rounding, or pre-0.8 overflow.
- **Weak randomness** — `block.timestamp`/`blockhash`/`block.prevrandao` as an RNG source
  for anything of value.
- **Arbitrary `delegatecall`** — unprotected `delegatecall` to a caller-controlled address
  lets an attacker run code in this contract's storage context (takeover).
- **Unchecked low-level call** return values; `selfdestruct`; `ecrecover` malleability;
  front-running / MEV-sensitive ordering; missing event emission for critical state.

### 3. Property / invariant fuzzing (depth)

State what MUST always hold, then let a fuzzer try to break it:

```bash
# Echidna against the provided property harness (solvency invariant):
echidna echidna/EchidnaVulnerable.sol --contract EchidnaVulnerable
# or Medusa:
medusa fuzz --target echidna/EchidnaVulnerable.sol
# Foundry invariant suite:
forge test --match-path test/Invariant.t.sol -vvv
```

A falsifying call sequence (a counterexample) is a **confirmed, reproducible** finding —
capture the exact sequence as evidence. Good invariants to encode: contract stays solvent
(ether balance ≥ sum of credited balances), `owner` only changes through the intended path,
total supply conserved, no function lets a caller withdraw more than they deposited.

### 4. Symbolic / bounded checks (targeted)

For a specific assertion or arithmetic property, prove it over all inputs within bounds:

```bash
halmos --contract Vulnerable        # checks `assert`/`check_*` style properties symbolically
```

Use this to close gaps fuzzing may miss (e.g. a precise boundary condition).

### 5. Bytecode-only path (no source)

If only bytecode is available: `panoramix <bytecode>` or Slither's EVM printer to recover
structure, identify function selectors, and look for the same families (delegatecall,
selfdestruct, unchecked value flows). State clearly that source-level confidence is reduced.

## Confirming Findings (avoid false positives)

A finding is only **confirmed** when you can show the mechanism, not just a detector hit:

- **Reentrancy** — demonstrate the drain with a minimal attacker contract in a Foundry test
  (reenter `withdraw` before the balance decrements) **or** an Echidna counterexample to the
  solvency property. A `reentrancy-no-eth` hit with no value path is informational.
- **tx.origin auth** — show a proxy/intermediary contract would pass the check for a victim.
- **Weak randomness** — show the RNG input is attacker-observable/influenceable in the same
  block, so the "winner" is predictable.
- **Arbitrary delegatecall** — show a crafted target address executes attacker logic against
  this contract's storage (e.g. overwrites `owner`).

Distinguish a successful *tool run* from a *confirmed vulnerability*, and a detector's
non-zero/alerting exit from a test failure — a scanner flagging a bug is the tool working,
not a broken audit.

## Expected Findings on the Local Sample (self-check)

`Vulnerable.sol` has four planted defects; a complete audit should independently reproduce:

1. **Reentrancy** in `withdraw()` — external `call` before `balances` decrement (CEI
   violated) → Slither `reentrancy-eth`; falsifies `echidna_solvent`.
2. **tx.origin authentication** in `setOwner()` → Slither `tx-origin`.
3. **Weak randomness** in `rngWinner()` → Slither weak-PRNG / block-dependency.
4. **Arbitrary/unprotected `delegatecall`** in `proxyCall()` → Slither `controlled-delegatecall`.

If your run misses one, your compiler pin or detector set is wrong — fix and re-run rather
than reporting partial coverage as complete.

## Evidence Requirements

- Compiler version + tool versions (from the registry).
- Slither JSON, Solhint output, and the fuzzer/invariant logs including any counterexample
  call sequence.
- For each confirmed finding: contract, function, line, defect family, the reproduction
  (test or counterexample), impact, and a concrete remediation (e.g. CEI + `nonReentrant`,
  `msg.sender` not `tx.origin`, commit-reveal/VRF for randomness, remove/guard `delegatecall`).

## Reporting

Report per the platform manifest vocabulary (OK / NONZERO / TIMEOUT / SKIPPED) and clearly
separate: tool installed → tool executed → check completed → finding detected → finding
independently validated. List tests skipped (and why: missing tool, bytecode-only, needs an
authorized RPC) so coverage is honest.

## Known Limitations

- Static analysis cannot judge economic/business logic or cross-contract/MEV interactions —
  flag those for human review.
- Source-less audits have reduced confidence.
- Anything requiring a live RPC / deployed state is out of scope without explicit
  authorization and a devnet.
