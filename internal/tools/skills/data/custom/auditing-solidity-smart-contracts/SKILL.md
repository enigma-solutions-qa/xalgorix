---
name: auditing-solidity-smart-contracts
description: Auditing Solidity smart contracts for reentrancy, access-control, arithmetic/logic,
  weak-randomness and delegatecall flaws during authorized reviews, combining compiler pinning,
  static analysis (Slither/Solhint), property/invariant fuzzing (Echidna/Medusa/Foundry) and
  symbolic checks (Halmos), on local samples by default and — when an on-chain address
  is explicitly in scope — read-only analysis of any EVM chain via verified-source fetch
  (Sourcify / Etherscan V2) and a local anvil fork, never broadcasting a transaction.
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
- **When an on-chain contract is explicitly in scope** (the operator named a chain + address
  in the target or extra instructions), you MAY analyze it **read-only on any EVM chain** — see
  "On-chain / multi-chain audit (read-only)" below. Read-only means: fetch verified source,
  read runtime bytecode and storage over RPC (`eth_call` / `eth_getCode` / `eth_getStorageAt`),
  and reproduce behaviour on a **local anvil fork**. The fork is a private local sandbox; the
  real chain is never written to.
- **Never send a transaction, deploy, fund, approve, sign, or otherwise mutate on-chain state,
  and never load a private key**, regardless of authorization — this auditor is read-only by
  construction. All exploit reproduction happens on the local fork, never on the live network.
  No mainnet/testnet broadcasts, ever.
- Without an explicitly in-scope address, default to the **local samples** and do not reach any
  RPC endpoint. Static analysis and property fuzzing are **passive** w.r.t. any external system.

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

## On-chain / multi-chain audit (read-only)

Use this path when the operator put an **on-chain address in scope** — e.g. the target is
`sepolia:0xABC…`, `0xABC… @ base`, `chainid=137 0xABC…`, or an explorer URL. It audits a
**deployed contract on any EVM chain** without ever writing to that chain.

### Target grammar

Accept any of: `<chain>:<address>`, `<address>@<chain>`, `chainid=<n> <address>`, a bare
`0x…40-hex` (default chain = ethereum mainnet unless the operator said otherwise), or an
explorer URL (`https://<explorer>/address/0x…`) — derive the chain from the host. `<chain>`
is a name from the registry below **or** a raw numeric chain id. If the operator gives a chain
not in the table, use its chain id with `--rpc-url <their RPC>`; the method is chain-agnostic.

### Chain registry (keyless RPC + verified-source sources)

Source-of-truth for verified source is chain-id based, so this covers **every EVM chain**
Sourcify or Etherscan V2 indexes (100+), not just the rows shown. Public RPCs below are for
read-only calls; prefer an operator-supplied RPC when given (rate limits, privacy).

| chain        | chainid  | public RPC (read-only)              | verified source |
|--------------|----------|-------------------------------------|-----------------|
| ethereum     | 1        | https://ethereum-rpc.publicnode.com | Sourcify + ES V2 |
| sepolia      | 11155111 | https://ethereum-sepolia-rpc.publicnode.com | Sourcify + ES V2 |
| holesky      | 17000    | https://ethereum-holesky-rpc.publicnode.com | Sourcify + ES V2 |
| base         | 8453     | https://base-rpc.publicnode.com     | Sourcify + ES V2 |
| base-sepolia | 84532    | https://base-sepolia-rpc.publicnode.com | Sourcify + ES V2 |
| arbitrum     | 42161    | https://arbitrum-one-rpc.publicnode.com | Sourcify + ES V2 |
| optimism     | 10       | https://optimism-rpc.publicnode.com | Sourcify + ES V2 |
| polygon      | 137      | https://polygon-bor-rpc.publicnode.com | Sourcify + ES V2 |
| bsc          | 56       | https://bsc-rpc.publicnode.com      | Sourcify + ES V2 |
| avalanche    | 43114    | https://avalanche-c-chain-rpc.publicnode.com | Sourcify + ES V2 |
| gnosis       | 100      | https://gnosis-rpc.publicnode.com   | Sourcify + ES V2 |
| *any EVM*    | `<id>`   | operator RPC / chainlist.org        | try Sourcify, then ES V2 |

Public RPCs above are the keyless `*.publicnode.com` family (verified reachable); any of them
can be swapped for an operator-supplied endpoint. If one row rate-limits (HTTP 429/525), retry
or substitute another node for that chain id from chainlist — the audit logic is unchanged.

Need a chain id or RPC not listed? Resolve it from `https://chainid.network/chains.json`
(chainlist) by name — read-only lookup, no key.

### Step A — acquire the contract (read-only)

Try **verified source first** (best signal), fall back to **on-chain bytecode**. Both are reads.

```bash
# 1) Sourcify — keyless, multichain. 404 = not verified there.
curl -fsS "https://sourcify.dev/server/v2/contract/$CHAINID/$ADDR?fields=all" -o sourcify.json \
  && echo "verified on Sourcify"
# (sourcify.json carries the full source tree + compiler settings under .sources / .metadata)

# 2) Etherscan V2 — ONE endpoint + ONE key for 50+ chains, only if ETHERSCAN_API_KEY is set.
curl -fsS "https://api.etherscan.io/v2/api?chainid=$CHAINID&module=contract&action=getsourcecode&address=$ADDR&apikey=$ETHERSCAN_API_KEY" -o etherscan.json
#   .result[0].SourceCode (may be a {{...}} standard-json), .CompilerVersion, .ContractName

# 3) No verified source anywhere → pull runtime bytecode (keyless, any RPC) and decompile.
cast code "$ADDR" --rpc-url "$RPC" > bytecode.hex
panoramix "$(cat bytecode.hex)" > decompiled.txt   # or: heimdall decompile bytecode.hex
```

A bundled helper does all three and scaffolds a Foundry project — write it out once and run it:

```bash
cat > onchain-fetch.sh <<'EOF'
#!/usr/bin/env bash
# Read-only acquisition of a deployed EVM contract. No key, no tx, no broadcast.
set -euo pipefail
CHAINID="${1:?chainid}"; ADDR="${2:?0xaddress}"; RPC="${3:?rpc-url}"
OUT="onchain_${CHAINID}_${ADDR}"; mkdir -p "$OUT/src"; cd "$OUT"
echo "[*] chain=$CHAINID addr=$ADDR (READ-ONLY)"
# runtime bytecode is always available
cast code "$ADDR" --rpc-url "$RPC" | tee bytecode.hex >/dev/null
[ "$(cat bytecode.hex)" = "0x" ] && { echo "[!] no code at address (EOA or self-destructed)"; exit 2; }
# verified source: Sourcify (keyless) then Etherscan V2 (if key set)
if curl -fsS "https://sourcify.dev/server/v2/contract/${CHAINID}/${ADDR}?fields=all" -o sourcify.json; then
  echo "[+] verified on Sourcify"; python3 - "$PWD" <<'PY'
import json,os,sys
d=json.load(open("sourcify.json")); base=sys.argv[1]
srcs=d.get("sources") or (d.get("metadata",{}) or {}).get("sources",{})
for p,v in srcs.items():
    fp=os.path.join(base,"src",os.path.basename(p)); open(fp,"w").write(v.get("content",v) if isinstance(v,dict) else v)
print("wrote",len(srcs),"source file(s)")
PY
elif [ -n "${ETHERSCAN_API_KEY:-}" ] && curl -fsS "https://api.etherscan.io/v2/api?chainid=${CHAINID}&module=contract&action=getsourcecode&address=${ADDR}&apikey=${ETHERSCAN_API_KEY}" -o etherscan.json; then
  echo "[+] verified on Etherscan V2"
else
  echo "[~] no verified source — bytecode-only audit"; panoramix "$(cat bytecode.hex)" > decompiled.txt 2>/dev/null || true
fi
echo "[*] start a read-only fork with: anvil --fork-url $RPC --fork-block-number latest"
EOF
chmod +x onchain-fetch.sh
./onchain-fetch.sh "$CHAINID" "$ADDR" "$RPC"
```

### Step B — analyze

- **Verified source present** → run the full source methodology above (compiler pin from the
  metadata, Slither, Solhint, then Echidna/Medusa/Foundry invariants and Halmos). This is the
  high-confidence path and should be preferred whenever source is available.
- **Bytecode only** → the bytecode-only path (§5): recover structure, selectors, and look for
  delegatecall / selfdestruct / unchecked value flows; state that confidence is reduced.

### Step C — reproduce on a local fork (never on-chain)

To *confirm* a finding against real deployed state, fork the chain locally and attack the
**fork**, which mirrors live storage but accepts no outbound transactions:

```bash
anvil --fork-url "$RPC" --fork-block-number latest &   # local sandbox at 127.0.0.1:8545
# Drive it with a Foundry test that uses vm.createSelectFork + the real address, or with
# read-only cast calls (cast call / cast storage) and local-only cast send to anvil's own
# funded dev accounts. Nothing here reaches the live chain; the fork URL is only READ.
forge test --fork-url http://127.0.0.1:8545 --match-test testExploit -vvv
```

A drain / takeover reproduced on the fork is a **confirmed** finding — capture the call
sequence. Reproduction stays on the fork: this auditor never signs or sends to the live chain.

### Safety rails (enforced by construction)

1. Outbound writes to a live chain are **out of scope, always** — no `cast send`/`forge
   create`/`forge script --broadcast` against a non-localhost RPC, no `--private-key` on a
   live RPC, no seed phrases, no funding.
2. Only touch the **address the operator put in scope**. Do not pivot to other contracts it
   calls unless they are also named in scope.
3. Prefer an operator-supplied RPC/explorer key; fall back to the public endpoints above.
4. Record the chain id, block number, RPC host, and acquisition method (Sourcify / ES V2 /
   bytecode) in evidence so the audit is reproducible.

### Self-check against an online deliberately-vulnerable contract

Pointed at a known-vulnerable deployed contract (e.g. a public reentrancy/`tx.origin` demo on
a testnet), a complete run should: resolve chain+address → fetch verified source (or bytecode)
→ pin the compiler → Slither flags the planted family → reproduce the drain/takeover on a local
fork. If Slither finds nothing on a contract you were told is vulnerable, suspect a wrong
compiler pin or a bytecode-only fetch where source was actually available — re-acquire before
reporting "clean".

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
- Deployed state is reached **read-only** (verified-source fetch, RPC reads, local anvil fork)
  and only for an operator-scoped address — see "On-chain / multi-chain audit (read-only)".
  Writing to a live chain (any broadcast, deploy, or signed transaction) is out of scope by
  construction. Non-EVM chains (Solana, Move/Aptos/Sui, Cosmos/CosmWasm, etc.) are out of scope
  for this Solidity auditor.
