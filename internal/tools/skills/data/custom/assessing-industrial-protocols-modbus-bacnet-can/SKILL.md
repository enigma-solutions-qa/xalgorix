---
name: assessing-industrial-protocols-modbus-bacnet-can
description: Assessing industrial and embedded systems (Modbus, BACnet, CAN bus) and device firmware
  during authorized OT engagements, strictly separating passive observation from active protocol
  interaction, using PyModbus, BAC0, can-utils, Scapy and Firmwalker, and never issuing potentially
  disruptive commands to live equipment.
domain: cybersecurity
subdomain: ics-ot-embedded-security
tags:
- ics
- ot-security
- modbus
- bacnet
- can-bus
- firmware
version: '1.0'
author: Enigma Security specialist layer (P)
license: Apache-2.0
---

# Assessing Industrial Protocols (Modbus, BACnet, CAN) and Embedded Firmware

## When to Use

- During an authorized OT/ICS or embedded-device engagement against equipment, a test rig, a
  protocol simulator, or supplied firmware.
- When the engagement profile is **P — ICS, OT and Embedded Security**.

## Safety First — this discipline can harm physical processes

- **Explicit, target-specific authorization and hardware are mandatory.** OT touches physical
  processes; a "harmless" write can move an actuator, trip a safety system, or damage equipment.
  If authorization, scope, or a safe test target is missing, STOP and report it — do not improvise.
- **Passive observation is NOT active testing.** Default to passive (listen, map, read where a
  read is explicitly safe). Any write, forced command, scan that floods, or state change is
  ACTIVE, requires human approval, and must target a lab/simulator or an explicitly authorized,
  non-production device — never live industrial equipment.
- **Never issue potentially disruptive commands to live equipment** (writes to coils/registers,
  BACnet writes/overrides, CAN message injection on a vehicle/bus in service). These require
  explicit approval AND a safe target.
- Verify the required hardware/interface exists (CAN adapter, serial, network path). Never claim
  a hardware-dependent test ran when it did not.

## Prerequisites (verify against the live tool registry AND the hardware)

- **PyModbus**: Modbus TCP/RTU client/server (read coils/registers; a server for safe lab tests).
- **BAC0** (BACnet/IP): device/object discovery and property reads.
- **can-utils** (`candump`, `cansend`, `cangen`): CAN bus capture and (approval-gated) injection.
- **Scapy**: custom/raw protocol crafting and passive parsing.
- **Firmwalker** + **binwalk** (see profile K): firmware extraction and credential/config hunting.
- **ISF** (Industrial Security Exploitation Framework): only with explicit approval + a safe target.

## Methodology

### 1. Scope, authorize, confirm the target class

Record exactly what is in scope (device, IP/interface, protocol, read-only vs. read/write),
the authorization, and whether the target is a simulator/lab or real equipment. Confirm the
interface hardware is present. This gate decides everything below.

### 2. Passive discovery + mapping (default)

```bash
# Modbus (read-only reads against an AUTHORIZED device/simulator):
python -c "from pymodbus.client import ModbusTcpClient as C; c=C('<ip>'); c.connect(); \
  print(c.read_holding_registers(0, count=10))"      # read only; no writes
# BACnet discovery (who-is / object + property reads):
#   use BAC0 to enumerate devices and read object properties (analog/binary values), read-only
# CAN (listen only):
candump <can-iface>                                    # observe traffic; do not inject
```

Build an inventory: devices, unit/station ids, object/register maps, firmware/model where
exposed, and the normal traffic baseline. Mapping is the deliverable — identify the attack
surface and the configuration/protocol weaknesses (no auth, plaintext, exposed to IT network,
writable points reachable) WITHOUT exercising them.

### 3. Firmware analysis (offline, safe)

```bash
binwalk -e firmware.bin            # extract filesystem/components
firmwalker ./_firmware.extracted   # hunt creds, keys, configs, URLs, dangerous binaries
```

Report hardcoded credentials/keys, outdated/vulnerable components, debug/backdoor interfaces,
and insecure update mechanisms — all from the supplied image, no device interaction.

### 4. Active protocol testing (APPROVAL-GATED, safe target only)

Only with explicit human approval AND a lab/simulator or authorized non-production device:
demonstrate a writable point or an unauthenticated control path with the smallest possible,
reversible action, documented before and after. Never on live equipment, never a flood/fuzz
against a running process. If approval or a safe target is absent, report the weakness as
*observed, not exercised*.

## Confirming Findings (honestly)

- A readable/writable point or missing authentication observed passively is a **configuration
  finding**; exercising it is a separate, approval-gated step. Report the former without the
  latter when exercising is unsafe or unauthorized.
- Distinguish "the protocol allows unauthenticated writes" (design/config fact) from "I wrote to
  it" (an action you must not take on live gear).
- For firmware, quote the actual artifact (the hardcoded credential, the vulnerable version).

## Evidence Requirements

- Authorization + target class (sim vs. real), hardware confirmed, tool versions.
- The device/point inventory, passive captures, firmware findings, and — only if performed
  under approval on a safe target — the before/after of any active step.

## Reporting

Use the manifest vocabulary (OK / NONZERO / TIMEOUT / SKIPPED). Separate clearly: observed
passively vs. exercised actively; tool installed → executed → surface mapped → weakness observed
→ weakness demonstrated (only if safe+approved). List everything NOT tested because it was unsafe,
unauthorized, or lacked hardware — that list is a required part of an honest OT report.

## Known Limitations

- Most real OT testing is passive by necessity; active proof is frequently out of scope and
  should be stated as such, not forced.
- Protocol/vendor variants differ; a tool speaking generic Modbus/BACnet may not cover
  proprietary extensions — note the gap.
- Live-equipment exploitation is never performed here; recommend a vendor-supported test bench
  for anything requiring active control-path proof.
