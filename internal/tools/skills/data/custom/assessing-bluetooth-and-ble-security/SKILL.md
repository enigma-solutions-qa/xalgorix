---
name: assessing-bluetooth-and-ble-security
description: Assessing Bluetooth Classic and Bluetooth Low Energy (BLE) devices during authorized,
  attended engagements — device/service discovery, pairing and encryption posture, GATT enumeration,
  and insecure-characteristic checks — using BlueZ, Ubertooth and Crackle, with mandatory hardware
  verification and no attacks without a present operator and approval.
domain: cybersecurity
subdomain: wifi-bluetooth-security
tags:
- bluetooth
- ble
- wireless
- rf
- attended
version: '1.0'
author: Enigma Security specialist layer (C)
license: Apache-2.0
---

# Assessing Bluetooth and BLE Security

## When to Use

- During an authorized, ATTENDED assessment of a Bluetooth Classic or BLE device you own or are
  contracted to test.
- When the engagement profile is **C — Wi-Fi and Bluetooth Security** (the Wi-Fi half is covered
  by the penetration-testing wireless skills; this covers Bluetooth/BLE).

## Attended + hardware — read first

- **Attended-only.** A present operator is required. Do not run Bluetooth attacks headless or on
  a schedule.
- **Verify hardware first.** Confirm a usable adapter exists (`hciconfig`/`bluetoothctl list`; an
  Ubertooth for sniffing). If no capable radio is present, STOP and report the capability gap —
  never claim a hardware-dependent test ran when it did not.
- **Approval for active attacks.** Discovery and read-only GATT enumeration of your own device are
  the default; jamming, spoofing, MITM, or forced re-pairing require explicit human approval and a
  device you own. Do not touch third-party/nearby devices — RF is shared and scope is physical.
- Do not change host networking or enable a global RADIO posture to do this.

## Prerequisites (verify against the tool registry AND the radio)

- **BlueZ** (`bluetoothctl`, `hcitool`, `gatttool`/`btgatt-client`, `l2ping`): discovery, pairing,
  GATT.
- **Ubertooth** (`ubertooth-util`, `ubertooth-btle`): BLE sniffing/advertising capture (needs the
  Ubertooth hardware).
- **Crackle**: offline crack of BLE legacy-pairing (LE Legacy) captures to recover the key.
- Optional: `btmon` for HCI tracing.

## Methodology

### 1. Confirm radio + scope

```bash
bluetoothctl list           # adapters present?
hciconfig -a                # adapter state/version
```

Record adapter, BT version (Classic vs. LE support), and the exact device(s) in scope (address,
owner, model). No radio → stop.

### 2. Discovery

```bash
bluetoothctl scan on        # discover devices (Classic + LE)
# note address, name, class, RSSI, advertised services
```

For BLE, capture advertisements (with Ubertooth if present) to see advertised services and whether
the device is connectable/pairable, and whether it uses a static or random (resolvable) address.

### 3. Pairing + encryption posture

Establish the pairing method the device accepts: Just Works (no auth — a finding if it protects
anything sensitive), Passkey, Numeric Comparison, or OOB; and whether LE Secure Connections or the
weaker LE Legacy pairing is used. Legacy pairing is crackable offline from a captured pairing
exchange (step 5).

### 4. GATT enumeration (BLE)

```bash
gatttool -b <addr> --primary           # primary services
gatttool -b <addr> --characteristics   # characteristics + handles/properties
gatttool -b <addr> --char-read -a <handle>   # read a characteristic (your device)
```

Flag: characteristics readable/writable without authentication that expose or control sensitive
function; no encryption required on sensitive handles; debug/firmware/OTA characteristics exposed.

### 5. Sniffing + legacy-pairing crack (approval + your device)

```bash
ubertooth-btle -f -c capture.pcapng    # capture BLE traffic incl. a pairing exchange
crackle -i capture.pcapng              # recover LE Legacy key -> decrypt
```

A recovered key + decrypted traffic is a confirmed finding for LE Legacy devices. LE Secure
Connections (ECDH) is not crackable this way — report it as appropriately protected.

## Confirming Findings

- A device being discoverable/pairable is not itself a vulnerability; the finding is
  unauthenticated access to sensitive data/function, Just Works protecting something it shouldn't,
  or crackable legacy pairing demonstrated from a capture.
- Prove reads/writes against YOUR device with the actual handle + value as evidence.
- Distinguish "tool captured traffic" from "key recovered / sensitive characteristic controlled".

## Evidence Requirements

- Adapter + tool versions, the in-scope device identity, discovery output, GATT table, pairing
  method observed, and (if performed) the capture + crackle result — all for an owned device.

## Reporting

Manifest vocabulary (OK / NONZERO / TIMEOUT / SKIPPED). Separate: hardware present → tool executed
→ device enumerated → weakness found → weakness demonstrated. List what was skipped for missing
hardware/approval — a required part of an honest RF report.

## Known Limitations

- Entirely hardware-gated; without an adapter/Ubertooth nothing runs.
- Range and RF conditions affect capture reliability; report attempts vs. successes.
- LE Secure Connections resists the legacy-crack path; note it rather than implying weakness.
- Classic BT deep testing (e.g. BR/EDR) may need vendor tooling beyond BlueZ — note the gap.
