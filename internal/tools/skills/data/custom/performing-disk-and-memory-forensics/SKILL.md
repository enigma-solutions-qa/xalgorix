---
name: performing-disk-and-memory-forensics
description: Performing disk, filesystem and memory forensics on supplied evidence during authorized
  DFIR work, using The Sleuth Kit, Plaso, Volatility 3, YARA, Binwalk and carving tools, with strict
  evidence preservation (work on verified copies, hash everything) and honest confidence bounds.
domain: cybersecurity
subdomain: forensics-dfir
tags:
- forensics
- dfir
- memory-analysis
- timeline
version: '1.0'
author: Enigma Security specialist layer (J)
license: Apache-2.0
---

# Performing Disk and Memory Forensics

## When to Use

- During an authorized investigation of supplied evidence: a disk image, a memory capture, a
  collection of files, or a suspicious artifact.
- When the engagement profile is **J — Digital Forensics and Incident Response**.
- To reconstruct what happened, when, and with what artifacts — not to guess.

## Evidence Integrity — read first

- **Never modify the original.** Work only on verified copies / forensic images. If given a
  device, image it read-only (write-blocker / `dd`/`ewfacquire` to a new file) before analysis;
  if given an image, copy it and analyze the copy.
- **Hash first, hash often.** Record `sha256` (and the acquisition hash if provided) before and
  after; a changed hash means the evidence was altered — stop and report it.
- **Preserve the chain.** Log every tool, command, timestamp and output location. Store outputs
  beside the evidence, never overwriting it.
- **Confidence is bounded by data.** State what the evidence supports and what it does not.
  Absence of an artifact is not proof of absence of activity.

## Prerequisites (verify against the live tool registry)

- **The Sleuth Kit** (`mmls`, `fls`, `icat`, `tsk_recover`): partition + filesystem analysis,
  file listing (incl. deleted), extraction.
- **Plaso** (`log2timeline`/`psort`): super-timeline from many artifact sources.
- **Volatility 3** (`vol`): memory analysis (processes, network, injection, etc.).
- **YARA**: pattern matching across files/memory for known indicators.
- **Binwalk / Foremost / Scalpel / Bulk Extractor**: carving and content extraction from raw
  images (and firmware).

Fall back to the tools present; never report a step as done when its tool was absent.

## Methodology

### 1. Preserve + identify

```bash
sha256sum evidence.img | tee evidence.sha256
mmls evidence.img                 # partition layout + offsets
fsstat -o <offset> evidence.img   # filesystem type, state, key metadata
```

Record image type, partitioning, filesystem(s), and the acquisition metadata if an E01/AFF
was supplied.

### 2. Filesystem analysis + recovery

```bash
fls -r -o <offset> evidence.img                 # recursive listing incl. deleted (* marks)
icat -o <offset> evidence.img <inode> > out.bin  # extract a specific file by inode
tsk_recover -o <offset> evidence.img ./recovered # bulk-recover allocated+unallocated
```

Focus on: user profile artifacts, temp/startup/scheduled-task locations, browser/download
history, recently modified or deleted files, and anything matching the lead you're chasing.

### 3. Timeline

```bash
log2timeline.py --storage-file timeline.plaso evidence.img
psort.py -o l2tcsv -w timeline.csv timeline.plaso
```

Build the super-timeline, then pivot to the window of interest. A timeline turns scattered
artifacts into a sequence you can reason about — anchor claims to timestamped events, and note
timezone and clock-skew caveats.

### 4. Carving (unallocated / raw)

```bash
binwalk -e evidence.img          # signatures + extraction (great for firmware too)
foremost -i evidence.img -o carved/   # header/footer carving by type
bulk_extractor -o bulk/ evidence.img  # emails, URLs, PII, PCAP fragments
```

Carving recovers content with no filesystem reference — label it as carved (reduced context:
no reliable path/timestamp) when reporting.

### 5. Memory (if a capture is supplied)

```bash
vol -f memory.raw windows.info               # identify profile/build
vol -f memory.raw windows.pslist             # processes
vol -f memory.raw windows.pstree             # parent/child (spot injected/hollowed)
vol -f memory.raw windows.netscan            # connections/listeners
vol -f memory.raw windows.malfind            # injected/executable private memory
vol -f memory.raw windows.cmdline            # process command lines
# Linux captures: linux.pslist / linux.bash etc.
```

Correlate suspicious processes with their command lines, network activity, and on-disk
artifacts from the timeline.

### 6. Known-indicator matching

```bash
yara -r rules.yar ./recovered     # match files
vol -f memory.raw yarascan.YaraScan --yara-file rules.yar   # match memory
```

Use provided/engagement YARA rules to flag known-bad; a match is a lead to confirm, not an
automatic verdict.

## Confirming Findings (avoid overreach)

- Corroborate across sources: a timeline event + the matching process in memory + the file on
  disk is a strong, confirmed narrative; a single artifact is a lead.
- Distinguish "artifact present" from "action performed by a specific user with intent" —
  forensic certainty requires sufficient, corroborating data. Say so when it's missing.
- Note anti-forensics (wiped logs, timestomping, deleted histories) explicitly rather than
  concluding "nothing happened".

## Evidence Requirements

- Hashes (before/after), tool versions, exact commands, and output locations.
- The timeline slice, recovered/carved files (hashed), memory plugin outputs, and YARA matches
  that support each conclusion.
- Per finding: the artifacts, the timestamps, the corroboration, and the confidence level.

## Reporting

Use the manifest vocabulary (OK / NONZERO / TIMEOUT / SKIPPED). Separate: tool installed →
executed → artifact analyzed → event reconstructed → conclusion corroborated. List what the
evidence could NOT establish and why (missing memory capture, wiped logs, unsupported
filesystem), so the report is honest about its limits.

## Known Limitations

- Conclusions are bounded by the evidence provided; no capture = no memory analysis.
- Encrypted volumes need the key/credential; without it, note the limitation.
- Timeline accuracy depends on clock integrity; flag skew/timezone assumptions.
- This discipline investigates; it does not attribute to a named human without corroborating,
  out-of-band evidence.
