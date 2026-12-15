---
name: analyzing-pdf-and-document-structure
description: Analyzing PDFs and office documents for structural anomalies, embedded files, JavaScript
  and launch actions, metadata, and malformed objects during authorized reviews, using qpdf, pdfid,
  pdf-parser, ExifTool and peepdf, strictly on supplied/controlled artifacts and without generating
  or weaponizing malicious documents.
domain: cybersecurity
subdomain: document-security
tags:
- document-security
- pdf
- malware-triage
- metadata
version: '1.0'
author: Enigma Security specialist layer (G)
license: Apache-2.0
---

# Analyzing PDF and Document Structure

## When to Use

- During an authorized review of a supplied document (a sample, an email attachment the owner
  provided, a file from an engagement's collection).
- When the engagement profile is **G — PDF and Document Security**.
- To answer: is this document structurally suspicious, does it carry active content
  (JavaScript / launch / embedded files), and what does its metadata reveal?

## Benign-Only — read first

- **Analysis only.** This discipline inspects artifacts. It does NOT create, obfuscate, or
  weaponize malicious documents, generate reverse shells, or produce AV/EDR evasion payloads.
  If asked to build an offensive document, decline and state this restriction.
- Work on **supplied/controlled artifacts** only. Do not fetch arbitrary documents from the
  internet as part of "testing".
- Treat every sample as potentially hostile input to *your* tools: never open it in a GUI
  reader or execute it; parse it with CLI tools in a disposable working directory. Compute and
  record a hash before touching it.

## Prerequisites (verify against the live tool registry)

- **pdfid**: fast triage — counts objects, streams, JS, launch/openaction, embedded files.
- **pdf-parser**: deep object inspection, stream decoding, following references.
- **qpdf**: structural normalization/linearization and repair; reveals object structure.
- **ExifTool**: metadata across PDF and Office formats (author, producer, timestamps, tools).
- **peepdf**: interactive/scriptable PDF analysis incl. JS extraction and shellcode heuristics.
- For OOXML (docx/xlsx/pptx): they are ZIP containers — `unzip -l` + inspect XML/relationships
  and any `vbaProject.bin` (macros). `oletools` (olevba/oleid) if present.

## Methodology

### 1. Preserve + triage

```bash
sha256sum sample.pdf | tee sample.sha256       # evidence integrity first
pdfid sample.pdf                                # one-screen risk triage
```

`pdfid` flags the high-signal keywords. Non-zero counts for these warrant investigation:
`/JS` `/JavaScript` (embedded script), `/OpenAction` `/AA` (runs on open/events),
`/Launch` (launches a program/command), `/EmbeddedFile` (carried payloads/files),
`/URI` (callouts), `/RichMedia` `/Flash`, `/AcroForm`, `/XFA`, and `/ObjStm` (object streams
that can hide the above from naive scanners). An entropy or "mismatch" note (e.g. `/Page`
count vs. obfuscation) is a flag, not a verdict.

### 2. Follow the active content

```bash
pdf-parser --search JavaScript sample.pdf         # locate JS objects
pdf-parser --object <n> --filter --raw sample.pdf # decode a specific stream
pdf-parser --search OpenAction sample.pdf         # what fires automatically
peepdf -f sample.pdf                               # scripted/interactive deep dive
```

For each active element establish: what triggers it (open, page, form action), what it does
(extract the decoded JS / the `/Launch` target / the embedded file), and whether it is
obfuscated (hex/oct escapes, `String.fromCharCode`, split strings, `eval`/`unescape`). Extract
embedded files to the disposable dir and hash them — do not run them.

### 3. Metadata

```bash
exiftool sample.pdf      # producer/creator tool, author, create/modify dates, XMP
```

Metadata often tells the real story: the producing tool (a known maldoc builder vs. a normal
authoring app), inconsistent/implausible timestamps, leftover author/template paths, or a
mismatch between the `/Producer` and the document's claimed origin.

### 4. Structure + malformation

```bash
qpdf --check sample.pdf                      # structural validity / damage
qpdf --qdf --object-streams=disable sample.pdf decoded.pdf   # expand to readable form
```

Look for: broken/overlapping xref, multiple incremental updates hiding earlier content,
objects outside the xref, streams whose declared `/Length` disagrees with content, and
object-stream packing used to conceal keywords. Malformation that still renders is a classic
evasion signal.

### 5. Office / OOXML

```bash
unzip -l sample.docx                          # list parts
# inspect [Content_Types].xml, word/document.xml, word/_rels/*, and any word/vbaProject.bin
olevba sample.docm 2>/dev/null || true        # extract/deobfuscate VBA macros if oletools present
```

Flag: auto-exec macro entry points (`AutoOpen`/`Document_Open`/`Workbook_Open`), external
relationships/remote templates (`attachedTemplate`, remote `oleObject`), DDE fields, and
embedded objects.

## Confirming Findings (avoid false positives)

- A document *having* JavaScript or a form is not by itself malicious — many legitimate PDFs
  do. The finding is the **behavior**: auto-executing script, a `/Launch` to a shell/command,
  an embedded executable, obfuscation hiding intent, or a remote callout to an unexpected host.
- Quote the decoded artifact (the actual JS / target / URL) as evidence, not just the pdfid
  keyword count.
- Distinguish a *tool detecting* active content (the tool working) from a *confirmed malicious
  capability*.

## Evidence Requirements

- Sample hash(es) and tool versions.
- pdfid/pdf-parser/peepdf output, extracted-and-hashed embedded files, decoded JS/actions,
  ExifTool metadata, and qpdf structural notes.
- Per finding: the object/stream, the trigger, the decoded behavior, and the risk.

## Reporting

Use the manifest vocabulary (OK / NONZERO / TIMEOUT / SKIPPED). Separate: tool installed →
executed → structure analyzed → suspicious element found → malicious capability confirmed.
List what was not assessed (e.g. encrypted document without a supplied password, a format no
installed tool handles) so coverage is honest.

## Known Limitations

- Encrypted/password-protected documents can't be analyzed without the supplied password.
- Dynamic/sandbox detonation is out of scope for this benign-only discipline — recommend a
  dedicated malware sandbox for behavioral confirmation and never execute the sample here.
- Static analysis can miss server-side or staged payloads fetched only at open time; note the
  callout and recommend network-level follow-up.
