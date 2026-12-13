---
name: analyzing-android-apk-statically
description: Statically analyzing Android APKs during authorized mobile assessments — manifest and
  permission review, exported-component and intent surface, embedded secrets, networking/TLS and
  cleartext config, and insecure storage — using apktool, jadx and keytool, with dynamic/instrumented
  testing flagged as attended and device-dependent.
domain: cybersecurity
subdomain: mobile-application-security
tags:
- mobile
- android
- apk
- static-analysis
version: '1.0'
author: Enigma Security specialist layer (E)
license: Apache-2.0
---

# Analyzing Android APKs Statically

## When to Use

- During an authorized assessment of an Android app, given its APK (or AAB extracted to APKs).
- When the engagement profile is **E — Mobile Application Security**. Static analysis is unattended;
  dynamic/instrumented testing (Frida/Objection/Drozer) is ATTENDED-ONLY and needs a device/emulator.

## Scope — read first

- Analyze the **supplied** APK only; treat it as untrusted input to your tools (decode/decompile in
  a disposable dir; never install/run it as part of static analysis). Hash it first.
- Dynamic analysis, instrumentation, and traffic interception require a device and are a separate,
  attended step — do not claim instrumentation ran without a connected device.

## Prerequisites (verify against the tool registry)

- **apktool**: decode resources + `AndroidManifest.xml` + smali.
- **jadx** (`jadx`/`jadx-gui`): decompile DEX to readable Java.
- **keytool**/`apksigner`: signing scheme + certificate.
- Secret-scanning (profile I: gitleaks/trufflehog) over the decompiled source.
- For dynamic (attended): adb, Frida, Objection, Drozer, mitmproxy.

## Methodology

### 1. Preserve + unpack

```bash
sha256sum app.apk | tee app.sha256
apktool d -o app_src app.apk            # manifest + resources + smali
jadx -d app_java app.apk                 # decompiled Java for reading
apksigner verify --print-certs app.apk   # signature scheme (v1/v2/v3), cert
```

Record package name, versionCode/Name, minSdk/targetSdk (old target = weaker platform defaults),
and signing scheme (v1-only is weak).

### 2. Manifest + component surface

From `AndroidManifest.xml` flag: `android:debuggable="true"`, `allowBackup="true"`,
`usesCleartextTraffic="true"` / missing network-security-config, over-broad permissions, and
**exported** components (`exported="true"` or implicit via intent-filters) — exported
activities/services/receivers/providers are the external attack surface (intent injection,
unauthorized actions, provider data access). Note any custom permission with a weak protectionLevel.

### 3. Secrets + config

```bash
grep -rEn "api[_-]?key|secret|password|BEGIN .*PRIVATE KEY|AKIA[0-9A-Z]{16}" app_java app_src/res
gitleaks detect --no-git --source app_java   # if available
```

Flag hardcoded API keys/credentials/tokens, backend URLs, Firebase/cloud config, and signing or
encryption keys baked into the app. Check `res/values/strings.xml` and `assets/`.

### 4. Networking + TLS

Inspect the network-security-config and HTTP client setup: cleartext allowed, trust-all
`TrustManager`/`HostnameVerifier` (disabled cert validation), missing or improper certificate
pinning, and secrets sent in URLs. These are high-impact for a mobile client.

### 5. Storage + crypto usage

Look for world-readable/insecure file writes, sensitive data in SharedPreferences/SQLite without
encryption, logging of sensitive values, and weak crypto (ECB, hardcoded IV/keys, MD5/SHA1 for
security). Note WebView usage with `setJavaScriptEnabled` + `addJavascriptInterface` (RCE surface).

## Confirming Findings

- An exported component is a surface; the finding is a concrete unauthorized action/data access
  reachable through it — describe the intent/URI that would reach it (dynamic proof is the attended
  step). Hardcoded secrets are confirmed by quoting the value's location (redact the value itself).
- Distinguish "decompiled successfully" (tool working) from a demonstrated weakness.

## Evidence Requirements

- APK hash, versions/SDKs, signing scheme, the offending manifest entries/code locations, and (for
  secrets) the file+line with the value redacted.

## Reporting

Manifest vocabulary (OK / NONZERO / TIMEOUT / SKIPPED). Separate: static review done vs. dynamic
pending; tool executed → surface identified → weakness found → (dynamically) demonstrated. List what
needs a device (interception, runtime auth/session, instrumentation) as attended follow-up.

## Known Limitations

- Obfuscation (R8/ProGuard, packers) reduces decompilation quality — note reduced confidence.
- Native libraries (`.so`) need reverse-engineering (profile K) for depth.
- Static analysis can't confirm runtime behavior (auth flows, actual traffic, pinning efficacy) —
  those are the attended, device-dependent dynamic phase.
