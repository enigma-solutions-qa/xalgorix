// Per-test-type starting prompts for the New Scan "Custom instruction" field.
//
// These are UI-only convenience templates: generic, editable starting points
// the operator drops into the (fully editable) Custom Instruction textarea so
// a focused scan begins from a strong, structured prompt instead of a blank
// box. They do NOT drive engine behaviour — the methodology phases carry their
// own canonical instructions in internal/methodology; this map only pre-fills
// operator free text.
//
// Keyed by canonical methodology phase id (see @/methodology-phases.json,
// generated from internal/methodology/registry.go). Templates exist for the
// 19 vulnerability "test type" phases only — the three non-test phases
// (1 Deep Reconnaissance, 20 Exploit Verification, 22 Final Report) are
// deliberately omitted, so the picker offers exactly the 19 test types.
//
// Each template follows the same shape: WHAT to test, WHERE (generic
// endpoint/param hints — never a specific target's routes), HOW to CONFIRM a
// hit (a differential or PoC, not just a probe), and WHAT to skip. Keep them
// target-agnostic; the operator adds target specifics after inserting.

import { PHASES } from "@/components/phase-progress";

export const PHASE_INSTRUCTION_TEMPLATES: Record<number, string> = {
  // 2 — Manual Vulnerability Discovery
  2: `Hunt for anomalies no scanner flags: undocumented or hidden parameters (fuzz parameter names and compare responses), exposed secrets and dev artifacts (.git, .env, backups, swap files, source maps, keys in JS), verbose errors and stack traces, and stray debug or admin surfaces. Diff responses while toggling one variable at a time (parameter present/absent, auth/no-auth, header on/off) and chase any status, length, timing, or content delta. Confirm by showing the concrete exposed value or the reproducible differential — not just a suspicious response. Prioritize unauthenticated surface and anything leaking internals. Skip ordinary 404s, static assets, and purely cosmetic differences.`,

  // 3 — Directory & File Discovery
  3: `Enumerate hidden content: run targeted wordlist passes against each discovered directory, respecting the target's observed naming conventions and extensions. Look for backups (.bak, ~, .old, .zip, .sql), VCS metadata (.git/, .svn/), config files (.env, web.config, settings), admin/debug paths, and source or build artifacts. Request promising paths directly and confirm with the actual sensitive content (readable source, credentials, a directory listing) — a bare 200 is not a finding. Recurse into newly found directories. Skip known static-asset trees and throttle to avoid hammering. Report each exposed file with its exact URL and what it leaks.`,

  // 4 — CORS & Cookie Analysis
  4: `Examine cross-origin policy and cookie security. CORS: replay requests with varied Origin values (an arbitrary origin, null, a subdomain, prefix/suffix tricks) and check whether Access-Control-Allow-Origin reflects them while Access-Control-Allow-Credentials is true — confirm by showing an attacker origin receiving credentialed data. Cookies: flag session cookies missing Secure, HttpOnly, or SameSite, overly broad Domain/Path scope, and SameSite=None without cause. Confirm real impact (CSRF exposure, token theft) rather than just listing attributes. Skip cookies with no security relevance and non-credentialed CORS endpoints that serve public data.`,

  // 5 — Authentication & Session Testing
  5: `Attack authentication and session handling. Test login for user enumeration (response or timing differences), weak lockout and rate limits, and credential-stuffing exposure; probe password reset for token predictability, host-header poisoning, and token reuse or non-expiry; test MFA/OTP for bypass, brute force, and skip-the-step flaws. Inspect session tokens and JWTs for weak signing (alg:none, HS/RS confusion, guessable secrets), missing expiry, and fixation (session not rotated on login). Confirm with a concrete bypass or a forged token that reaches an authenticated resource. Prioritize unauthenticated flows. Skip pure password-policy nits unless they enable a real bypass.`,

  // 6 — Injection Testing
  6: `Focus on injection (SQLi, NoSQLi, OS command, SSTI, LDAP, CRLF, XSS). Enumerate every parameter, header, and JSON field that reaches a backend query, template, or command. For each: baseline, then a single breaking char (' " }} ; \`) looking for errors, timing shifts, or reflection; confirm with a differential payload (UNION or boolean/time-based for SQLi, arithmetic like {{7*7}} for SSTI, out-of-band for blind cases) before reporting. Hit unauthenticated endpoints first. Register each confirmed injection as a finding with the exact request. Skip static assets and pure client-side routes.`,

  // 7 — SSRF / Server-Side Request & XML External Entity Testing
  7: `Test every input that could make the server fetch a URL or parse XML: url/uri/callback/webhook/image/pdf/import fields, redirects, and file or XML uploads. SSRF: point the value at an out-of-band (OAST) host and at internal targets (127.0.0.1, 169.254.169.254 metadata, internal hostnames); confirm with an out-of-band callback or a response proving internal access, and test bypasses (IP encodings, open redirects, DNS rebinding). XXE: submit XML with external or parameter entities and confirm via file read or an OAST hit. Prefer blind/OAST verification. Skip inputs that never reach a server-side fetcher or parser.`,

  // 8 — IDOR & Broken Access Control
  8: `Prove authorization gaps, ideally with two identities. Enumerate object references (numeric, UUID, or slug ids in path, query, body, and headers) and replay account A's requests using account B's session — a successful read or write of A's object confirms BOLA/IDOR. Test function-level access by calling admin or privileged endpoints as a low-privilege user, and force-browse to hidden actions. Test mass assignment by adding fields like role, isAdmin, or owner to writes. Confirm with the exact cross-user or privilege-crossing request and the data it returns. Skip endpoints that correctly answer 401/403 with no bypass.`,

  // 9 — API & GraphQL Testing
  9: `Exercise the structured API surface. REST: test verb tampering (GET vs POST/PUT/DELETE), content-type confusion, missing object-level authorization (see IDOR), and undocumented or older-version endpoints. GraphQL: attempt introspection to map the schema, then abuse batching and aliases for brute force and rate-limit bypass, deeply nested queries for DoS, and mutations lacking authorization. Confirm with a request that returns data or performs an action the caller should not have, and watch for excessive data exposure in responses. Prioritize mutations and anything returning other users' data. Skip well-scoped public read endpoints.`,

  // 10 — File Upload Testing
  10: `Map every upload surface (avatars, documents, imports, image/PDF processors) and the full pipeline: upload, parse, convert, preview, retrieve. Test content-type, extension, and magic-byte mismatches, double extensions, path traversal in filenames, and polyglots; try server-parsed or executable types (.php, .jsp, .svg, .html) and oversized or malformed files. Confirm with a retrieval that executes or renders the payload (stored XSS via SVG/HTML, code execution, or reading the file back from an unexpected path) — trace where files are stored and served. Skip uploads that are validated and served inert from an isolated origin with no processing.`,

  // 11 — Deserialization & RCE
  11: `Look for server-side deserialization and code-execution primitives. Identify serialized blobs (Java rO0 base64, PHP O:, .NET ViewState, Python pickle, Ruby or Node formats) in cookies, parameters, and bodies; probe with gadget-chain or crafted payloads and confirm via an out-of-band callback or observable command execution. Hunt template/eval sinks, unsafe file includes, and known-vulnerable components with public exploits. Always confirm with a benign PoC (DNS/HTTP callback, a sleep, or a unique marker) — never a destructive payload. Prioritize unauthenticated entry points. Skip client-only serialization the server never trusts.`,

  // 12 — Race Conditions & Business Logic
  12: `Attack the application's rules, not just its code. Map multi-step workflows (checkout, transfer, redeem, apply) and test state-machine abuse: skipping steps, replaying or reordering requests, and reusing single-use tokens. Test concurrency races by firing parallel requests at limited actions (coupon redemption, balance withdrawal, voting) to double-spend. Manipulate values and assumptions: negative or overflow quantities, price and currency tampering, and trust-boundary fields sent by the client. Confirm with the concrete outcome (balance gained, limit bypassed, item obtained free). Skip flows with correct server-side enforcement and no observable abuse.`,

  // 13 — Subdomain Takeover
  13: `Find dangling DNS that points to unclaimed third-party resources. Enumerate subdomains and resolve each; flag CNAME or NS records aimed at deprovisioned services (cloud storage buckets, CDNs, PaaS or SaaS pages) that return a takeover fingerprint such as NoSuchBucket or an unclaimed-host banner. Confirm claimability by matching the provider's documented fingerprint — do NOT actually claim or register the resource; report the exact subdomain, the dangling target, and the provider. Also note dangling records that enable scoped cookie or content attacks. Skip subdomains that resolve to live, controlled infrastructure.`,

  // 14 — Open Redirect Testing
  14: `Test redirect parameters (url, next, return, returnTo, dest, destination, continue, callback, redirect) across login, logout, and navigation flows. Set the value to an external attacker domain and check for a 3xx Location or a client-side redirect off-site; defeat weak validators with bypasses (//evil.com, https:evil.com, allowed-host.attacker.com, @ tricks, CRLF, encoded variants). Confirm with the response that actually redirects off-domain, and flag any that leak tokens or codes in the process (especially OAuth redirect_uri). Skip redirects constrained to a same-origin allowlist with no working bypass.`,

  // 15 — Email Security Testing
  15: `Where email is in scope, test mail-related workflows and posture. Probe sign-up, invite, reset, and notification flows for header injection (CRLF into subject or recipient), content and link injection into outbound mail, and token reuse or host-header-driven link poisoning. Check SPF, DKIM, and DMARC posture for spoofability and any exposed mail services. Confirm with a delivered or observable artifact (an injected header, an attacker-controlled link in the message, or a spoofed message passing checks) rather than just a missing DNS record. Do not send mail to uninvolved third parties. Skip findings with no deliverable impact.`,

  // 16 — Cloud & Infrastructure
  16: `Test cloud and infrastructure exposure tied to the target. Probe for public or misconfigured object storage (listable or writable buckets), exposed metadata endpoints (reachable via SSRF at 169.254.169.254), cloud credentials or keys leaked in responses or JS, and open management or CI surfaces (dashboards, registries, the k8s API, exposed Docker). Confirm with the actual listing, a readable object, a returned credential, or the metadata response — proof of access, not just reachability. Only touch infrastructure that clearly belongs to the in-scope target. Skip shared third-party CDNs and anything outside scope.`,

  // 17 — WebSocket Testing
  17: `Test WebSocket endpoints. Check the handshake for missing Origin validation (connect from a foreign origin) and whether authentication and authorization are enforced per-connection and per-message. Replay and tamper with messages to reach other users' data or privileged actions — authorization applied only at connect time is a common gap. Inject payloads into message fields that reach sinks (XSS on render, injection server-side). Confirm with a cross-origin or cross-user message exchange that returns data or performs an action. Skip endpoints that correctly authenticate each message and reject foreign origins.`,

  // 18 — CMS-Specific Testing
  18: `Only when a CMS is fingerprinted, pivot into its ecosystem. Identify the platform and version, then enumerate installed themes, plugins, and modules with their versions and map each to known CVEs and misconfigurations. Check default and admin endpoints (wp-admin, user enumeration via author archives or the REST API, xmlrpc, installer pages), exposed config or backup files, and weak or default credentials. Confirm with version-matched exploitation or the exposed resource, not just a version fingerprint. Do not run destructive plugin exploits. Skip generic application testing already covered by other phases.`,

  // 19 — Broken Link Hijacking & Content Spoofing
  19: `Find trusted references the target no longer controls. Crawl pages for external links and script, iframe, or image sources and social handles that point to expired domains, unclaimed accounts, or dead CDNs an attacker could register and serve from — flag each with its source page and the unclaimed target (do not register it). Separately, test content spoofing and text injection where user-controlled input is rendered as trusted page content (error pages reflecting input, unvalidated banners) and could power convincing phishing. Confirm with the exact injected or rendered output. Skip live, controlled references and purely cosmetic reflections with no spoofing value.`,

  // 21 — Novel Vulnerability Discovery
  21: `After the standard lanes settle, hunt application-specific flaws unique to this target's logic and tech stack. Chain lower-severity observations into real impact (an info leak feeding an IDOR, a redirect feeding token theft). Probe unusual features, custom protocols, and undocumented behavior that generic classes miss, and revisit anomalies noted earlier in the scan. Stay bounded: pursue concrete, evidence-backed hypotheses rather than open-ended fuzzing, and confirm each with a reproducible PoC and the exact requests. Skip rehashing already-reported issues and speculative findings with no evidence.`,
};

// One picker option per test type, in canonical phase order. Names are drawn
// from the single source of truth (PHASES) so they never drift from the
// methodology registry; an option exists only where a template is defined
// (the 19 test-type phases).
export type InstructionTemplateOption = {
  id: number;
  name: string;
  template: string;
};

export const INSTRUCTION_TEMPLATE_OPTIONS: InstructionTemplateOption[] = PHASES.filter(
  (p) => PHASE_INSTRUCTION_TEMPLATES[p.id] !== undefined,
).map((p) => ({
  id: p.id,
  name: p.name,
  template: PHASE_INSTRUCTION_TEMPLATES[p.id],
}));
