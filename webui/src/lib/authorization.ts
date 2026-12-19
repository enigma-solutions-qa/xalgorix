// Scan authorization — the client side of the server's launch validation.
//
// POST /api/scan accepts an optional `authorization: {authorized_by,
// attestation}`. The server (internal/web/scan_engagement.go, planScanEngagement)
// is the authority: it turns that into an active engagement whose scope is the
// request's own targets, and the typed capability gate refuses anything that is
// not purely passive unless the scan runs under one. This module only mirrors the
// server's rules so an operator hears about a problem before the round trip:
//
//   - both fields are required once an authorization is given at all;
//   - authorized_by <= 200 and attestation <= 1000 (the server counts UTF-8
//     BYTES after cleaning, so this does too);
//   - control characters become spaces and runs of whitespace collapse, exactly
//     like the server's cleanAuditText, so what is checked here is what is stored;
//   - an authorization is never stored with a saved scan (save_only) — the server
//     answers 400;
//   - the optional page-dependency hosts (`page_hosts`) are exact host names with
//     an optional port, at most 20: the same reading as the server's
//     engagement.NormalizePageHosts, with the same words for each refusal.
//
// Anything the server still rejects is shown as the server wrote it (see
// serverErrorText in api/client.ts). The helpers here are pure on purpose: no
// React, no path aliases, so they can be unit-tested with plain `node --test`.

export const MAX_AUTHORIZED_BY = 200;
export const MAX_ATTESTATION = 1000;
/** The most page-dependency hosts one scan may list (engagement.MaxPageHosts). */
export const MAX_PAGE_HOSTS = 20;

/** The body of `authorization` in POST /api/scan. */
export interface ScanAuthorization {
  authorized_by: string;
  attestation: string;
  /**
   * Page-dependency hosts: hosts the scan's browser may connect to when a page
   * asks for them. They are not targets, and no tool may be aimed at one. Left
   * out when none is listed.
   */
  page_hosts?: string[];
}

export interface AuthorizationDraft {
  authorizedBy: string;
  attestation: string;
  /** The page-dependency hosts as typed: one per line (a comma also separates). */
  pageHosts: string;
}

export const EMPTY_AUTHORIZATION: AuthorizationDraft = {
  authorizedBy: "",
  attestation: "",
  pageHosts: "",
};

export type AuthorizationField = "authorized_by" | "attestation" | "page_hosts";

export type AuthorizationCheck =
  | { ok: true; value: ScanAuthorization }
  | { ok: false; field: AuthorizationField; message: string };

/**
 * The execution modes that act on the target and so need an authorization.
 * "passive" never does, and "" (profile default) sends none: the server floors
 * only an explicit "passive", and an unauthorized scan simply runs without the
 * typed active capabilities.
 */
export function modeNeedsAuthorization(mode: string | null | undefined): boolean {
  return mode === "active" || mode === "approval" || mode === "attended";
}

// Whitespace as Go's unicode.IsSpace sees it (what strings.Fields splits on).
// JS `\s` differs at the edges (it includes U+FEFF and not U+0085), so spell it out.
const GO_SPACE = /[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+/;

/**
 * Mirror of the server's cleanAuditText (without its truncation): control
 * characters (< 0x20, 0x7f) become spaces, whitespace runs collapse to one space
 * and the ends are trimmed.
 */
export function cleanAuditText(s: string): string {
  let mapped = "";
  for (const ch of s) {
    const c = ch.codePointAt(0) ?? 0;
    mapped += c < 0x20 || c === 0x7f ? " " : ch;
  }
  return mapped.split(GO_SPACE).filter(Boolean).join(" ");
}

/** Length of s in UTF-8 bytes — how the server measures the caps. */
export function utf8Length(s: string): number {
  return new TextEncoder().encode(s).length;
}

/** Bytes used by a field after cleaning, for the live counter. */
export function usedBytes(s: string): number {
  return utf8Length(cleanAuditText(s));
}

/** The server's refusal of an authorization on a saved scan (planScanEngagement). */
export const SAVED_SCAN_MESSAGE =
  "authorization is not stored with a saved scan: start the scan with the authorization instead of saving it";

/** True when the operator typed anything into an authorization field. */
export function hasAuthorizationText(d: AuthorizationDraft): boolean {
  return (
    cleanAuditText(d.authorizedBy) !== "" ||
    cleanAuditText(d.attestation) !== "" ||
    splitPageHosts(d.pageHosts ?? "").length > 0
  );
}

function tooLong(label: string, used: number, max: number): string {
  return `${label} is too long: ${used} of ${max} allowed (counted in UTF-8 bytes — plain text is one byte per character).`;
}

/**
 * Validate a draft the way the server will. Returns the exact payload to send
 * (cleaned, so what is recorded is what was checked) or the first problem with
 * the field it belongs to.
 */
export function checkAuthorization(d: AuthorizationDraft): AuthorizationCheck {
  const by = cleanAuditText(d.authorizedBy);
  const att = cleanAuditText(d.attestation);
  if (by === "") {
    return {
      ok: false,
      field: "authorized_by",
      message: "Authorized by is required: name the person or team who authorized this test.",
    };
  }
  if (att === "") {
    return {
      ok: false,
      field: "attestation",
      message:
        "Authorization reference is required: give the ticket, rules-of-engagement document or written approval it rests on.",
    };
  }
  const byLen = utf8Length(by);
  if (byLen > MAX_AUTHORIZED_BY) {
    return {
      ok: false,
      field: "authorized_by",
      message: tooLong("Authorized by", byLen, MAX_AUTHORIZED_BY),
    };
  }
  const attLen = utf8Length(att);
  if (attLen > MAX_ATTESTATION) {
    return {
      ok: false,
      field: "attestation",
      message: tooLong("Authorization reference", attLen, MAX_ATTESTATION),
    };
  }
  const pages = checkPageHosts(d.pageHosts ?? "");
  if (!pages.ok) {
    return {
      ok: false,
      field: "page_hosts",
      message: `Page-dependency hosts: ${pages.message}`,
    };
  }
  const value: ScanAuthorization = { authorized_by: by, attestation: att };
  if (pages.hosts.length > 0) value.page_hosts = pages.hosts;
  return { ok: true, value };
}

/**
 * Where a refusal the server sent belongs in the Authorization section: the
 * page-dependency field, the section as a whole (field null), or nowhere in it
 * (null) when the refusal is about something else.
 */
export function authorizationServerError(
  text: string,
): { field: AuthorizationField | null; message: string } | null {
  if (/^authorization page_hosts\b/i.test(text)) return { field: "page_hosts", message: text };
  if (/^authorization\b/i.test(text)) return { field: null, message: text };
  return null;
}

/**
 * What a launch is allowed to send, decided in one place.
 *
 *   - authorization not applicable (passive / profile default / passive floor):
 *     send nothing;
 *   - a saved scan (`saveOnly`) carries none: if the operator typed an
 *     authorization the server would 400, so refuse here with its message;
 *   - otherwise both fields must validate.
 */
export type LaunchAuthorization =
  | { ok: true; authorization?: ScanAuthorization }
  | { ok: false; field: AuthorizationField | null; message: string };

export function authorizationForLaunch(opts: {
  /** The Authorization section applies to this launch (mode + intensity). */
  applies: boolean;
  draft: AuthorizationDraft;
  saveOnly: boolean;
}): LaunchAuthorization {
  const { applies, draft, saveOnly } = opts;
  if (!applies) return { ok: true };
  if (saveOnly) {
    if (hasAuthorizationText(draft)) {
      return { ok: false, field: null, message: SAVED_SCAN_MESSAGE };
    }
    return { ok: true };
  }
  const check = checkAuthorization(draft);
  if (!check.ok) return check;
  return { ok: true, authorization: check.value };
}

// ---- page-dependency hosts -------------------------------------------------
//
// Mirror of the server's engagement.NormalizePageHosts
// (internal/engagement/pagehosts.go). An entry is one exact DNS host name with an
// optional port: a bare name allows the web ports 80 and 443, "name:port" allows
// that port only. No wildcard, no "domain:", no URL, path or user name, no
// address, no non-ASCII name (write its xn-- form). The server also refuses a
// host the scope already holds as a target; that check needs the scope matcher
// and stays with the server, whose words are shown under the field.

const MAX_PAGE_HOST_LEN = 253;
const MAX_PAGE_HOST_LABEL_LEN = 63;
const PAGE_HOST_NAME =
  /^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$/;

// scopeguard.IsNetworkURLScheme: a client reads "http:80" as a URL, not as the
// host "http" on port 80, so a host with one of these names cannot be listed.
const NETWORK_URL_SCHEMES = new Set([
  "http", "https", "ws", "wss", "ftp", "ftps", "gopher", "gophers", "dict", "imap", "imaps",
  "ldap", "ldaps", "mqtt", "mqtts", "pop3", "pop3s", "rtsp", "scp", "sftp", "smb", "smbs",
  "smtp", "smtps", "telnet", "tftp",
]);

const GO_SPACE_ENDS =
  /^[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+|[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+$/g;

/** Go's strings.TrimSpace. */
function goTrimSpace(s: string): string {
  return s.replace(GO_SPACE_ENDS, "");
}

const GO_SHORT_ESCAPES: Record<number, string> = {
  0x07: "\\a",
  0x08: "\\b",
  0x0c: "\\f",
  0x0a: "\\n",
  0x0d: "\\r",
  0x09: "\\t",
  0x0b: "\\v",
};

/** Go's strconv.Quote: how the server shows an entry in a refusal. */
function goQuote(s: string): string {
  let out = '"';
  for (const ch of s) {
    const c = ch.codePointAt(0) ?? 0;
    if (ch === '"' || ch === "\\") {
      out += "\\" + ch;
    } else if (c >= 0x20 && c < 0x7f) {
      out += ch;
    } else if (c >= 0xd800 && c <= 0xdfff) {
      out += "\ufffd"; // a lone surrogate reaches the server as U+FFFD
    } else if (c > 0x7f && /^[\p{L}\p{M}\p{N}\p{P}\p{S}]$/u.test(ch)) {
      out += ch; // printable, as unicode.IsPrint has it
    } else if (GO_SHORT_ESCAPES[c]) {
      out += GO_SHORT_ESCAPES[c];
    } else if (c < 0x20 || c === 0x7f) {
      out += "\\x" + c.toString(16).padStart(2, "0");
    } else if (c < 0x10000) {
      out += "\\u" + c.toString(16).padStart(4, "0");
    } else {
      out += "\\U" + c.toString(16).padStart(8, "0");
    }
  }
  return out + '"';
}

/** scopeguard.LooksNumericIPv4: every label is a decimal or 0x number. */
function looksNumericIPv4(host: string): boolean {
  if (host === "") return false;
  return host.split(".").every((label) => /^(0[xX][0-9a-fA-F]*|[0-9]+)$/.test(label));
}

type PageHostParse = { ok: true; entry: string } | { ok: false; message: string };

/** The server's parsePageHost: one entry, or what is wrong with it. */
function parsePageHost(raw: string): PageHostParse {
  const fail = (message: string): PageHostParse => ({ ok: false, message });
  const typed = goTrimSpace(raw);
  const shown = goQuote(typed);
  if (typed === "") return fail("an entry is empty");
  if (utf8Length(typed) > MAX_PAGE_HOST_LEN + ":65535".length) {
    return fail("an entry is longer than a host name can be");
  }
  // Before lower-casing, as on the server: Unicode case mapping never decides
  // what an entry means.
  if (/[^\x00-\x7f]/.test(typed)) {
    return fail(
      `${shown} has non-ASCII characters: write the name as the browser requests it (its xn-- form)`,
    );
  }
  const s = typed.toLowerCase();
  if (s.includes("://")) {
    return fail(`${shown} is a URL: write the host name only, such as cdn.example.net`);
  }
  if (/[*?]/.test(s)) {
    return fail(`${shown} is a pattern: each host is named exactly, wildcards are not accepted`);
  }
  if (s.startsWith("domain:")) {
    return fail(`${shown} names a whole domain: each host is named exactly`);
  }
  if (/[/\\#@]/.test(s)) {
    return fail(`${shown} is not a host name: write the host only, without a path or a user name`);
  }
  if (/[[\]]/.test(s)) {
    return fail(`${shown} is an address: a page-dependency host is given by name`);
  }
  if (s.split(":").length > 2) {
    return fail(`${shown} is not a host name: write the host, or host:port`);
  }

  let host = s;
  let port = "";
  const colon = s.indexOf(":");
  if (colon >= 0) {
    host = s.slice(0, colon);
    port = s.slice(colon + 1);
    // A plain decimal number from 1 to 65535: no sign, no leading zero.
    if (!/^[1-9][0-9]{0,4}$/.test(port) || Number(port) > 65535) {
      return fail(`${shown} has an invalid port: use a number from 1 to 65535`);
    }
  }
  if (host.endsWith(".")) host = host.slice(0, -1);
  if (host === "") return fail(`${shown} names no host`);
  if (host.length > MAX_PAGE_HOST_LEN) return fail("an entry is longer than a host name can be");
  if (looksNumericIPv4(host)) {
    return fail(`${shown} is an address: a page-dependency host is given by name`);
  }
  if (host.split(".").some((label) => label.length > MAX_PAGE_HOST_LABEL_LEN)) {
    return fail(
      `${shown} is not a host name: a part between dots is longer than ${MAX_PAGE_HOST_LABEL_LEN} characters`,
    );
  }
  if (!PAGE_HOST_NAME.test(host)) {
    return fail(`${shown} is not a host name: use letters, digits, hyphens and dots only`);
  }
  if (NETWORK_URL_SCHEMES.has(host)) return fail(`${shown} cannot be read as one host name`);
  return { ok: true, entry: port === "" ? host : `${host}:${port}` };
}

export type PageHostsCheck = { ok: true; hosts: string[] } | { ok: false; message: string };

/**
 * Mirror of the server's NormalizePageHosts: the list in the form it is stored
 * (lower case, no trailing dot, blanks and duplicates dropped, order kept), or
 * the first problem in the server's own words.
 */
export function normalizePageHosts(raw: string[]): PageHostsCheck {
  const hosts: string[] = [];
  for (const r of raw) {
    if (goTrimSpace(r) === "") continue;
    const p = parsePageHost(r);
    if (!p.ok) return p;
    if (!hosts.includes(p.entry)) hosts.push(p.entry);
  }
  if (hosts.length > MAX_PAGE_HOSTS) {
    return {
      ok: false,
      message: `${hosts.length} hosts are listed and at most ${MAX_PAGE_HOSTS} are accepted`,
    };
  }
  return { ok: true, hosts };
}

/**
 * The entries of the field as typed: one host per line, and a comma separates
 * too. Nothing else does, so "cdn example.net" stays one entry and is refused
 * instead of becoming two hosts.
 */
export function splitPageHosts(text: string): string[] {
  return text
    .split(/[\r\n,]+/)
    .map(goTrimSpace)
    .filter((entry) => entry !== "");
}

/** Validate the page-dependency field as typed. */
export function checkPageHosts(text: string): PageHostsCheck {
  return normalizePageHosts(splitPageHosts(text));
}

/** The explicit port of a stored page-dependency entry, or "" for the web ports. */
export function pageHostPort(entry: string): string {
  const colon = entry.indexOf(":");
  return colon >= 0 ? entry.slice(colon + 1) : "";
}

// ---- scope preview ---------------------------------------------------------

/**
 * The explicit port a target names ("host:3000", "https://host:8443/x",
 * "[::1]:8080"), or "" — mirrors the server's hasExplicitPort, which is what
 * decides whether the authorized scope is pinned to a port.
 */
export function explicitPort(target: string): string {
  let s = target.trim();
  const scheme = s.indexOf("://");
  if (scheme >= 0) s = s.slice(scheme + 3);
  const end = s.search(/[/?#]/);
  if (end >= 0) s = s.slice(0, end);
  const at = s.lastIndexOf("@");
  if (at >= 0) s = s.slice(at + 1);
  // net.SplitHostPort: "[host]:port" or "host:port" with exactly one colon; the
  // port is whatever follows it (Go does not require digits), "" when empty.
  const v6 = /^\[[^\]]*\]:([^:[\]]*)$/.exec(s);
  if (v6) return v6[1];
  const v4 = /^[^:[\]]*:([^:[\]]*)$/.exec(s);
  return v4 ? v4[1] : "";
}

/**
 * Stop reason of a scan the engine ended because it had no authorization
 * (agent.StopReasonAuthorizationRequired in internal/agent/authorization_stop.go).
 */
export const STOP_AUTHORIZATION_REQUIRED = "authorization_required";

/** Whether a scan record says the scan was ended for want of an authorization. */
export function stoppedForAuthorization(scan: { stop_reason?: string } | null | undefined): boolean {
  return scan?.stop_reason === STOP_AUTHORIZATION_REQUIRED;
}
