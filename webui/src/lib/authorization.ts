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
//     answers 400.
//
// Anything the server still rejects is shown as the server wrote it (see
// serverErrorText in api/client.ts). The helpers here are pure on purpose: no
// React, no path aliases, so they can be unit-tested with plain `node --test`.

export const MAX_AUTHORIZED_BY = 200;
export const MAX_ATTESTATION = 1000;

/** The body of `authorization` in POST /api/scan. */
export interface ScanAuthorization {
  authorized_by: string;
  attestation: string;
}

export interface AuthorizationDraft {
  authorizedBy: string;
  attestation: string;
}

export const EMPTY_AUTHORIZATION: AuthorizationDraft = {
  authorizedBy: "",
  attestation: "",
};

export type AuthorizationField = "authorized_by" | "attestation";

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

/** True when the operator typed anything into either authorization field. */
export function hasAuthorizationText(d: AuthorizationDraft): boolean {
  return cleanAuditText(d.authorizedBy) !== "" || cleanAuditText(d.attestation) !== "";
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
  return { ok: true, value: { authorized_by: by, attestation: att } };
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
