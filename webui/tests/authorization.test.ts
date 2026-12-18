// Unit tests for the scan-authorization helpers (src/lib/authorization.ts).
//
// Run with the built-in Node test runner — no extra dependency:
//   npm test            (node:22, type stripping)
//
// The two GO_* tables are NOT hand-written expectations: they are the output of
// the server's own cleanAuditText and hasExplicitPort
// (internal/web/scan_engagement.go) run over the same inputs, so the dashboard's
// client-side mirror is checked against the real implementation, not against a
// reading of it.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  MAX_ATTESTATION,
  MAX_AUTHORIZED_BY,
  SAVED_SCAN_MESSAGE,
  authorizationForLaunch,
  checkAuthorization,
  cleanAuditText,
  explicitPort,
  hasAuthorizationText,
  modeNeedsAuthorization,
  usedBytes,
  utf8Length,
} from "../src/lib/authorization.ts";

// [input, Go cleanAuditText(input, large)]
const GO_CLEAN: Array<[string, string]> = [
  ["  Dana   Ops ", "Dana Ops"],
  ["a\tb\nc", "a b c"],
  ["\u0085x\u0085", "x"],
  ["\ufeffx", "\ufeffx"],
  ["x\u00a0y", "x y"],
  ["\u2003\u2003", ""],
  ["tab\u000bvt", "tab vt"],
  ["\u007fdel", "del"],
  ["emoji \ud83d\udd12 ok", "emoji \ud83d\udd12 ok"],
  ["", ""],
  ["   ", ""],
  ["a\u2028b", "a b"],
  ["a\u200bb", "a\u200bb"],
  ["\u3000full\u3000width", "full width"],
  ["ctrl\u0001\u0002x", "ctrl x"],
  ["line1\r\nline2\r\n\r\nline3", "line1 line2 line3"],
  ["\u00a0\u00a0lead", "lead"],
  ["end\u202f", "end"],
  ["RoE-2026-17 / CHG-4412", "RoE-2026-17 / CHG-4412"],
  ["a\u180eb", "a\u180eb"],
  ["a\u1680b", "a b"],
  ["a\u205fb", "a b"],
  ["a\u2009b\u200ac", "a b c"],
  ["D\u00e4n\u00e4 \u4e2d\u6587", "D\u00e4n\u00e4 \u4e2d\u6587"]
];

// [input, Go hasExplicitPort(input)]
const GO_PORTS: Array<[string, boolean]> = [
  ["http://juice-shop:3000", true],
  ["juice-shop:3000", true],
  ["juice-shop", false],
  ["https://host:8443/x", true],
  ["http://host", false],
  ["[::1]:8080", true],
  ["http://[::1]:8080/p", true],
  ["::1", false],
  ["user:pw@host:22", true],
  ["host:", false],
  ["host:abc", true],
  ["https://user@host/path?x=1:2", false],
  ["example.com", false],
  ["http://example.com:80", true],
  ["10.0.0.1:443", true],
  ["host:3000/path#frag", true],
  ["*.example.com", false],
  ["domain:example.com", true],
  ["[2001:db8::1]", false],
  ["[2001:db8::1]:9", true],
  ["a:b:c", false],
  [" http://juice-shop:3000 ", true],
  ["", false]
];

test("cleanAuditText agrees with the server's cleanAuditText on every input", () => {
  for (const [input, want] of GO_CLEAN) {
    assert.equal(cleanAuditText(input), want, `input ${JSON.stringify(input)}`);
  }
});

test("explicitPort agrees with the server's hasExplicitPort on every input", () => {
  for (const [input, want] of GO_PORTS) {
    assert.equal(explicitPort(input) !== "", want, `input ${JSON.stringify(input)}`);
  }
});

test("explicitPort returns the pinned port", () => {
  assert.equal(explicitPort("http://juice-shop:3000"), "3000");
  assert.equal(explicitPort("https://host:8443/x?y=1"), "8443");
  assert.equal(explicitPort("[::1]:8080"), "8080");
  assert.equal(explicitPort("http://juice-shop"), "");
  assert.equal(explicitPort("example.com"), "");
});

test("modeNeedsAuthorization: only the modes that act on the target", () => {
  assert.equal(modeNeedsAuthorization("active"), true);
  assert.equal(modeNeedsAuthorization("approval"), true);
  assert.equal(modeNeedsAuthorization("attended"), true);
  assert.equal(modeNeedsAuthorization("passive"), false);
  assert.equal(modeNeedsAuthorization(""), false);
  assert.equal(modeNeedsAuthorization(undefined), false);
  assert.equal(modeNeedsAuthorization(null), false);
});

test("caps are the server's: 200 and 1000", () => {
  assert.equal(MAX_AUTHORIZED_BY, 200);
  assert.equal(MAX_ATTESTATION, 1000);
});

test("both fields are required; the first problem names its field", () => {
  const blank = checkAuthorization({ authorizedBy: "", attestation: "" });
  assert.equal(blank.ok, false);
  if (!blank.ok) assert.equal(blank.field, "authorized_by");

  const noRef = checkAuthorization({ authorizedBy: "Dana Ops", attestation: "   " });
  assert.equal(noRef.ok, false);
  if (!noRef.ok) {
    assert.equal(noRef.field, "attestation");
    assert.match(noRef.message, /Authorization reference is required/);
  }

  const noBy = checkAuthorization({ authorizedBy: " \t\n ", attestation: "CHG-1" });
  assert.equal(noBy.ok, false);
  if (!noBy.ok) assert.equal(noBy.field, "authorized_by");
});

test("a valid draft is sent cleaned, exactly as the server will store it", () => {
  const r = checkAuthorization({
    authorizedBy: "  Dana   Ops ",
    attestation: "RoE-2026-17\n/ CHG-4412\t",
  });
  assert.equal(r.ok, true);
  if (r.ok) {
    assert.deepEqual(r.value, {
      authorized_by: "Dana Ops",
      attestation: "RoE-2026-17 / CHG-4412",
    });
  }
});

test("authorized_by: 200 bytes pass, 201 fail", () => {
  const ok = checkAuthorization({ authorizedBy: "a".repeat(200), attestation: "x" });
  assert.equal(ok.ok, true);
  const bad = checkAuthorization({ authorizedBy: "a".repeat(201), attestation: "x" });
  assert.equal(bad.ok, false);
  if (!bad.ok) {
    assert.equal(bad.field, "authorized_by");
    assert.match(bad.message, /201 of 200/);
  }
});

test("attestation: 1000 bytes pass, 1001 fail", () => {
  const ok = checkAuthorization({ authorizedBy: "x", attestation: "a".repeat(1000) });
  assert.equal(ok.ok, true);
  const bad = checkAuthorization({ authorizedBy: "x", attestation: "a".repeat(1001) });
  assert.equal(bad.ok, false);
  if (!bad.ok) {
    assert.equal(bad.field, "attestation");
    assert.match(bad.message, /1001 of 1000/);
  }
});

test("the caps count UTF-8 bytes, like the server (len(s) in Go)", () => {
  const ae = String.fromCodePoint(0xe4); // 2 bytes in UTF-8
  const s = ae.repeat(101); // 101 characters, 202 bytes
  assert.equal(utf8Length(s), 202);
  assert.equal(usedBytes(s), 202);
  const r = checkAuthorization({ authorizedBy: s, attestation: "x" });
  assert.equal(r.ok, false);
  if (!r.ok) assert.equal(r.field, "authorized_by");
  assert.equal(checkAuthorization({ authorizedBy: ae.repeat(100), attestation: "x" }).ok, true);
});

test("the length is measured after cleaning, not before", () => {
  // 300 characters of padding and newlines clean down to a short value.
  const padded = "  " + "a" + " \n ".repeat(80) + "b  ";
  const r = checkAuthorization({ authorizedBy: padded, attestation: "x" });
  assert.equal(r.ok, true);
  if (r.ok) assert.equal(r.value.authorized_by, "a b");
});

test("authorization that does not apply sends nothing, even if text was typed", () => {
  const draft = { authorizedBy: "Dana", attestation: "CHG-1" };
  const r = authorizationForLaunch({ applies: false, draft, saveOnly: false });
  assert.deepEqual(r, { ok: true });
  const s = authorizationForLaunch({ applies: false, draft, saveOnly: true });
  assert.deepEqual(s, { ok: true });
});

test("a saved scan carries no authorization: text typed in the fields is refused with the server's message", () => {
  const r = authorizationForLaunch({
    applies: true,
    draft: { authorizedBy: "Dana", attestation: "" },
    saveOnly: true,
  });
  assert.equal(r.ok, false);
  if (!r.ok) {
    assert.equal(r.message, SAVED_SCAN_MESSAGE);
    assert.equal(r.field, null);
  }
  const r2 = authorizationForLaunch({
    applies: true,
    draft: { authorizedBy: "", attestation: "CHG-9" },
    saveOnly: true,
  });
  assert.equal(r2.ok, false);
});

test("a saved scan with blank fields saves as before, without authorization", () => {
  const r = authorizationForLaunch({
    applies: true,
    draft: { authorizedBy: "  ", attestation: "\n" },
    saveOnly: true,
  });
  assert.deepEqual(r, { ok: true });
});

test("starting a scan that needs authorization validates both fields and sends the cleaned pair", () => {
  const missing = authorizationForLaunch({
    applies: true,
    draft: { authorizedBy: "Dana Ops", attestation: "" },
    saveOnly: false,
  });
  assert.equal(missing.ok, false);
  if (!missing.ok) assert.equal(missing.field, "attestation");

  const good = authorizationForLaunch({
    applies: true,
    draft: { authorizedBy: " Dana Ops ", attestation: " RoE-2026-17 / CHG-4412 " },
    saveOnly: false,
  });
  assert.equal(good.ok, true);
  if (good.ok) {
    assert.deepEqual(good.authorization, {
      authorized_by: "Dana Ops",
      attestation: "RoE-2026-17 / CHG-4412",
    });
  }
});

test("hasAuthorizationText ignores whitespace-only input", () => {
  assert.equal(hasAuthorizationText({ authorizedBy: " \n\t", attestation: "  " }), false);
  assert.equal(hasAuthorizationText({ authorizedBy: "x", attestation: "" }), true);
});
