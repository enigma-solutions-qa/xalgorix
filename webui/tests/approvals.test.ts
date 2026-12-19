// Unit tests for the approvals-panel helpers (src/lib/approvals.ts).
//   npm test            (node:22, type stripping)
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  ageLabel,
  confirmKeys,
  heldCallView,
  kindLabelKey,
  methodFieldKey,
  noDestinationKey,
  scanHasEnded,
  scanIdFromEngagement,
  type HeldCallKind,
} from "../src/lib/approvals.ts";
import { translations } from "../src/i18n/translations.ts";

const en = translations.en;

const T0 = Date.parse("2026-12-18T12:00:00Z");
const ago = (ms: number) => new Date(T0 - ms).toISOString();
const S = 1000;
const M = 60 * S;
const H = 60 * M;

test("ageLabel: sub-second, unparsable and future timestamps read as just now", () => {
  assert.equal(ageLabel(ago(0), T0), "just now");
  assert.equal(ageLabel(ago(999), T0), "just now");
  assert.equal(ageLabel("not a date", T0), "just now");
  assert.equal(ageLabel(new Date(T0 + 5 * S).toISOString(), T0), "just now");
});

test("ageLabel: unit boundaries", () => {
  assert.equal(ageLabel(ago(1 * S), T0), "1s");
  assert.equal(ageLabel(ago(59 * S), T0), "59s");
  assert.equal(ageLabel(ago(60 * S), T0), "1m");
  assert.equal(ageLabel(ago(59 * M + 59 * S), T0), "59m");
  assert.equal(ageLabel(ago(60 * M), T0), "1h");
  assert.equal(ageLabel(ago(47 * H + 59 * M), T0), "47h");
  assert.equal(ageLabel(ago(48 * H), T0), "2d");
  assert.equal(ageLabel(ago(72 * H), T0), "3d");
});

test("scanIdFromEngagement: only the eng- prefix maps back to a scan id", () => {
  assert.equal(scanIdFromEngagement("eng-73638df278344f879efc1f92c1e8f200"), "73638df278344f879efc1f92c1e8f200");
  assert.equal(scanIdFromEngagement("eng-abc"), "abc");
  assert.equal(scanIdFromEngagement("73638df278344f879efc1f92c1e8f200"), undefined);
  assert.equal(scanIdFromEngagement("engagement-1"), undefined);
  assert.equal(scanIdFromEngagement(""), undefined);
});

test("scanHasEnded: finished scans have nothing left to repeat a held call", () => {
  for (const s of ["finished", "completed", "stopped", "failed", "Finished", "  STOPPED  "]) {
    assert.equal(scanHasEnded(s), true, s);
  }
});

test("scanHasEnded: live, paused or unknown scans are never treated as ended", () => {
  for (const s of ["running", "pending", "paused", "saved", "", "mystery", undefined]) {
    assert.equal(scanHasEnded(s), false, String(s));
  }
});

// --- held calls that are not typed capabilities ----------------------------
// The shapes below are what the server queues (internal/enforce, QueueHold).

const heldPost = {
  capability_id: "request.http",
  tool_name: "http_request",
  target: "http_request POST lab.invalid:443",
  effect: "mutating",
  kind: "request",
  method: "POST",
  destination: "lab.invalid:443",
  detail: "POST https://lab.invalid/api/items",
};

test("heldCallView: a held HTTP request is labelled with tool, method and destination", () => {
  const v = heldCallView(heldPost);
  assert.equal(v.kind, "request");
  assert.equal(v.tool, "http_request");
  assert.equal(v.method, "POST");
  assert.equal(v.destination, "lab.invalid:443");
  assert.equal(v.title, "http_request POST lab.invalid:443");
  assert.equal(v.detail, "POST https://lab.invalid/api/items");
  assert.equal(v.intrusive, false);
  assert.equal(v.action, undefined);
});

test("heldCallView: an intrusive request and the destructive action its reach names", () => {
  const del = heldCallView({
    ...heldPost,
    target: "send_request DELETE lab.invalid:443 [intrusive]",
    tool_name: "send_request",
    method: "DELETE",
    effect: "intrusive",
  });
  assert.equal(del.intrusive, true);
  assert.equal(del.title, "send_request DELETE lab.invalid:443");
  assert.equal(del.action, undefined);

  const get = heldCallView({
    ...heldPost,
    target: "http_request GET lab.invalid:443 action=delete",
    method: "GET",
  });
  assert.equal(get.action, "delete");
  const both = heldCallView({
    ...heldPost,
    target: "http_request POST lab.invalid:443 action=reset [intrusive]",
    effect: "intrusive",
  });
  assert.equal(both.action, "reset");
  assert.equal(both.intrusive, true);
});

test("heldCallView: a browser action on the open page names no destination", () => {
  const v = heldCallView({
    capability_id: "request.browser",
    tool_name: "browser_action",
    target: "browser_action interact",
    effect: "mutating",
    kind: "browser",
    method: "interact",
    detail: "browser_action click selector=#buy",
  });
  assert.equal(v.kind, "browser");
  assert.equal(v.destination, undefined);
  assert.equal(v.title, "browser_action interact");
  assert.equal(noDestinationKey(v.kind), "approvals.dest.openPage");
  assert.equal(methodFieldKey(v.kind), "approvals.field.action");
});

test("heldCallView: a shell command is labelled with its program and destination", () => {
  const v = heldCallView({
    capability_id: "shell.exec",
    tool_name: "terminal_execute",
    target: "terminal_execute curl POST lab.invalid:80",
    effect: "mutating",
    kind: "shell",
    method: "curl POST",
    destination: "lab.invalid:80",
    detail: "curl -s -X POST -d a=1 http://lab.invalid/api/items",
  });
  assert.equal(v.kind, "shell");
  assert.equal(v.title, "terminal_execute curl POST lab.invalid:80");
  assert.equal(methodFieldKey(v.kind), "approvals.field.program");
  assert.equal(noDestinationKey(v.kind), "approvals.dest.none");
});

test("heldCallView: a typed capability, or a kind this dashboard does not know, keeps the plain row", () => {
  const cap = heldCallView({ capability_id: "web.sqli_probe", tool_name: "web_sqli_probe", target: "lab.invalid", effect: "mutating" });
  assert.equal(cap.kind, "capability");
  assert.equal(cap.title, "web_sqli_probe");
  assert.equal(cap.method, undefined);
  assert.equal(cap.destination, undefined);
  // No tool name: the capability id names it.
  assert.equal(heldCallView({ capability_id: "network.port_scan", target: "lab.invalid" }).title, "network.port_scan");
  // An unknown kind is never shown as one of the three doors.
  const odd = heldCallView({ ...heldPost, kind: "something-new" });
  assert.equal(odd.kind, "capability");
  assert.equal(odd.title, "http_request");
  // Blank fields are absent, not empty strings.
  const blank = heldCallView({ ...heldPost, method: "  ", destination: "", detail: " " });
  assert.equal(blank.method, undefined);
  assert.equal(blank.destination, undefined);
  assert.equal(blank.detail, undefined);
  assert.equal(blank.title, "http_request");
  // Kind is matched whatever its case.
  assert.equal(heldCallView({ ...heldPost, kind: " Request " }).kind, "request");
});

test("every key the approvals helpers pick exists in English", () => {
  const kinds: HeldCallKind[] = ["request", "browser", "shell", "capability"];
  const keys = new Set<string>();
  for (const kind of kinds) {
    keys.add(kindLabelKey(kind));
    keys.add(methodFieldKey(kind));
    keys.add(noDestinationKey(kind));
    for (const intrusive of [false, true]) {
      for (const approve of [false, true]) {
        const k = confirmKeys({ kind, tool: "t", intrusive, title: "t" }, approve);
        keys.add(k.title);
        keys.add(k.body);
        keys.add(k.toast);
      }
    }
  }
  const missing = [...keys].filter((k) => !(k in en)).sort();
  assert.deepEqual(missing, [], "keys picked by src/lib/approvals.ts but missing from the English dictionary");
});

test("the confirm copy says what a decision on a held call covers", () => {
  const post = heldCallView(heldPost);
  const approve = en[confirmKeys(post, true).body];
  // One approval releases more than the call shown: every later call with the same reach.
  assert.match(approve, /every later call of this scan with the same tool, method and destination/);
  assert.match(approve, /whatever its path, body or arguments/);
  assert.match(approve, /still has to repeat the call/);
  assert.doesNotMatch(approve, /intrusive/);

  const del = heldCallView({ ...heldPost, effect: "intrusive", method: "DELETE" });
  assert.match(en[confirmKeys(del, true).body], /It is intrusive/);

  // A denied held call is not asked for again, unlike a denied capability.
  const deny = confirmKeys(post, false);
  assert.match(en[deny.body], /stays refused for the rest of this scan/);
  assert.match(en[deny.body], /will not be asked for again/);
  assert.match(en[deny.toast], /rest of this scan/);
  const cap = heldCallView({ capability_id: "web.sqli_probe", target: "lab.invalid" });
  assert.equal(confirmKeys(cap, true).body, "approvals.confirm.approve.body");
  assert.match(en[confirmKeys(cap, false).body], /a new request will appear here/);
  assert.match(en[confirmKeys(cap, false).toast], /a new request will appear here/);
});

test("the panel hint says an approval covers a tool, a method and a destination for a held call", () => {
  assert.match(en["approvals.hint"], /one capability on one target/);
  assert.match(en["approvals.hint"], /one tool with one method and one destination for an HTTP request, a browser action or a shell command/);
});
