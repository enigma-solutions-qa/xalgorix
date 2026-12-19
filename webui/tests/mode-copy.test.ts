// The execution-mode and authorization copy states what the backend enforces.
// These tests pin the claims that must stay true to the three gates (typed
// capabilities, shell, request tools) and catch a key a component asks for
// that the English dictionary does not have.
//   npm test            (node:22, type stripping)
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { translations } from "../src/i18n/translations.ts";

const en = translations.en;
const SRC = join(import.meta.dirname, "..", "src");

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...sourceFiles(p));
    else if (/\.tsx?$/.test(name) && !p.endsWith(join("i18n", "translations.ts"))) out.push(p);
  }
  return out;
}

test("every modes.* and auth.* key a component asks for exists in English", () => {
  const asked = new Set<string>();
  // Both the hook form t("key") and the plain translate(lang, "key") form, and
  // keys picked by a ternary: any quoted modes.* / auth.* literal counts.
  const keyRe = /"((?:modes|auth)\.[A-Za-z0-9_.]+)"/g;
  for (const file of sourceFiles(SRC)) {
    const text = readFileSync(file, "utf8");
    for (const m of text.matchAll(keyRe)) asked.add(m[1]);
  }
  assert.ok(asked.has("modes.limits"), "the mode selector should render modes.limits");
  assert.ok(asked.has("auth.scope.browser"), "the authorization card should render auth.scope.browser");
  for (const key of ["auth.hint.pageHosts", "auth.pageHosts.allows", "auth.pageHosts.denies"]) {
    assert.ok(asked.has(key), `the authorization card should render ${key}`);
  }
  const missing = [...asked].filter((k) => !(k in en)).sort();
  assert.deepEqual(missing, [], "keys used in components but missing from the English dictionary");
});

test("the retired shell-only caveat is gone and nothing calls the shell agent-guided", () => {
  assert.equal("modes.shell" in en, false, "modes.shell was replaced by modes.limits");
  for (const [key, text] of Object.entries(en)) {
    assert.doesNotMatch(text, /agent-guided|agent guided/i, `${key} still calls a tool agent-guided`);
    assert.doesNotMatch(
      text,
      /agent's instructions and the legacy scope guard/i,
      `${key} still says the shell follows only the agent's instructions`,
    );
  }
});

test("the gated-mode copy names every door the gates hold", () => {
  for (const key of ["modes.gated", "modes.badge.other", "modes.default", "auth.intro"]) {
    const text = en[key].toLowerCase();
    for (const door of ["typed capabilit", "shell command", "http request", "browser"]) {
      assert.ok(text.includes(door), `${key} should mention "${door}"`);
    }
  }
  assert.match(en["modes.gated"], /recorded authorization with the target in scope/);
});

test("the gated-mode copy says what waits for an approval, at every door", () => {
  const gated = en["modes.gated"];
  assert.match(gated, /What changes the target also waits for your approval, whichever of them sends it/);
  // The request rule, the browser rule and the shell rule, as the server applies them.
  assert.match(gated, /POST, PUT or PATCH, a request with a body, a URL that names a destructive action/);
  assert.match(gated, /a click, typed input, submitted form or script in the browser/);
  assert.match(gated, /a shell command or Python code that reaches the target with anything but a tool known to only read/);
  // Granularity and the sticky denial.
  assert.match(gated, /one approval covers one tool with one method and one destination for that scan/);
  assert.match(gated, /a denial stands for the rest of it/);
  // Attendance, and the machine-token rule.
  assert.match(gated, /DELETE or method-override request/);
  assert.match(gated, /needs attended mode with you present, and never runs in a scan started with an API token/);
  assert.match(gated, /Plain reads and local work are not held/);
  assert.match(en["modes.badge.other"], /whichever of them changes the target also waits for your approval/);
});

test("the limits copy does not claim more than the gates do", () => {
  const limits = en["modes.limits"];
  assert.match(limits, /not a sandbox/, "the shell and request checks read text");
  // The approval hold is a reading of the call, and the copy says what that misses.
  assert.match(limits, /approval hold reads the call too, not what the target does with it/);
  assert.match(limits, /a GET that changes state under a harmless-looking URL/);
  assert.match(limits, /a request a page sends by itself once it has loaded/);
  assert.match(limits, /a script file or unrecognized program that names no host are not held for approval/);
  assert.doesNotMatch(
    limits,
    /Shell commands and HTTP requests are not held for approval/,
    "state-changing shell commands and requests are held now",
  );
  // The server classifies the instruction it builds itself, so a scan it starts
  // always carries disciplines (internal/web TestEveryLaunchPathAssignsDisciplines).
  assert.match(limits, /whether or not you chose any, so it is held to the authorization checks/);
  assert.match(limits, /started from the terminal .* has no discipline and is outside them/);
  assert.doesNotMatch(limits, /runs with no discipline is outside/, "the old sentence was wrong for a dashboard launch");
  for (const key of ["modes.gated", "modes.badge.other", "modes.option.other"]) {
    assert.doesNotMatch(en[key], /hard-enforced|fully enforced/i, `${key} overstates the gates`);
  }
});

test("the passive copy says what the passive floor holds and what still runs", () => {
  const passive = en["modes.passive"].toLowerCase();
  for (const door of ["typed capabilit", "shell command", "python", "http request", "browser", "re-test"]) {
    assert.ok(passive.includes(door), `modes.passive should mention "${door}"`);
  }
  assert.match(en["modes.passive"], /with or without a discipline/, "the floor covers a scan with no specialist");
  assert.match(en["modes.passive"], /public sources/, "what a passive scan may still look up");
  assert.match(en["modes.passive"], /audit log/, "what the floor refuses is recorded");
  // A refusal by the activity policy is audited as well
  // (internal/agent TestActivityPolicyRefusalsAreAudited), so the claim covers
  // typed capabilities too.
  assert.match(en["modes.passive"], /typed capabilities that touch the target are refused and written to the audit log/);
  assert.match(en["auth.passive"], /need no authorization/);
  assert.match(en["auth.passive"], /refused/, "the card says the tools are refused, not that they choose to send nothing");
});

test("the copy says what Recon phase: Passive only holds, and for how long", () => {
  assert.match(en["modes.passive"], /Recon phase is set to Passive only/, "the other passive selector is under the floor too");
  for (const text of [en["modes.passive"], en["recon.passiveNote"]]) {
    assert.match(text, /whole run of a discovery-only or recon-and-report scan/);
    // A full scan is passive first, not passive throughout: say so.
    assert.match(text, /(until its passive reconnaissance step is complete|once that first step is complete)/);
  }
  assert.match(en["recon.passiveNote"], /refused/, "the note says the tools are refused");
  assert.doesNotMatch(en["recon.passiveNote"], /never|guarantee/i, "the note does not promise more than a text check can");
});

test("the authorization card tells the operator the browser is held to the scope", () => {
  const text = en["auth.scope.browser"];
  assert.match(text, /browser/);
  assert.match(text, /only from these hosts and from the page-dependency hosts/);
  assert.match(text, /any other host .* is refused/, "what is neither a target nor listed stays refused");
  assert.match(text, /without making it a target/, "a page dependency is the way to load from a host that must not be attacked");
  assert.match(text, /authorized to test it/, "naming a host as a target makes it attackable");
  assert.doesNotMatch(text, /refused unless that host is also a target/, "a target is no longer the only way");
});

test("the page-dependency copy says exactly what listing a host allows", () => {
  const allows = en["auth.pageHosts.allows"];
  assert.match(allows, /the scan's browser may connect to it when a page asks for it/);
  // The residual risk, stated: the list cannot limit what a page sends.
  assert.match(allows, /nothing limits what that page sends there/);
  assert.match(allows, /A script in a page can send any request to a listed host/);
  assert.match(allows, /the agent can run script in a target's page/);
  // With the approval hold such a script waits for the operator, and the
  // request they answer says which hosts it could reach (pageHostScriptNote).
  assert.match(allows, /once you have approved it, and that approval request names the listed hosts/);
  assert.match(allows, /over HTTPS the scan sees the host name and nothing of the request/);
  assert.match(allows, /types the login credentials you gave it into that host's page/, "the scan's sign-in follows a hand-over to a listed host");
  for (const key of ["auth.pageHosts.allows", "auth.hint.pageHosts", "auth.scope.browser"]) {
    assert.doesNotMatch(en[key], /read-only|only loads|safe|cannot be attacked|never/i, `${key} promises more than the egress check does`);
  }
});

test("the page-dependency copy says what listing a host does not allow", () => {
  const denies = en["auth.pageHosts.denies"];
  assert.match(denies, /a listed host is not a target/);
  assert.match(denies, /No tool may be aimed at it/);
  for (const door of ["typed capability", "shell command", "HTTP request", "browser navigation"]) {
    assert.ok(denies.includes(door), `auth.pageHosts.denies should name "${door}"`);
  }
  assert.match(denies, /Browser tools do not act on its pages either/);
  assert.match(denies, /scanner's own machine stays refused/);
  assert.match(denies, /cannot be both a target and a page dependency/);
});

test("the page-dependency hint states the entry rules the server enforces", () => {
  const hint = en["auth.hint.pageHosts"];
  assert.match(hint, /One exact host name per line, at most 20/);
  assert.match(hint, /A bare name allows ports 80 and 443; name:port allows that port only/);
  assert.match(hint, /No wildcards, subdomains, addresses or URLs/);
  assert.match(hint, /not targets/);
  assert.equal(en["auth.pageHosts.webPorts"], "ports 80 and 443");
});

// The engine's source, when this folder sits in the full tree. A copy of webui/
// alone has none: the cross-check below is then skipped, by name, and the rest
// of the suite still runs.
const ENGINE_STOP = join(import.meta.dirname, "..", "..", "internal", "agent", "authorization_stop.go");

test(
  "the stop reason the notice keys on is the engine's",
  { skip: !existsSync(ENGINE_STOP) && "needs the engine source beside webui/ (internal/agent/authorization_stop.go)" },
  async () => {
    const { STOP_AUTHORIZATION_REQUIRED } = await import("../src/lib/authorization.ts");
    // Read from the engine's source, so a rename there fails here.
    const m = readFileSync(ENGINE_STOP, "utf8").match(/const StopReasonAuthorizationRequired = "([a-z_]+)"/);
    assert.ok(m, "StopReasonAuthorizationRequired not found in internal/agent/authorization_stop.go");
    assert.equal(STOP_AUTHORIZATION_REQUIRED, m[1]);
  },
);

test("the notice for a scan ended for want of an authorization", async () => {
  const { STOP_AUTHORIZATION_REQUIRED, stoppedForAuthorization } = await import("../src/lib/authorization.ts");
  assert.equal(STOP_AUTHORIZATION_REQUIRED, "authorization_required");
  assert.equal(stoppedForAuthorization({ stop_reason: STOP_AUTHORIZATION_REQUIRED }), true);
  for (const other of [undefined, "", "user", "finish_gate_exhausted", "capability_action_unavailable"]) {
    assert.equal(stoppedForAuthorization({ stop_reason: other }), false, String(other));
  }
  assert.equal(stoppedForAuthorization(null), false);
  // It says the target was not tested and how to test it; it does not promise
  // that pressing Start again would help.
  const body = en["scanDetail.stop.authorizationRequired.body"];
  assert.match(body, /not tested: an empty result here is not a clean result/);
  assert.match(body, /Authorization card filled in/);
  assert.match(body, /relaunch it without an authorization/);
  assert.ok(en["scanDetail.stop.authorizationRequired.title"]);
});
