// Unit tests for the approvals-panel helpers (src/lib/approvals.ts).
//   npm test            (node:22, type stripping)
import { test } from "node:test";
import assert from "node:assert/strict";
import { ageLabel, scanHasEnded, scanIdFromEngagement } from "../src/lib/approvals.ts";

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
