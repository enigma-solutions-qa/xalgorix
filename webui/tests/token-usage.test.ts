// Unit tests for the Token usage response normalizer (src/lib/token-usage.ts).
//   npm test            (node:22, type stripping)
import { test } from "node:test";
import assert from "node:assert/strict";
import { normalizeTokenUsage } from "../src/lib/token-usage.ts";

// What a server before 2026-12-19 sent for a scan with no model request yet:
// the Token usage tab crashed on `agents.map`.
const noRequestsYet = {
  diagnostics: {
    generated_at: "2026-12-19T18:56:40Z",
    scan_id: "bluetooth-rf-environment_x",
    total_tokens: 0,
    total_llm_requests: 0,
    specialist_tokens: {},
    agent_type_tokens: {},
    category_tokens: {},
    growth: { first_prompt_tokens: 0 },
    context: {},
    agents: null,
    sources: { aggregate: { system_bytes: 0 }, latest: null },
    recovery: {},
  },
  series: [],
};

test("a scan with no model request gets empty lists, not null", () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const r = normalizeTokenUsage(noRequestsYet as any);
  assert.deepEqual(r.diagnostics.agents, []);
  assert.deepEqual(r.diagnostics.sources.latest, []);
  assert.deepEqual(r.series, []);
  assert.equal(r.diagnostics.recovery.retry_tokens, 0);
  assert.equal(r.diagnostics.growth.last_prompt_tokens, 0);
  assert.equal(r.diagnostics.sources.aggregate.tool_result_bytes, 0);
  assert.equal(r.diagnostics.scan_id, "bluetooth-rf-environment_x");
});

test("a zero document, null maps and a missing body are all iterable", () => {
  for (const input of [
    { diagnostics: {}, series: null },
    { diagnostics: { specialist_tokens: null, agent_type_tokens: null, category_tokens: null, sources: null } },
    { diagnostics: null },
    null,
    undefined,
  ]) {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const r = normalizeTokenUsage(input as any);
    assert.deepEqual(r.series.map((p) => p.agent_type), []);
    assert.deepEqual(r.diagnostics.agents.map((a) => a.agent_type), []);
    assert.deepEqual(r.diagnostics.sources.latest.map((c) => c.agent_id), []);
    assert.deepEqual(Object.entries(r.diagnostics.category_tokens), []);
    assert.deepEqual(Object.entries(r.diagnostics.specialist_tokens), []);
    assert.equal(r.diagnostics.context.resend_amplification_ratio, 0);
  }
});

test("real values pass through unchanged", () => {
  const agent = { agent_type: "root", agent_ids: null, requests: 3, prompt_tokens: 900 };
  const r = normalizeTokenUsage({
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    diagnostics: { total_tokens: 1200, agents: [agent], category_tokens: { normal: 1200 }, growth: { max_prompt_tokens: 400 } } as any,
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    series: [{ seq: 1, agent_type: "root", prompt: 300 }] as any,
  });
  assert.equal(r.diagnostics.total_tokens, 1200);
  assert.equal(r.diagnostics.agents[0].requests, 3);
  assert.deepEqual(r.diagnostics.agents[0].agent_ids, []);
  assert.deepEqual(r.diagnostics.category_tokens, { normal: 1200 });
  assert.equal(r.diagnostics.growth.max_prompt_tokens, 400);
  assert.equal(r.diagnostics.growth.first_prompt_tokens, 0);
  assert.equal(r.series.length, 1);
});
