// The Token usage tab iterates the lists and maps of GET
// /api/scans/{id}/token-usage. A scan that has made no model request (a
// capability-only run, or one that has just started) has none, and servers
// before 2026-12-19 sent those as JSON null. normalizeTokenUsage gives each a
// value, so the tab shows its empty state instead of crashing.
import type { TokenDiagnostics, TokenUsageResponse } from "../types/token-usage.ts";

const ZERO_GROWTH: TokenDiagnostics["growth"] = {
  first_prompt_tokens: 0,
  last_prompt_tokens: 0,
  median_prompt_tokens: 0,
  p95_prompt_tokens: 0,
  max_prompt_tokens: 0,
  prompt_growth_ratio: 0,
  cumulative_prompt_tokens: 0,
};

const ZERO_CONTEXT: TokenDiagnostics["context"] = {
  cumulative_context_bytes_sent: 0,
  unique_context_bytes_added: 0,
  resend_amplification_ratio: 0,
};

const ZERO_AGGREGATE: TokenDiagnostics["sources"]["aggregate"] = {
  system_bytes: 0,
  assistant_bytes: 0,
  user_other_bytes: 0,
  tool_result_bytes: 0,
  skill_result_bytes: 0,
};

const ZERO_RECOVERY: TokenDiagnostics["recovery"] = {
  retry_requests: 0,
  retry_tokens: 0,
  no_tool_requests: 0,
  no_tool_tokens: 0,
  malformed_tool_requests: 0,
  malformed_tool_tokens: 0,
  finish_rejection_requests: 0,
  finish_rejection_tokens: 0,
};

type Loose<T> = { [K in keyof T]?: T[K] | null };

export function normalizeTokenUsage(
  resp: Loose<TokenUsageResponse> | null | undefined,
): TokenUsageResponse {
  const d = (resp?.diagnostics ?? {}) as Loose<TokenDiagnostics>;
  const sources = (d.sources ?? {}) as Loose<TokenDiagnostics["sources"]>;
  return {
    series: resp?.series ?? [],
    diagnostics: {
      ...(d as TokenDiagnostics),
      specialist_tokens: d.specialist_tokens ?? {},
      agent_type_tokens: d.agent_type_tokens ?? {},
      category_tokens: d.category_tokens ?? {},
      growth: { ...ZERO_GROWTH, ...(d.growth ?? {}) },
      context: { ...ZERO_CONTEXT, ...(d.context ?? {}) },
      agents: (d.agents ?? []).map((a) => ({ ...a, agent_ids: a.agent_ids ?? [] })),
      sources: {
        aggregate: { ...ZERO_AGGREGATE, ...(sources.aggregate ?? {}) },
        latest: sources.latest ?? [],
      },
      recovery: { ...ZERO_RECOVERY, ...(d.recovery ?? {}) },
    },
  };
}
