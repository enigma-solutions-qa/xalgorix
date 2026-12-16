import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  Bot,
  ExternalLink,
  Loader2,
  Play,
  Send,
  Shield,
  ShieldAlert,
  X,
} from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import { api, HttpError } from "@/api/client";
import { useInstances } from "@/api/queries";
import type { ActionCandidate, PreparedCandidate, ScanInstance } from "@/types/api";

// AI Security Assistant console (P2.3). The platform's assistant IS the
// assessment agent, and the backend chat endpoint (POST /api/chat) is
// scan-scoped: for a running scan it steers the live agent; for a finished/
// paused/stopped scan it answers from that scan's captured context. This page
// surfaces that honestly as a top-level conversational console — it does not
// pretend to be a free-standing chatbot, and it links out to the scan's live
// view for the detailed plan / tool-call / approval stream rather than
// reconstructing (or faking) those here.

type Turn = { id: string; role: "user" | "assistant" | "error"; text: string };

const CHATTABLE = new Set(["running", "finished", "stopped", "paused"]);
const isLive = (status: string) => status === "running";

function statusTone(
  status: string,
): "success" | "warning" | "muted" | "default" {
  if (status === "running") return "success";
  if (status === "paused") return "warning";
  if (status === "finished") return "default";
  return "muted";
}

export default function AssistantPage() {
  const { data } = useInstances();

  const sorted = useMemo(() => {
    const chattable = (data?.instances ?? []).filter((i) =>
      CHATTABLE.has(i.status),
    );
    const rank = (i: ScanInstance) => (i.status === "running" ? 2 : 1);
    const when = (i: ScanInstance) =>
      Date.parse(i.finished_at || i.started_at || "") || 0;
    return [...chattable].sort(
      (a, b) => rank(b) - rank(a) || when(b) - when(a),
    );
  }, [data]);

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [userPicked, setUserPicked] = useState(false);

  // Auto-select the top chattable scan until the user picks one; keep the
  // current choice if it is still chattable (never jump underneath the user).
  useEffect(() => {
    if (userPicked || sorted.length === 0) return;
    setSelectedId((cur) =>
      cur && sorted.some((i) => i.id === cur) ? cur : sorted[0].id,
    );
  }, [sorted, userPicked]);

  const selected = sorted.find((i) => i.id === selectedId) ?? null;

  const [threads, setThreads] = useState<Record<string, Turn[]>>({});
  const [candidates, setCandidates] = useState<Record<string, ActionCandidate[]>>({});
  const [prepared, setPrepared] = useState<PreparedCandidate | null>(null);
  const [draft, setDraft] = useState("");
  const [sending, setSending] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);

  const turns = selected ? (threads[selected.id] ?? []) : [];
  const candidateList = selected ? (candidates[selected.id] ?? []) : [];

  function pushError(id: string, text: string) {
    setThreads((p) => ({
      ...p,
      [id]: [...(p[id] ?? []), { id: `${Date.now()}e`, role: "error", text }],
    }));
  }

  async function prepare(c: ActionCandidate) {
    if (!selected) return;
    try {
      const p = await api.prepareCandidate(selected.id, c.capability_id, c.target);
      setPrepared(p);
    } catch (err) {
      pushError(
        selected.id,
        err instanceof HttpError && err.status === 403
          ? "That target is outside the authorized engagement scope — the server will not prepare it."
          : "Could not prepare this action.",
      );
    }
  }

  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight });
  }, [turns.length, sending]);

  async function send() {
    const text = draft.trim();
    if (!text || sending || !selected) return;
    const id = selected.id;
    const base = `${Date.now()}`;
    setThreads((p) => ({
      ...p,
      [id]: [...(p[id] ?? []), { id: `${base}u`, role: "user", text }],
    }));
    setDraft("");
    setSending(true);
    try {
      const res = await api.chat(text, id);
      const reply =
        res.response?.trim() ||
        (isLive(selected.status)
          ? "Guidance queued for the next agent iteration."
          : "No answer returned.");
      setThreads((p) => ({
        ...p,
        [id]: [...(p[id] ?? []), { id: `${base}a`, role: "assistant", text: reply }],
      }));
      if (res.candidates && res.candidates.length > 0) {
        setCandidates((p) => ({ ...p, [id]: res.candidates ?? [] }));
      }
    } catch (err) {
      setThreads((p) => ({
        ...p,
        [id]: [
          ...(p[id] ?? []),
          {
            id: `${base}e`,
            role: "error",
            text:
              err instanceof Error
                ? err.message
                : "Could not reach the assistant.",
          },
        ],
      }));
    } finally {
      setSending(false);
    }
  }

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">
          AI Security Assistant
        </h1>
        <p className="mt-1 text-sm text-muted-foreground">
          Talk to the assessment agent — steer a running scan, or ask about a
          finished one. The assistant works within a scan; the detailed plan,
          tool calls and approvals stream in the scan's live view.
        </p>
      </div>

      {sorted.length === 0 ? (
        <Card>
          <CardContent className="space-y-3 py-12 text-center">
            <Bot className="mx-auto h-8 w-8 text-muted-foreground/40" aria-hidden />
            <p className="mx-auto max-w-md text-sm text-muted-foreground">
              The assistant works with a scan's agent. Start a scan to guide it
              live, or open a finished scan to ask about its results.
            </p>
            <div className="flex justify-center gap-2">
              <Link to="/scans/new">
                <Button size="sm">New scan</Button>
              </Link>
              <Link to="/scans">
                <Button size="sm" variant="outline">
                  View scans
                </Button>
              </Link>
            </div>
          </CardContent>
        </Card>
      ) : (
        <>
          <Card>
            <CardContent className="flex flex-col gap-3 p-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-center gap-2">
                <span className="text-xs text-muted-foreground">Scan</span>
                <select
                  value={selected?.id ?? ""}
                  onChange={(e) => {
                    setUserPicked(true);
                    setSelectedId(e.target.value);
                  }}
                  aria-label="Choose which scan to chat with"
                  className="max-w-[20rem] truncate rounded-md border border-border bg-background px-2 py-1.5 text-sm"
                >
                  {sorted.map((i) => (
                    <option key={i.id} value={i.id}>
                      {(i.name || i.targets || i.id).slice(0, 48)} · {i.status}
                    </option>
                  ))}
                </select>
              </div>
              {selected && (
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <Badge variant={statusTone(selected.status)}>
                    {selected.status}
                  </Badge>
                  <span className="text-muted-foreground">
                    {selected.vuln_count} findings · {selected.iterations} iters
                    · {selected.tool_calls} tool calls
                  </span>
                  <Link
                    to={`/scans/${selected.id}`}
                    className="inline-flex items-center gap-1 text-muted-foreground hover:text-foreground"
                  >
                    <ExternalLink className="h-3 w-3" /> Open scan
                  </Link>
                  {isLive(selected.status) && (
                    <Link
                      to="/live"
                      className="inline-flex items-center gap-1 text-muted-foreground hover:text-foreground"
                    >
                      <Activity className="h-3 w-3" /> Live activity
                    </Link>
                  )}
                </div>
              )}
            </CardContent>
          </Card>

          {selected && (
            <div
              className={cn(
                "rounded-md border px-3 py-2 text-xs",
                isLive(selected.status)
                  ? "border-emerald-500/30 bg-emerald-500/5 text-emerald-700 dark:text-emerald-300"
                  : "border-border bg-muted/40 text-muted-foreground",
              )}
            >
              {isLive(selected.status)
                ? "Live agent — your message is guidance the agent applies on its next iteration, without interrupting the scan. Plan, tool calls and approvals are in the scan's live view."
                : `Post-scan Q&A — answers draw only on this ${selected.status} scan's captured context. No new testing runs from here; resume or start a scan to test further.`}
            </div>
          )}

          <Card>
            <div
              ref={scrollRef}
              className="max-h-[48vh] min-h-[16rem] space-y-3 overflow-y-auto p-4"
            >
              {turns.length === 0 ? (
                <p className="py-10 text-center text-sm text-muted-foreground">
                  {selected && isLive(selected.status)
                    ? "Send a priority or correction to steer the running agent."
                    : "Ask about findings, evidence, or next steps for this scan."}
                </p>
              ) : (
                turns.map((m) => (
                  <div
                    key={m.id}
                    className={cn(
                      "flex",
                      m.role === "user" ? "justify-end" : "justify-start",
                    )}
                  >
                    <div
                      className={cn(
                        "max-w-[85%] whitespace-pre-wrap rounded-lg px-3 py-2 text-sm",
                        m.role === "user" && "bg-primary text-primary-foreground",
                        m.role === "assistant" && "bg-muted",
                        m.role === "error" &&
                          "border border-red-500/40 bg-red-500/5 text-red-700 dark:text-red-300",
                      )}
                    >
                      {m.text}
                    </div>
                  </div>
                ))
              )}
              {sending && (
                <div className="flex justify-start">
                  <div className="flex items-center gap-2 rounded-lg bg-muted px-3 py-2 text-sm text-muted-foreground">
                    <Loader2 className="h-3.5 w-3.5 animate-spin" /> thinking…
                  </div>
                </div>
              )}
            </div>

            {candidateList.length > 0 && selected && !isLive(selected.status) && (
              <div className="border-t border-border p-3">
                <div className="mb-2 flex items-center gap-2 text-xs font-medium text-muted-foreground">
                  <Shield className="h-3.5 w-3.5" /> Proposed actions · operator-gated
                </div>
                <div className="space-y-2">
                  {candidateList.map((c) => (
                    <CandidateRow
                      key={`${c.capability_id}\u0000${c.target}`}
                      c={c}
                      onPrepare={() => void prepare(c)}
                    />
                  ))}
                </div>
                <p className="mt-2 text-[11px] text-muted-foreground">
                  Proposals derived from this scan's findings. Nothing runs from
                  chat — Prepare opens the attended execution form, and execution
                  goes through the approval gate.
                </p>
              </div>
            )}

            <div className="border-t border-border p-3">
              <div className="flex items-end gap-2">
                <Textarea
                  value={draft}
                  onChange={(e) => setDraft(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && !e.shiftKey) {
                      e.preventDefault();
                      void send();
                    }
                  }}
                  placeholder={
                    selected && isLive(selected.status)
                      ? "Steer the agent: e.g. prioritize access-control checks on the admin API."
                      : "Ask about this scan's findings or evidence…"
                  }
                  rows={2}
                  maxLength={4000}
                  disabled={sending || !selected}
                  aria-label="Message to the assistant"
                />
                <Button
                  type="button"
                  onClick={() => void send()}
                  disabled={!draft.trim() || sending || !selected}
                  className="shrink-0"
                >
                  {sending ? (
                    <Loader2 className="h-4 w-4 animate-spin" />
                  ) : (
                    <Send className="h-4 w-4" />
                  )}
                </Button>
              </div>
              <div className="mt-1 flex justify-between text-[11px] text-muted-foreground">
                <span>Enter to send · Shift+Enter for a new line</span>
                <span className="mono">{draft.length}/4000</span>
              </div>
            </div>
          </Card>
        </>
      )}

      {prepared && selected && (
        <AttendedExecForm
          prepared={prepared}
          instanceId={selected.id}
          onClose={() => setPrepared(null)}
        />
      )}
    </div>
  );
}

function effectTone(effect: string): "success" | "warning" | "muted" | "default" {
  if (effect === "exploit") return "warning";
  if (effect === "state-change") return "warning";
  if (effect === "read") return "muted";
  return "default";
}

function CandidateRow({
  c,
  onPrepare,
}: {
  c: ActionCandidate;
  onPrepare: () => void;
}) {
  return (
    <div className="rounded-md border border-border bg-muted/30 p-3">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-sm font-medium">{c.label}</span>
            <Badge variant={effectTone(c.effect)}>{c.effect}</Badge>
            <Badge variant="muted">mode: {c.mode}</Badge>
          </div>
          <div className="mt-1 truncate text-xs text-muted-foreground">
            target: <span className="mono">{c.target}</span>
          </div>
          <code className="mono mt-1 block overflow-x-auto whitespace-pre rounded bg-background/60 px-2 py-1 text-[11px] text-muted-foreground">
            {c.argv_preview.join(" ")}
          </code>
          {c.prereqs && c.prereqs.length > 0 && (
            <div className="mt-1 text-[11px] text-muted-foreground">
              Prereqs: {c.prereqs.join("; ")}
            </div>
          )}
        </div>
        <Button
          type="button"
          size="sm"
          variant="outline"
          onClick={onPrepare}
          className="shrink-0"
        >
          Prepare
        </Button>
      </div>
    </div>
  );
}

function AttendedExecForm({
  prepared,
  instanceId,
  onClose,
}: {
  prepared: PreparedCandidate;
  instanceId: string;
  onClose: () => void;
}) {
  const [confirmed, setConfirmed] = useState(false);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<{ tone: "ok" | "err"; text: string } | null>(
    null,
  );

  async function run() {
    if (!confirmed || running) return;
    setRunning(true);
    setResult(null);
    try {
      await api.executeCandidate(instanceId, {
        capability_id: prepared.capability_id,
        target: prepared.target,
        approved: true,
      });
      setResult({ tone: "ok", text: "Capability executed. See the scan's event feed for the evidence and approval record." });
    } catch (err) {
      if (err instanceof HttpError && err.status === 501) {
        setResult({
          tone: "err",
          text: "Capability execution gate is not available on this build. The action was approved and in scope, but no gate is wired to run it here.",
        });
      } else if (err instanceof HttpError && err.status === 403) {
        setResult({ tone: "err", text: "Target is outside the authorized engagement scope." });
      } else {
        setResult({ tone: "err", text: "Execution failed. Nothing ran." });
      }
    } finally {
      setRunning(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
      <Card className="w-full max-w-lg">
        <CardContent className="space-y-3 p-4">
          <div className="flex items-start justify-between">
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-amber-500" />
              <h2 className="text-sm font-semibold">Attended execution — {prepared.label}</h2>
            </div>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close"
              className="text-muted-foreground hover:text-foreground"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          <div className="grid grid-cols-[auto,1fr] gap-x-3 gap-y-1 text-xs">
            <span className="text-muted-foreground">Capability</span>
            <span className="mono">{prepared.capability_id}</span>
            <span className="text-muted-foreground">Target</span>
            <span className="mono">{prepared.target}</span>
            <span className="text-muted-foreground">Effect / mode</span>
            <span>
              <Badge variant={effectTone(prepared.effect)}>{prepared.effect}</Badge>{" "}
              <Badge variant="muted">mode: {prepared.mode}</Badge>
            </span>
          </div>

          <div>
            <div className="mb-1 text-xs text-muted-foreground">Command preview</div>
            <code className="mono block overflow-x-auto whitespace-pre rounded bg-muted px-2 py-1.5 text-[11px]">
              {prepared.argv_preview.join(" ")}
            </code>
            <p className="mt-1 text-[11px] text-muted-foreground">
              Angle-bracket placeholders are supplied at run time. Argv is owned
              by the capability, not editable here.
            </p>
          </div>

          {prepared.prereqs && prepared.prereqs.length > 0 && (
            <div className="rounded-md border border-border bg-muted/40 p-2 text-[11px] text-muted-foreground">
              Prerequisites: {prepared.prereqs.join("; ")}
            </div>
          )}

          {result ? (
            <div
              className={cn(
                "rounded-md border p-2 text-xs",
                result.tone === "ok"
                  ? "border-emerald-500/30 bg-emerald-500/5 text-emerald-700 dark:text-emerald-300"
                  : "border-amber-500/40 bg-amber-500/5 text-amber-700 dark:text-amber-300",
              )}
            >
              {result.text}
            </div>
          ) : (
            <label className="flex items-start gap-2 text-xs">
              <input
                type="checkbox"
                checked={confirmed}
                onChange={(e) => setConfirmed(e.target.checked)}
                className="mt-0.5"
              />
              <span>
                I confirm <span className="mono">{prepared.target}</span> is within
                my authorized engagement scope and I am present to supervise this
                action.
              </span>
            </label>
          )}

          <div className="flex justify-end gap-2">
            <Button type="button" variant="outline" size="sm" onClick={onClose}>
              {result ? "Close" : "Cancel"}
            </Button>
            {!result && (
              <Button
                type="button"
                size="sm"
                disabled={!confirmed || running}
                onClick={() => void run()}
              >
                {running ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <>
                    <Play className="mr-1 h-3.5 w-3.5" /> Approve &amp; run
                  </>
                )}
              </Button>
            )}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
