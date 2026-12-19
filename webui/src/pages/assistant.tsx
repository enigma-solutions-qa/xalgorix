import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Activity, Bot, ExternalLink, Loader2, Send } from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import { api } from "@/api/client";
import { useInstances } from "@/api/queries";
import type { ScanInstance } from "@/types/api";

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
  const [draft, setDraft] = useState("");
  const [sending, setSending] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);

  const turns = selected ? (threads[selected.id] ?? []) : [];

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
                  aria-label="Send message"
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
    </div>
  );
}
