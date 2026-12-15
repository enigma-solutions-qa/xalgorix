import { Link } from "react-router-dom";
import {
  AlertTriangle,
  Bot,
  CircleDot,
  Loader2,
  Wrench,
  type LucideIcon,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { useStatus, useVersion, useInstances, useTools } from "@/api/queries";

/**
 * GlobalStatusBar — a slim, honest operational-state strip under the topbar.
 *
 * Every chip is backed by a real signal (no decorative/hardcoded metrics):
 *   - Environment: the status endpoint is reachable (+ running version).
 *   - AI: /api/version reports a configured provider/model.
 *   - Activity: running assessment count from /api/status.
 *   - Failures: instances currently in a failed/error state (shown only when >0).
 *
 * Signals that have no honest source yet (installed-tool availability →
 * Tool Explorer; active engagement → Engagements; pending approvals →
 * AI Assistant) are intentionally omitted until their slice wires them, rather
 * than shown as a fake indicator.
 */
type Tone = "ok" | "warn" | "bad" | "run" | "idle";

const TONE: Record<Tone, string> = {
  ok: "border-emerald-500/30 bg-emerald-500/5 text-emerald-700 dark:text-emerald-300",
  warn: "border-amber-500/30 bg-amber-500/5 text-amber-700 dark:text-amber-300",
  bad: "border-red-500/30 bg-red-500/5 text-red-700 dark:text-red-300",
  run: "border-amber-500/30 bg-amber-500/5 text-amber-700 dark:text-amber-300",
  idle: "border-border bg-muted/40 text-muted-foreground",
};

const DOT: Record<Tone, string> = {
  ok: "bg-emerald-500",
  warn: "bg-amber-500",
  bad: "bg-red-500",
  run: "bg-amber-500 pulse-dot",
  idle: "bg-muted-foreground",
};

function Chip({
  tone,
  icon: Icon,
  label,
  spin,
  dot,
  title,
}: {
  tone: Tone;
  icon?: LucideIcon;
  label: string;
  spin?: boolean;
  dot?: boolean;
  title?: string;
}) {
  return (
    <span
      title={title}
      className={cn(
        "inline-flex shrink-0 items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs",
        TONE[tone],
      )}
    >
      {dot && <span className={cn("h-1.5 w-1.5 rounded-full", DOT[tone])} />}
      {Icon && <Icon className={cn("h-3 w-3", spin && "animate-spin")} aria-hidden />}
      <span className="truncate">{label}</span>
    </span>
  );
}

export function GlobalStatusBar() {
  const { data: status, isError } = useStatus();
  const { data: version } = useVersion();
  const { data: instances } = useInstances();
  const { data: tools } = useTools();

  const online = !isError && !!status;
  const running = status?.running_instances ?? (status?.running ? 1 : 0);
  const failed = (instances?.instances ?? []).filter(
    (i) => i.status === "failed" || i.status === "error",
  ).length;
  const aiOk = version?.ai?.configured ?? false;
  const aiLabel = version?.ai?.model || version?.ai?.provider || "configured";

  return (
    <div
      className="flex items-center gap-2 overflow-x-auto border-b border-border bg-card/40 px-3 py-1.5 sm:px-4"
      aria-label="Platform status"
    >
      <Chip
        tone={online ? "ok" : "bad"}
        dot
        label={
          online
            ? `Kali env${version?.version ? ` · v${version.version}` : ""}`
            : "Environment unreachable"
        }
        title={online ? "The scanner backend is reachable" : "Cannot reach the scanner backend"}
      />
      <Chip
        tone={aiOk ? "ok" : "warn"}
        icon={Bot}
        label={aiOk ? `AI · ${aiLabel}` : "AI not configured"}
        title={aiOk ? `AI provider: ${version?.ai?.provider ?? "?"}` : "No AI provider/model configured"}
      />
      {tools && (
        <Link to="/tools" className="shrink-0">
          <Chip
            tone={tools.missing === 0 ? "ok" : "warn"}
            icon={Wrench}
            label={`Tools ${tools.installed}/${tools.total}`}
            title={
              tools.missing > 0
                ? `${tools.missing} supported tools not installed`
                : "All supported tools installed"
            }
          />
        </Link>
      )}
      {running > 0 ? (
        <Chip
          tone="run"
          icon={Loader2}
          spin
          label={`${running} assessment${running > 1 ? "s" : ""} running`}
        />
      ) : (
        <Chip tone="idle" icon={CircleDot} label="Idle" />
      )}
      {failed > 0 && (
        <Link to="/scans?status=failed" className="shrink-0">
          <Chip
            tone="bad"
            icon={AlertTriangle}
            label={`${failed} failed`}
            title="One or more executions are in a failed state"
          />
        </Link>
      )}
    </div>
  );
}
