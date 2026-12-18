import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { toast } from "sonner";
import { AlertTriangle, Check, ChevronDown, ChevronUp, X } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useConfirm } from "@/components/ui/confirm";
import { serverErrorText } from "@/api/client";
import { useApprovals, useDecideApproval, useInstances } from "@/api/queries";
import { useI18n } from "@/i18n";
import { ageLabel, scanHasEnded, scanIdFromEngagement } from "@/lib/approvals";
import type { ApprovalRequest } from "@/types/api";

/**
 * Pending operator approvals, shown at the top of every dashboard page while a
 * scan has an action on hold. The capability gate queues a request when a scan
 * asks for something that can change the target (a mutating or approval-mode
 * capability); it stays refused until an operator approves exactly that
 * capability on exactly that target. Only a dashboard session can decide — the
 * server rejects machine tokens on both routes — and a decision cannot be flipped.
 *
 * Approve / Deny go through the themed confirm dialog, so nothing is decided by a
 * stray click, and the dialog says exactly what the decision covers.
 */
export function ApprovalsPanel() {
  const { t } = useI18n();
  const confirm = useConfirm();
  const { data: pending } = useApprovals();
  const { data: instances } = useInstances();
  const decide = useDecideApproval();
  const [expanded, setExpanded] = useState(true);
  const [now, setNow] = useState(() => Date.now());
  const seen = useRef(0);

  const list = pending ?? [];
  const count = list.length;

  // A new request is never hidden: open the panel whenever the count grows.
  useEffect(() => {
    if (count > seen.current) setExpanded(true);
    seen.current = count;
  }, [count]);

  // Keep the "waiting 3m" labels moving between polls.
  useEffect(() => {
    if (count === 0) return;
    const id = setInterval(() => setNow(Date.now()), 15_000);
    return () => clearInterval(id);
  }, [count]);

  if (count === 0) return null;

  const scanById = new Map((instances?.instances ?? []).map((i) => [i.id, i] as const));

  async function onDecide(req: ApprovalRequest, approve: boolean) {
    const tool = req.tool_name || req.capability_id;
    const target = req.target || "(no target: this whole scan)";
    const vars = { tool, effect: req.effect || "held", target };
    const ok = await confirm({
      title: t(approve ? "approvals.confirm.approve.title" : "approvals.confirm.deny.title", vars),
      description: t(approve ? "approvals.confirm.approve.body" : "approvals.confirm.deny.body", vars),
      confirmLabel: t(approve ? "approvals.approve" : "approvals.deny"),
      destructive: !approve,
    });
    if (!ok) return;
    try {
      await decide.mutateAsync({ id: req.id, approve });
      toast.success(t(approve ? "approvals.toast.approved" : "approvals.toast.denied"));
    } catch (err) {
      // 404 / 409 / 503 carry the server's reason (already decided, expired, the
      // queue is unavailable); the list refetches either way.
      toast.error(serverErrorText(err, "Could not record the decision"));
    }
  }

  const busyId = decide.isPending ? decide.variables?.id : undefined;

  return (
    <section
      role="region"
      aria-label={t("approvals.title")}
      data-testid="approvals-panel"
      className="shrink-0 border-b border-amber-500/40 bg-amber-500/10"
    >
      <div className="flex items-center gap-2 px-3 py-2 sm:px-4">
        <AlertTriangle
          className="h-4 w-4 shrink-0 text-amber-700 dark:text-amber-300"
          aria-hidden="true"
        />
        <div className="min-w-0 flex-1 text-sm" aria-live="polite">
          <span className="font-medium text-amber-800 dark:text-amber-200">
            {t("approvals.title")}
          </span>
          <span className="text-amber-800/80 dark:text-amber-200/80">
            {" · "}
            {count === 1 ? t("approvals.count.one") : t("approvals.count.many", { n: count })}
          </span>
        </div>
        <Button
          type="button"
          size="sm"
          variant="ghost"
          onClick={() => setExpanded((v) => !v)}
          aria-expanded={expanded}
          className="shrink-0 gap-1"
        >
          {expanded ? (
            <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
          ) : (
            <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
          )}
          {expanded ? t("approvals.hide") : t("approvals.show")}
        </Button>
      </div>

      {expanded && (
        <div className="max-h-[45vh] space-y-2 overflow-y-auto px-3 pb-3 sm:px-4">
          <p className="text-[11px] text-muted-foreground text-pretty">{t("approvals.hint")}</p>
          <ul className="space-y-2">
            {list.map((req) => {
              const tool = req.tool_name || req.capability_id;
              const scanId = scanIdFromEngagement(req.engagement_id);
              const scan = scanId ? scanById.get(scanId) : undefined;
              // The queue does not know when a scan ends, so a request can outlive
              // its scan (up to the 24h server-side expiry). Nothing is left to repeat
              // the call then: say so, and offer only the decision that clears it.
              const ended = scanHasEnded(scan?.status);
              const busy = busyId === req.id;
              return (
                <li
                  key={req.id}
                  data-testid="approval-request"
                  data-approval-id={req.id}
                  className="rounded-md border border-amber-500/30 bg-card p-3"
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 flex-1 space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="mono text-sm font-semibold">{tool}</span>
                        {req.effect && <Badge variant="warning">{req.effect}</Badge>}
                        <span className="text-[11px] text-muted-foreground">
                          {t("approvals.waiting", { age: ageLabel(req.requested_at, now) })}
                        </span>
                      </div>
                      <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-[11px]">
                        <dt className="text-muted-foreground">{t("approvals.field.target")}</dt>
                        <dd className="mono break-all">{req.target || "—"}</dd>
                        {req.reason && (
                          <>
                            <dt className="text-muted-foreground">{t("approvals.field.why")}</dt>
                            <dd className="text-pretty">{req.reason}</dd>
                          </>
                        )}
                        <dt className="text-muted-foreground">{t("approvals.field.scan")}</dt>
                        <dd className="min-w-0 break-all">
                          {scanId && scan ? (
                            <Link
                              to={`/scans/${scanId}`}
                              className="underline-offset-2 hover:underline"
                            >
                              {scan.name || scan.targets || scanId}
                            </Link>
                          ) : (
                            <span className="mono">{req.engagement_id}</span>
                          )}
                        </dd>
                        <dt className="text-muted-foreground">{t("approvals.field.capability")}</dt>
                        <dd className="mono break-all text-muted-foreground">{req.capability_id}</dd>
                      </dl>
                      {ended && (
                        <p
                          data-testid="approval-ended"
                          className="text-[11px] text-amber-800 dark:text-amber-200 text-pretty"
                        >
                          {t("approvals.ended")}
                        </p>
                      )}
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={busy}
                        onClick={() => void onDecide(req, false)}
                        className="gap-1"
                      >
                        <X className="h-3.5 w-3.5" aria-hidden="true" />
                        {t("approvals.deny")}
                      </Button>
                      {!ended && (
                        <Button
                          type="button"
                          size="sm"
                          disabled={busy}
                          onClick={() => void onDecide(req, true)}
                          className="gap-1"
                        >
                          <Check className="h-3.5 w-3.5" aria-hidden="true" />
                          {t("approvals.approve")}
                        </Button>
                      )}
                    </div>
                  </div>
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </section>
  );
}
