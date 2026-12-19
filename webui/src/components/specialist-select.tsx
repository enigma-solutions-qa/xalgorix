import { useEffect, useMemo, useState } from "react";
import { Badge } from "@/components/ui/badge";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Loader2, ShieldCheck, Sparkles, Wand2 } from "lucide-react";
import { cn } from "@/lib/utils";
import { useSpecialistClassify, useSpecialists } from "@/api/queries";
import { useI18n } from "@/i18n";
import type { SpecialistExecutionMode, SpecialistProfile } from "@/types/api";

// Operator selection carried into ScanRequest.specialists / specialist_mode.
// Empty specialists => the backend auto-classifies at scan time; specialist_mode
// "" => each profile's own default execution mode applies.
export interface SpecialistSelection {
  specialists: string[];
  specialist_mode: SpecialistExecutionMode | "";
}

const MODE_SENTINEL = "__default__";

const STATUS_BADGE: Record<
  string,
  { variant: "success" | "warning" | "muted"; title: string }
> = {
  strong: { variant: "success", title: "Existing skills cover this discipline well." },
  partial: { variant: "warning", title: "Core skills exist, with named gaps." },
  gap: { variant: "muted", title: "Discipline largely absent from the catalog; needs new skills." },
};

function StatusBadge({ status }: { status: string }) {
  const s = STATUS_BADGE[status] ?? STATUS_BADGE.gap;
  return (
    <Badge variant={s.variant} className="px-1 py-0 text-[10px]" title={s.title}>
      {status}
    </Badge>
  );
}

// Debounce a value so the live classify preview does not fire on every keystroke.
function useDebouncedValue<T>(value: T, delayMs: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), delayMs);
    return () => clearTimeout(t);
  }, [value, delayMs]);
  return v;
}

export function SpecialistSelect({
  value,
  onChange,
  instruction,
  target,
  authorizationAvailable = true,
}: {
  value: SpecialistSelection;
  onChange: (next: SpecialistSelection) => void;
  instruction: string;
  target: string;
  // False where the form has nowhere to record an authorization (a schedule), so
  // the "Profile default" note must not tell the operator to authorize the scan.
  authorizationAvailable?: boolean;
}) {
  const { t } = useI18n();
  const { data: catalog, isLoading, isError } = useSpecialists();
  const [selMode, setSelMode] = useState<"auto" | "manual">(
    value.specialists.length > 0 ? "manual" : "auto",
  );

  const dInstr = useDebouncedValue(instruction, 400);
  const dTarget = useDebouncedValue(target, 400);
  const classify = useSpecialistClassify(dInstr, dTarget, selMode === "auto");

  const byId = useMemo(() => {
    const m = new Map<string, SpecialistProfile>();
    catalog?.profiles.forEach((p) => m.set(p.id, p));
    return m;
  }, [catalog]);

  function chooseSelMode(next: "auto" | "manual") {
    setSelMode(next);
    // Auto means "let the backend classify" — clear any explicit selection so
    // the request text drives it (matching resolveScanSpecialists).
    if (next === "auto" && value.specialists.length > 0) {
      onChange({ ...value, specialists: [] });
    }
  }

  function toggle(id: string) {
    const has = value.specialists.includes(id);
    onChange({
      ...value,
      specialists: has
        ? value.specialists.filter((x) => x !== id)
        : [...value.specialists, id],
    });
  }

  function setExecMode(v: string) {
    onChange({
      ...value,
      specialist_mode: v === MODE_SENTINEL ? "" : (v as SpecialistExecutionMode),
    });
  }

  // Graceful degrade: if the catalog endpoint is missing (older server) or
  // errors, don't block the form — scans still run the base methodology.
  if (isError) {
    return (
      <p className="text-[11px] text-muted-foreground">
        Specialist catalog unavailable (server may predate the specialist endpoints).
        Scans run the base methodology; discipline selection is disabled.
      </p>
    );
  }
  if (isLoading || !catalog) {
    return (
      <p className="flex items-center gap-2 text-[11px] text-muted-foreground">
        <Loader2 className="h-3 w-3 animate-spin" /> Loading specialist catalog…
      </p>
    );
  }

  const previewIds = classify.data?.ids ?? [];
  const execModes = catalog.execution_modes;

  return (
    <div className="space-y-4">
      {/* Selection mode: auto-detect vs choose */}
      <div className="inline-flex rounded-md border border-border p-0.5 text-xs">
        {(["auto", "manual"] as const).map((m) => (
          <button
            key={m}
            type="button"
            onClick={() => chooseSelMode(m)}
            className={cn(
              "flex items-center gap-1.5 rounded px-2.5 py-1 font-medium transition-colors",
              selMode === m
                ? "bg-primary text-primary-foreground"
                : "text-muted-foreground hover:text-foreground",
            )}
          >
            {m === "auto" ? (
              <Wand2 className="h-3 w-3" />
            ) : (
              <Sparkles className="h-3 w-3" />
            )}
            {m === "auto" ? "Auto-detect" : "Choose disciplines"}
          </button>
        ))}
      </div>

      {selMode === "auto" ? (
        <div className="space-y-2">
          <p className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
            Disciplines the agent will auto-select from your instruction + target
            {classify.isFetching && <Loader2 className="h-3 w-3 animate-spin" />}
          </p>
          {previewIds.length > 0 ? (
            <div className="flex flex-wrap gap-1.5">
              {previewIds.map((id) => {
                const p = byId.get(id);
                return (
                  <span
                    key={id}
                    className="inline-flex items-center gap-1.5 rounded-md border border-primary/40 bg-primary/5 px-2 py-0.5 text-xs"
                  >
                    <span className="font-mono text-[10px] text-muted-foreground">
                      {id}
                    </span>
                    {p?.name ?? id}
                    {p && <StatusBadge status={p.status} />}
                  </span>
                );
              })}
            </div>
          ) : (
            <p className="text-[11px] text-muted-foreground">
              No discipline detected from your text yet — add detail to the
              instruction/target, or switch to{" "}
              <span className="font-medium">Choose disciplines</span>. The scan
              still runs: the server assigns disciplines from the full
              instruction it builds, which is more than this preview reads.
            </p>
          )}
        </div>
      ) : (
        <div className="space-y-2">
          <p className="text-[11px] text-muted-foreground">
            {value.specialists.length > 0
              ? `${value.specialists.length} selected — a multi-specialist engagement shares one context.`
              : "Pick one or more disciplines (or switch to Auto-detect)."}
          </p>
          <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
            {catalog.profiles.map((p) => {
              const active = value.specialists.includes(p.id);
              return (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => toggle(p.id)}
                  title={p.role}
                  className={cn(
                    "flex items-start gap-2 rounded-md border px-2.5 py-2 text-left text-xs transition-colors",
                    active
                      ? "border-primary/70 bg-primary/5 ring-1 ring-primary/30"
                      : "border-border hover:border-primary/40",
                  )}
                >
                  <span className="mt-0.5 font-mono text-[10px] text-muted-foreground">
                    {p.id}
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="flex items-center gap-1.5">
                      <span className="truncate font-medium">{p.name}</span>
                      <StatusBadge status={p.status} />
                    </span>
                    <span className="mt-0.5 block truncate text-[10px] text-muted-foreground">
                      default: {p.default_mode}
                    </span>
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      )}

      {/* Execution mode (applies to every selected discipline) */}
      <div className="space-y-1.5">
        <label className="text-xs font-medium">Execution mode</label>
        <Select
          value={value.specialist_mode || MODE_SENTINEL}
          onValueChange={setExecMode}
        >
          <SelectTrigger className="h-8 text-xs">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={MODE_SENTINEL}>Profile default</SelectItem>
            {execModes.map((m) => (
              <SelectItem key={m.id} value={m.id}>
                {m.id}
                {" — "}
                {m.enforced ? t("modes.option.passive") : t("modes.option.other")}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {/* What each mode really enforces — and what it does not. The `enforced`
            flag from /api/specialists is true only for passive and stays that way
            on purpose; the typed-capability, shell and request gates do the rest,
            within the limits modes.limits states (see modes.* copy). */}
        <div
          className="flex items-start gap-1.5 text-[10px] text-muted-foreground"
          data-testid="mode-enforcement-copy"
        >
          <ShieldCheck className="mt-0.5 h-3 w-3 shrink-0" />
          <div className="space-y-1">
            <p>{t("modes.passive")}</p>
            <p>{t("modes.gated")}</p>
            <p>{t("modes.limits")}</p>
            {!value.specialist_mode && (
              <p>{t(authorizationAvailable ? "modes.default" : "modes.default.noauth")}</p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
