import { useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  ChevronLeft,
  Crosshair,
  Loader2,
  Play,
  Settings2,
  ShieldCheck,
  Target,
  Wrench,
} from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";
import { useSpecialists, useStartScan, useTools } from "@/api/queries";
import type { SpecialistExecutionMode } from "@/types/api";

// Specialist assessment screen (one per A–R discipline, route /specialists/:id).
// Everything shown is real catalog data (GET /api/specialists) cross-referenced
// with the installed tools (GET /api/tools). "Run assessment" starts a scan
// scoped to this discipline — the backend applies the discipline's tool
// guidance + scope/safety — and lands on the normal scan detail view where
// findings and evidence accrue. No tool is run directly from the browser; the
// autonomous agent executes the discipline's tools, as the engine already does.

const MODES: SpecialistExecutionMode[] = [
  "passive",
  "active",
  "approval",
  "attended",
];

function statusVariant(s: string): "success" | "warning" | "muted" {
  if (s === "strong") return "success";
  if (s === "partial") return "warning";
  return "muted";
}

// A passive posture keeps the engine passive; any other posture runs active and
// the backend applies the discipline's approval/attended gating on top.
function intensityFor(mode: string): "passive" | "active" {
  return mode === "passive" ? "passive" : "active";
}

export default function SpecialistDetailPage() {
  const { id = "" } = useParams();
  const wantId = id.toUpperCase();
  const nav = useNavigate();
  const { data, isLoading } = useSpecialists();
  const { data: toolsCat } = useTools();
  const startScan = useStartScan();

  const [target, setTarget] = useState("");
  const [mode, setMode] = useState("");
  const [instruction, setInstruction] = useState("");
  const [error, setError] = useState<string | null>(null);

  const profile = useMemo(
    () => (data?.profiles ?? []).find((p) => p.id === wantId),
    [data, wantId],
  );
  const installed = useMemo(() => {
    const s = new Set<string>();
    for (const t of toolsCat?.tools ?? []) if (t.installed) s.add(t.name);
    return s;
  }, [toolsCat]);
  const suggestedTarget = useMemo(() => {
    const m = profile?.local_test_target?.match(/https?:\/\/[^\s,)]+/);
    return m ? m[0] : "";
  }, [profile]);
  const effectiveMode: SpecialistExecutionMode | "" = useMemo(() => {
    const raw = mode || profile?.default_mode || "";
    return (MODES as string[]).includes(raw)
      ? (raw as SpecialistExecutionMode)
      : "";
  }, [mode, profile]);

  async function run() {
    if (!profile) return;
    const tgt = target.trim();
    if (!tgt) {
      setError("Enter a target to assess.");
      return;
    }
    setError(null);
    try {
      const res = await startScan.mutateAsync({
        targets: [tgt],
        specialists: [profile.id],
        specialist_mode: effectiveMode || undefined,
        scan_intensity: intensityFor(effectiveMode),
        recon_mode: intensityFor(effectiveMode),
        instruction: instruction.trim() || undefined,
      });
      const sid =
        (res as { instance_id?: string }).instance_id ||
        (res as { id?: string }).id;
      nav(sid ? `/scans/${sid}` : "/scans");
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to start assessment",
      );
    }
  }

  if (isLoading) {
    return (
      <div className="py-16 text-center text-sm text-muted-foreground">
        Loading the specialist…
      </div>
    );
  }
  if (!profile) {
    return (
      <div className="mx-auto max-w-3xl space-y-4">
        <Button
          variant="ghost"
          size="sm"
          onClick={() => nav("/specialists")}
          className="text-muted-foreground"
        >
          <ChevronLeft className="h-3.5 w-3.5" /> All specialists
        </Button>
        <Card>
          <CardContent className="py-10 text-center text-sm text-muted-foreground">
            Unknown specialist{wantId ? ` “${wantId}”` : ""}. Pick a discipline
            from the catalog.
          </CardContent>
        </Card>
      </div>
    );
  }

  const tools = profile.relevant_tools ?? [];
  const installedTools = tools.filter((t) => installed.has(t));
  const missingTools = tools.filter((t) => !installed.has(t));

  return (
    <div className="mx-auto max-w-3xl space-y-5">
      <div>
        <Button
          variant="ghost"
          size="sm"
          onClick={() => nav("/specialists")}
          className="text-muted-foreground"
        >
          <ChevronLeft className="h-3.5 w-3.5" /> All specialists
        </Button>
        <div className="mt-2 flex items-start gap-3">
          <span className="mono flex h-9 w-9 shrink-0 items-center justify-center rounded-md bg-primary/15 text-base font-semibold text-primary">
            {profile.id}
          </span>
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-balance">
              {profile.name}
            </h1>
            <div className="mt-1 flex flex-wrap items-center gap-1.5">
              <Badge variant={statusVariant(profile.status)}>
                {profile.status}
              </Badge>
              {profile.execution_modes.map((m) => (
                <span
                  key={m}
                  title={
                    m === "passive"
                      ? "Backend-enforced floor"
                      : "Agent-guided posture (not hard-enforced)"
                  }
                  className={cn(
                    "rounded-sm border px-1 py-0.5 text-[10px]",
                    m === "passive"
                      ? "border-emerald-500/40 text-emerald-600 dark:text-emerald-400"
                      : "border-border text-muted-foreground",
                  )}
                >
                  {m}
                  {m === "passive" ? " ⚓" : ""}
                </span>
              ))}
            </div>
          </div>
        </div>
        <p className="mt-3 text-sm text-muted-foreground text-pretty">
          {profile.role}
        </p>
      </div>

      {/* Scoped launcher */}
      <Card className="border-primary/40 bg-primary/[0.04]">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Play className="h-4 w-4" /> Run this assessment
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="target" className="flex items-center gap-2">
              <Target className="h-3.5 w-3.5 text-muted-foreground" /> Target
            </Label>
            <Input
              id="target"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder={
                suggestedTarget || "example.com or https://app.example.com"
              }
              className="mono text-xs"
            />
            {suggestedTarget && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="gap-1"
                onClick={() => setTarget(suggestedTarget)}
              >
                <Crosshair className="h-3.5 w-3.5" /> Use {suggestedTarget}
              </Button>
            )}
          </div>

          {profile.execution_modes.length > 1 && (
            <div className="space-y-2">
              <Label>Posture</Label>
              <div className="flex flex-wrap gap-1.5">
                {profile.execution_modes.map((m) => {
                  const active = effectiveMode === m;
                  return (
                    <button
                      type="button"
                      key={m}
                      onClick={() => setMode(m)}
                      className={cn(
                        "rounded-md border px-2.5 py-1.5 text-xs capitalize transition-colors",
                        active
                          ? "border-primary/70 bg-primary/10 text-foreground"
                          : "border-border text-muted-foreground hover:text-foreground",
                      )}
                    >
                      {m}
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          <div className="space-y-2">
            <Label htmlFor="assess-instruction">
              Extra instruction{" "}
              <span className="font-normal text-muted-foreground">
                (optional)
              </span>
            </Label>
            <Textarea
              id="assess-instruction"
              rows={2}
              value={instruction}
              onChange={(e) => setInstruction(e.target.value)}
              placeholder="Narrow the focus, name endpoints to prioritise, etc."
            />
          </div>

          {error && (
            <div className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm text-destructive">
              {error}
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2">
            <Button onClick={run} disabled={!target.trim() || startScan.isPending}>
              {startScan.isPending ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Play className="h-3.5 w-3.5" />
              )}
              Run assessment
            </Button>
            <Link
              to={`/scans/new?specialists=${profile.id}${
                profile.default_mode
                  ? `&specialist_mode=${encodeURIComponent(profile.default_mode)}`
                  : ""
              }`}
            >
              <Button variant="ghost" size="sm" className="gap-1">
                <Settings2 className="h-3.5 w-3.5" /> Full scan options
              </Button>
            </Link>
          </div>
          <p className="text-[11px] text-muted-foreground">
            Starts a scan scoped to this discipline and opens its live view. The
            agent runs the discipline&apos;s tools; scope and safety stay
            enforced by the backend.
          </p>
        </CardContent>
      </Card>

      {/* Tools this assessment runs */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Wrench className="h-4 w-4" /> Tools this assessment runs
            <span className="ml-1 text-[11px] font-normal text-muted-foreground">
              {installedTools.length}/{tools.length} installed here
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-[11px] text-muted-foreground text-pretty">
            The agent prefers these tool families for this discipline and
            verifies each in the tool registry before use.
          </p>
          {installedTools.length > 0 && (
            <div className="space-y-1">
              <div className="text-[11px] font-medium text-foreground">
                Installed
              </div>
              <div className="flex flex-wrap gap-1">
                {installedTools.map((t) => (
                  <span
                    key={t}
                    className="mono rounded-sm border border-emerald-500/40 px-1 py-0.5 text-[10px] text-emerald-600 dark:text-emerald-400"
                  >
                    ✓ {t}
                  </span>
                ))}
              </div>
            </div>
          )}
          {missingTools.length > 0 && (
            <div className="space-y-1">
              <div className="text-[11px] font-medium text-foreground">
                Not installed here
              </div>
              <div className="flex flex-wrap gap-1">
                {missingTools.map((t) => (
                  <span
                    key={t}
                    className="mono rounded-sm border border-border px-1 py-0.5 text-[10px] text-muted-foreground/60"
                  >
                    {t}
                  </span>
                ))}
              </div>
            </div>
          )}
          {tools.length === 0 && (
            <p className="text-[11px] text-muted-foreground">
              No specific tools listed — this discipline relies on the agent&apos;s
              general capabilities.
            </p>
          )}
        </CardContent>
      </Card>

      {/* Objectives */}
      {profile.objectives.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Objectives</CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="list-disc space-y-1 pl-4 text-xs text-muted-foreground">
              {profile.objectives.map((o, i) => (
                <li key={i}>{o}</li>
              ))}
            </ul>
          </CardContent>
        </Card>
      )}

      {/* Scope & restrictions */}
      {(profile.mandatory_restrictions || profile.local_test_target) && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldCheck className="h-4 w-4" /> Scope &amp; safety
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 text-xs">
            {profile.mandatory_restrictions && (
              <p className="text-muted-foreground">
                {profile.mandatory_restrictions}
              </p>
            )}
            {profile.local_test_target && (
              <div>
                <span className="font-medium text-foreground">
                  Suggested lab target:{" "}
                </span>
                <span className="mono text-muted-foreground">
                  {profile.local_test_target}
                </span>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* Gaps (partial/gap disciplines) */}
      {profile.status !== "strong" && profile.gaps && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Known gaps</CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-xs text-muted-foreground text-pretty">
              {profile.gaps}
            </p>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
