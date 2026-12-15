import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { ChevronDown, Play, Search } from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";
import { useSpecialists, useTools } from "@/api/queries";
import type { SpecialistProfile } from "@/types/api";

// Specialist Assessments (P2.4): a browsable catalog of the 19 A–S disciplines
// served by GET /api/specialists (S0). Everything shown is real catalog data —
// coverage status, objectives, execution postures, tools, restrictions, gaps —
// and each discipline's relevant_tools are cross-referenced against the live
// installed set from GET /api/tools (P2.2) so "✓ installed here" is honest, not
// assumed. "Assess" deep-links to New Scan with the discipline preselected.

const STATUS_FILTERS = ["all", "strong", "working", "thin"] as const;
type StatusFilter = (typeof STATUS_FILTERS)[number];

function statusVariant(s: string): "success" | "warning" | "muted" {
  if (s === "strong") return "success";
  if (s === "working") return "warning";
  return "muted"; // thin
}

export default function SpecialistsPage() {
  const { data, isLoading, isError } = useSpecialists();
  const { data: toolsCat } = useTools();
  const [q, setQ] = useState("");
  const [status, setStatus] = useState<StatusFilter>("all");
  const [open, setOpen] = useState<string | null>(null);

  const installed = useMemo(() => {
    const s = new Set<string>();
    for (const t of toolsCat?.tools ?? []) if (t.installed) s.add(t.name);
    return s;
  }, [toolsCat]);

  const profiles = data?.profiles ?? [];
  const counts = useMemo(() => {
    const c = { strong: 0, working: 0, thin: 0 };
    for (const p of profiles) {
      if (p.status in c) c[p.status as keyof typeof c]++;
    }
    return c;
  }, [profiles]);

  const capsWiredCount = useMemo(
    () => profiles.filter((p) => p.caps_wired).length,
    [profiles],
  );

  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return profiles.filter((p) => {
      if (status !== "all" && p.status !== status) return false;
      if (!needle) return true;
      return (
        p.id.toLowerCase() === needle ||
        p.name.toLowerCase().includes(needle) ||
        p.role.toLowerCase().includes(needle) ||
        p.relevant_tools.some((t) => t.toLowerCase().includes(needle))
      );
    });
  }, [profiles, q, status]);

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">
          Specialist Assessments
        </h1>
        <p className="mt-1 text-sm text-muted-foreground">
          The 19 A–S security disciplines the agent can assume. Each shows its
          real coverage status, execution postures, and the tools it draws on
          (checked against what's installed here). Launch a scoped assessment
          from any card.
        </p>
      </div>

      {data && (
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="muted">{profiles.length} disciplines</Badge>
          <Badge variant="success">{counts.strong} strong</Badge>
          <Badge variant="warning">{counts.working} working</Badge>
          <Badge variant="muted">{counts.thin} thin</Badge>
          <Badge variant="muted">
            {capsWiredCount}/{profiles.length} typed caps wired
          </Badge>
          {data.version && (
            <span className="text-xs text-muted-foreground">
              catalog v{data.version}
            </span>
          )}
        </div>
      )}

      <Card>
        <CardContent className="p-3">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={q}
                onChange={(e) => setQ(e.target.value)}
                placeholder="Search disciplines, roles, tools…"
                className="pl-9"
              />
            </div>
            <div className="flex gap-1">
              {STATUS_FILTERS.map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setStatus(f)}
                  className={cn(
                    "rounded-md border px-2.5 py-1.5 text-xs capitalize transition-colors",
                    status === f
                      ? "border-primary/70 bg-primary/5 text-foreground"
                      : "border-border text-muted-foreground hover:text-foreground",
                  )}
                >
                  {f}
                </button>
              ))}
            </div>
          </div>
        </CardContent>
      </Card>

      {isLoading ? (
        <Card>
          <CardContent className="py-10 text-center text-sm text-muted-foreground">
            Loading the specialist catalog…
          </CardContent>
        </Card>
      ) : isError ? (
        <Card>
          <CardContent className="py-10 text-center text-sm text-muted-foreground">
            Specialist catalog unavailable (endpoint missing or server out of
            date).
          </CardContent>
        </Card>
      ) : (
        <div className="grid gap-3 lg:grid-cols-2">
          {filtered.map((p) => (
            <SpecialistCard
              key={p.id}
              p={p}
              installed={installed}
              open={open === p.id}
              onToggle={() => setOpen(open === p.id ? null : p.id)}
            />
          ))}
          {filtered.length === 0 && (
            <Card className="lg:col-span-2">
              <CardContent className="py-10 text-center text-sm text-muted-foreground">
                No disciplines match.
              </CardContent>
            </Card>
          )}
        </div>
      )}
    </div>
  );
}

function SpecialistCard({
  p,
  installed,
  open,
  onToggle,
}: {
  p: SpecialistProfile;
  installed: Set<string>;
  open: boolean;
  onToggle: () => void;
}) {
  return (
    <Card>
      <CardContent className="space-y-3 p-4">
        <div className="flex items-start justify-between gap-2">
          <div className="flex items-start gap-2">
            <span className="mono flex h-6 w-6 shrink-0 items-center justify-center rounded bg-muted text-xs font-semibold">
              {p.id}
            </span>
            <div>
              <div className="text-sm font-semibold leading-tight">{p.name}</div>
              <div className="mt-1 flex flex-wrap items-center gap-1.5">
                <Badge variant={statusVariant(p.status)}>{p.status}</Badge>
                <Badge
                  variant={p.caps_wired ? "success" : "muted"}
                  title={
                    p.caps_wired
                      ? "A typed capability layer is wired for this discipline"
                      : p.caps_note ||
                        "No typed capabilities wired yet (free-form tooling only)"
                  }
                >
                  {p.caps_wired ? "typed caps: yes" : "typed caps: no"}
                </Badge>
                {p.execution_modes.map((m) => (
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
          <Link to={`/specialists/${p.id}`} className="shrink-0">
            <Button size="sm" className="gap-1">
              <Play className="h-3 w-3" /> Assess
            </Button>
          </Link>
        </div>

        <p className="text-xs text-muted-foreground">{p.role}</p>

        <button
          type="button"
          onClick={onToggle}
          className="flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
        >
          <ChevronDown
            className={cn("h-3.5 w-3.5 transition-transform", open && "rotate-180")}
          />
          {open ? "Hide detail" : "Objectives, tools & scope"}
        </button>

        {open && (
          <div className="space-y-3 border-t border-border/60 pt-3 text-xs">
            {p.objectives.length > 0 && (
              <div>
                <div className="mb-1 font-medium text-foreground">Objectives</div>
                <ul className="list-disc space-y-0.5 pl-4 text-muted-foreground">
                  {p.objectives.map((o, i) => (
                    <li key={i}>{o}</li>
                  ))}
                </ul>
              </div>
            )}
            {p.relevant_tools.length > 0 && (
              <div>
                <div className="mb-1 font-medium text-foreground">
                  Tools{" "}
                  <span className="font-normal text-muted-foreground">
                    (✓ installed here)
                  </span>
                </div>
                <div className="flex flex-wrap gap-1">
                  {p.relevant_tools.map((t) => {
                    const have = installed.has(t);
                    return (
                      <span
                        key={t}
                        className={cn(
                          "mono rounded-sm border px-1 py-0.5 text-[10px]",
                          have
                            ? "border-emerald-500/40 text-emerald-600 dark:text-emerald-400"
                            : "border-border text-muted-foreground/60",
                        )}
                      >
                        {have ? "✓ " : ""}
                        {t}
                      </span>
                    );
                  })}
                </div>
              </div>
            )}
            {p.mandatory_restrictions && (
              <div>
                <div className="mb-1 font-medium text-foreground">
                  Restrictions
                </div>
                <p className="text-muted-foreground">
                  {p.mandatory_restrictions}
                </p>
              </div>
            )}
            {p.local_test_target && (
              <div>
                <span className="font-medium text-foreground">
                  Local test target:{" "}
                </span>
                <span className="mono text-muted-foreground">
                  {p.local_test_target}
                </span>
              </div>
            )}
            {p.status !== "strong" && p.gaps && (
              <div>
                <div className="mb-1 font-medium text-foreground">Gaps</div>
                <p className="text-muted-foreground">{p.gaps}</p>
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
