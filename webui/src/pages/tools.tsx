import { useMemo, useState } from "react";
import {
  CheckCircle2,
  Search,
  TerminalSquare,
  XCircle,
} from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";
import { useTools, useSpecialists } from "@/api/queries";

const FILTERS = ["all", "installed", "missing"] as const;
type Filter = (typeof FILTERS)[number];

// Tool Explorer (P2.2): the supported toolbox derived from the A–R specialists'
// relevant_tools, with real installed/missing status probed by the backend in
// this container. Browse + filter + see which discipline uses each tool; an
// installed tool can be launched manually in the operator terminal.
export default function ToolExplorerPage() {
  const { data, isLoading, isError } = useTools();
  const { data: specCat } = useSpecialists();
  const [q, setQ] = useState("");
  const [filter, setFilter] = useState<Filter>("all");

  const specName = useMemo(() => {
    const m = new Map<string, string>();
    for (const p of specCat?.profiles ?? []) m.set(p.id, p.name);
    return m;
  }, [specCat]);

  const tools = data?.tools ?? [];
  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return tools.filter((t) => {
      if (filter === "installed" && !t.installed) return false;
      if (filter === "missing" && t.installed) return false;
      if (!needle) return true;
      return (
        t.name.toLowerCase().includes(needle) ||
        t.disciplines.some(
          (d) =>
            d.toLowerCase() === needle ||
            (specName.get(d) ?? "").toLowerCase().includes(needle),
        )
      );
    });
  }, [tools, q, filter, specName]);

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Tool Explorer</h1>
        <p className="mt-1 text-sm text-muted-foreground">
          The supported toolbox, drawn from the A–S specialists and probed for
          availability in this environment. The agent selects and runs these
          automatically; experienced testers can also launch an installed tool
          in the operator terminal.
        </p>
      </div>

      {data && (
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="muted">{data.total} supported</Badge>
          <Badge variant="success">{data.installed} installed</Badge>
          <Badge variant={data.missing > 0 ? "warning" : "muted"}>
            {data.missing} missing
          </Badge>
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
                placeholder="Search tools or disciplines…"
                className="pl-9"
              />
            </div>
            <div className="flex gap-1">
              {FILTERS.map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setFilter(f)}
                  className={cn(
                    "rounded-md border px-2.5 py-1.5 text-xs capitalize transition-colors",
                    filter === f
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
            Probing the toolbox…
          </CardContent>
        </Card>
      ) : isError ? (
        <Card>
          <CardContent className="py-10 text-center text-sm text-muted-foreground">
            Tool inventory unavailable (endpoint missing or server out of date).
          </CardContent>
        </Card>
      ) : (
        <Card>
          <CardContent className="p-0">
            <ul className="divide-y divide-border/60">
              {filtered.map((t) => (
                <li
                  key={t.name}
                  className="flex flex-wrap items-center gap-2 px-4 py-2.5 text-sm"
                >
                  {t.installed ? (
                    <CheckCircle2
                      className="h-4 w-4 shrink-0 text-emerald-500"
                      aria-hidden
                    />
                  ) : (
                    <XCircle
                      className="h-4 w-4 shrink-0 text-muted-foreground/40"
                      aria-hidden
                    />
                  )}
                  <span className="mono font-medium">{t.name}</span>
                  {t.installed ? (
                    <Badge variant="success">installed</Badge>
                  ) : (
                    <Badge variant="muted">missing</Badge>
                  )}
                  <span className="flex flex-wrap gap-1">
                    {t.disciplines.map((d) => (
                      <span
                        key={d}
                        title={specName.get(d) ?? d}
                        className="rounded-sm border border-border bg-muted/40 px-1 py-0.5 text-[10px] text-muted-foreground"
                      >
                        {d}
                      </span>
                    ))}
                  </span>
                  <span className="ml-auto flex items-center gap-2">
                    {t.path && (
                      <span className="hidden max-w-[22ch] truncate text-xs text-muted-foreground/70 mono lg:inline">
                        {t.path}
                      </span>
                    )}
                    {t.installed && (
                      <a
                        href="http://127.0.0.1:7681"
                        target="_blank"
                        rel="noreferrer"
                        title={`Run ${t.name} in the operator terminal`}
                        className="inline-flex shrink-0 items-center gap-1 rounded-md border border-border px-2 py-1 text-xs text-muted-foreground hover:text-foreground"
                      >
                        <TerminalSquare className="h-3 w-3" /> Run
                      </a>
                    )}
                  </span>
                </li>
              ))}
              {filtered.length === 0 && (
                <li className="px-4 py-10 text-center text-sm text-muted-foreground">
                  No tools match.
                </li>
              )}
            </ul>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
