import { type ReactNode, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { ExternalLink, FileSearch, Search, ShieldCheck } from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { useFindingsList } from "@/api/queries";
import { dedupFindings, severityRank, type FlatFinding } from "@/lib/findings";
import { normalizeSeverity } from "@/lib/utils";

// Evidence (P2.6): a proof-centric cut over the real findings served by GET
// /api/findings. Every block shown is a field the scan actually produced
// (exploitation proof, verification method, PoC, technical analysis) — nothing
// is synthesized for display, and a finding appears only if it carries at least
// one of those. This is distinct from /findings (the full tabular inventory);
// here the emphasis is the proof behind confirmed issues.

function hasEvidence(f: FlatFinding): boolean {
  return Boolean(
    f.verified ||
      f.exploitation_proof?.trim() ||
      f.poc_script?.trim() ||
      f.verification_method?.trim(),
  );
}

function sevVariant(sev: string): "destructive" | "warning" | "muted" {
  const s = normalizeSeverity(sev);
  if (s === "critical" || s === "high") return "destructive";
  if (s === "medium") return "warning";
  return "muted";
}

export default function EvidencePage() {
  const { data, isLoading, isError } = useFindingsList();
  const [q, setQ] = useState("");
  const [verifiedOnly, setVerifiedOnly] = useState(true);

  const withEvidence = useMemo(
    () =>
      dedupFindings(data ?? [])
        .filter(hasEvidence)
        .sort((a, b) => severityRank(b.severity) - severityRank(a.severity)),
    [data],
  );

  const verifiedCount = useMemo(
    () => withEvidence.filter((f) => f.verified).length,
    [withEvidence],
  );

  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return withEvidence.filter((f) => {
      if (verifiedOnly && !f.verified) return false;
      if (!needle) return true;
      return (
        (f.title ?? "").toLowerCase().includes(needle) ||
        (f.endpoint ?? "").toLowerCase().includes(needle) ||
        (f.scan_target ?? "").toLowerCase().includes(needle)
      );
    });
  }, [withEvidence, q, verifiedOnly]);

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Evidence</h1>
        <p className="mt-1 text-sm text-muted-foreground">
          Proof captured for findings across your assessments — exploitation
          proof, verification method and proof-of-concept, straight from each
          finding. Drawn from real scan results; nothing here is generated for
          display.
        </p>
      </div>

      {data && (
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="muted">{withEvidence.length} with evidence</Badge>
          <Badge variant="success">{verifiedCount} verified</Badge>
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
                placeholder="Search by title, endpoint or target…"
                className="pl-9"
              />
            </div>
            <label className="flex shrink-0 items-center gap-2 text-xs text-muted-foreground">
              <input
                type="checkbox"
                checked={verifiedOnly}
                onChange={(e) => setVerifiedOnly(e.target.checked)}
                className="h-3.5 w-3.5 accent-primary"
              />
              Verified only
            </label>
          </div>
        </CardContent>
      </Card>

      {isLoading ? (
        <Card>
          <CardContent className="py-10 text-center text-sm text-muted-foreground">
            Loading evidence…
          </CardContent>
        </Card>
      ) : isError ? (
        <Card>
          <CardContent className="py-10 text-center text-sm text-muted-foreground">
            Findings unavailable (endpoint missing or server out of date).
          </CardContent>
        </Card>
      ) : filtered.length === 0 ? (
        <Card>
          <CardContent className="py-12 text-center">
            <FileSearch
              className="mx-auto h-8 w-8 text-muted-foreground/40"
              aria-hidden
            />
            <p className="mx-auto mt-3 max-w-md text-sm text-muted-foreground">
              {withEvidence.length === 0
                ? "No captured evidence yet. Run a scan — verified findings and their exploitation proof will appear here."
                : "No evidence matches the current filter or search."}
            </p>
          </CardContent>
        </Card>
      ) : (
        <div className="space-y-3">
          {filtered.map((f) => (
            <EvidenceCard key={`${f.scan_id}:${f.id}`} f={f} />
          ))}
        </div>
      )}
    </div>
  );
}

function Block({
  label,
  code,
  children,
}: {
  label: string;
  code?: boolean;
  children: ReactNode;
}) {
  return (
    <div>
      <div className="mb-1 text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
        {label}
      </div>
      {code ? (
        <pre className="mono max-h-64 overflow-auto whitespace-pre-wrap break-words rounded bg-muted/60 p-2 text-[11px] leading-relaxed">
          {children}
        </pre>
      ) : (
        <p className="whitespace-pre-wrap text-xs text-foreground/90">
          {children}
        </p>
      )}
    </div>
  );
}

function EvidenceCard({ f }: { f: FlatFinding }) {
  return (
    <Card>
      <CardContent className="space-y-3 p-4">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant={sevVariant(f.severity)}>
                {normalizeSeverity(f.severity)}
              </Badge>
              {f.verified ? (
                <Badge variant="success">
                  <ShieldCheck className="mr-1 h-3 w-3" />
                  verified
                </Badge>
              ) : (
                <Badge variant="warning">needs manual verification</Badge>
              )}
              {f.cvss > 0 && (
                <span className="mono text-xs text-muted-foreground">
                  CVSS {f.cvss.toFixed(1)}
                </span>
              )}
            </div>
            <div className="text-sm font-semibold">{f.title}</div>
            <div className="mono text-xs text-muted-foreground">
              {f.method ? `${f.method} ` : ""}
              {f.endpoint || "—"}
            </div>
          </div>
          <Link
            to={`/scans/${f.scan_id}`}
            className="inline-flex shrink-0 items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
            title={`Open scan ${f.scan_target}`}
          >
            <ExternalLink className="h-3 w-3" /> {f.scan_target}
          </Link>
        </div>

        {(f.cve || f.cwe_id || f.owasp) && (
          <div className="flex flex-wrap gap-1.5 text-[10px]">
            {f.cve && (
              <span className="mono rounded-sm border border-border px-1 py-0.5 text-muted-foreground">
                {f.cve}
              </span>
            )}
            {f.cwe_id && (
              <span className="mono rounded-sm border border-border px-1 py-0.5 text-muted-foreground">
                {f.cwe_id}
              </span>
            )}
            {f.owasp && (
              <span className="rounded-sm border border-border px-1 py-0.5 text-muted-foreground">
                {f.owasp}
              </span>
            )}
          </div>
        )}

        <div className="space-y-3 border-t border-border/60 pt-3">
          {f.exploitation_proof?.trim() && (
            <Block label="Exploitation proof" code>
              {f.exploitation_proof}
            </Block>
          )}
          {f.verification_method?.trim() && (
            <Block label="Verification method">{f.verification_method}</Block>
          )}
          {f.poc_script?.trim() ? (
            <Block label="Proof-of-concept" code>
              {f.poc_script}
            </Block>
          ) : (
            f.poc_description?.trim() && (
              <Block label="Proof-of-concept">{f.poc_description}</Block>
            )
          )}
          {f.technical_analysis?.trim() && (
            <Block label="Technical analysis">{f.technical_analysis}</Block>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
