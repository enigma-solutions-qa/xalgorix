import { ShieldCheck } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import {
  MAX_ATTESTATION,
  MAX_AUTHORIZED_BY,
  MAX_PAGE_HOSTS,
  checkPageHosts,
  explicitPort,
  pageHostPort,
  splitPageHosts,
  usedBytes,
  type AuthorizationDraft,
  type AuthorizationField,
} from "@/lib/authorization";

// How many scope chips to list before collapsing into "+N more".
const MAX_SCOPE_CHIPS = 6;

const FIELD_ID_SUFFIX: Record<AuthorizationField, string> = {
  authorized_by: "by",
  attestation: "ref",
  page_hosts: "pages",
};

/** The field ids a launcher can focus when validation fails. */
export function authorizationFieldId(prefix: string, field: AuthorizationField): string {
  return `${prefix}-${FIELD_ID_SUFFIX[field]}`;
}

export interface AuthorizationError {
  /** The field the problem belongs to; null = the section as a whole. */
  field: AuthorizationField | null;
  message: string;
}

/**
 * The Authorization section of a scan launcher: who authorized the test and the
 * reference behind it, with the scope it grants spelled out, and the optional
 * page-dependency hosts (hosts the scan's browser may load from, which are not
 * targets). It is shown when the chosen execution mode acts on the target
 * (active / approval / attended); the launcher sends the fields as
 * `authorization` on POST /api/scan, and the server turns them into the scan's
 * engagement.
 *
 * It is only the form: the launcher decides when it applies and validates with
 * authorizationForLaunch() (lib/authorization.ts).
 */
export function AuthorizationFields({
  mode,
  targets,
  scanMode,
  passiveFloor = false,
  showSavedNote = false,
  value,
  onChange,
  error,
  idPrefix = "auth",
  compact = false,
}: {
  /** The chosen execution mode (active | approval | attended), for the badge. */
  mode: string;
  /** The targets the operator entered; the scope is exactly these. */
  targets: string[];
  /** "single" | "wildcard" | "dast" | "" — decides which scope note applies. */
  scanMode: string;
  /** Testing phases is Passive only: the scan is floored, no authorization is sent. */
  passiveFloor?: boolean;
  /** The launcher offers "Save for later", which carries no authorization. */
  showSavedNote?: boolean;
  value: AuthorizationDraft;
  onChange: (next: AuthorizationDraft) => void;
  error?: AuthorizationError | null;
  idPrefix?: string;
  compact?: boolean;
}) {
  const { t } = useI18n();
  const byId = authorizationFieldId(idPrefix, "authorized_by");
  const refId = authorizationFieldId(idPrefix, "attestation");
  const byUsed = usedBytes(value.authorizedBy);
  const refUsed = usedBytes(value.attestation);
  const byError = error && error.field === "authorized_by" ? error.message : "";
  const refError = error && error.field === "attestation" ? error.message : "";
  const sectionError = error && error.field === null ? error.message : "";
  const pagesId = authorizationFieldId(idPrefix, "page_hosts");
  const pagesError = error && error.field === "page_hosts" ? error.message : "";
  // What the list comes to as typed: shown as a preview only when all of it
  // reads the way the server will read it.
  const pages = checkPageHosts(value.pageHosts);
  const pagesCount = pages.ok ? pages.hosts.length : splitPageHosts(value.pageHosts).length;

  const shown = targets.slice(0, MAX_SCOPE_CHIPS);
  const hiddenCount = Math.max(0, targets.length - shown.length);

  const body = (
    <div className="space-y-4">
      <p className="text-[11px] text-muted-foreground text-pretty">{t("auth.intro")}</p>

      {passiveFloor ? (
        <p
          className="rounded-md border border-border bg-muted/40 px-3 py-2 text-xs text-muted-foreground"
          data-testid="authorization-floor"
        >
          {t("auth.floor")}
        </p>
      ) : (
        <>
          <div className="space-y-2">
            <Label htmlFor={byId} className="flex items-center gap-1">
              {t("auth.label.by")} <span aria-hidden="true">*</span>
            </Label>
            <Input
              id={byId}
              value={value.authorizedBy}
              onChange={(e) => onChange({ ...value, authorizedBy: e.target.value })}
              placeholder={t("auth.placeholder.by")}
              autoComplete="off"
              aria-required="true"
              aria-invalid={byError ? true : undefined}
              aria-describedby={`${byId}-hint${byError ? ` ${byId}-error` : ""}`}
              className={cn(byError && "border-destructive")}
            />
            <div className="flex items-start justify-between gap-3">
              <p id={`${byId}-hint`} className="text-[11px] text-muted-foreground">
                {t("auth.hint.by")}
              </p>
              <span
                className={cn(
                  "mono shrink-0 text-[10px]",
                  byUsed > MAX_AUTHORIZED_BY ? "text-destructive" : "text-muted-foreground",
                )}
                aria-hidden="true"
              >
                {t("auth.counter", { used: byUsed, max: MAX_AUTHORIZED_BY })}
              </span>
            </div>
            {byError && (
              <p id={`${byId}-error`} role="alert" className="text-[11px] text-destructive">
                {byError}
              </p>
            )}
          </div>

          <div className="space-y-2">
            <Label htmlFor={refId} className="flex items-center gap-1">
              {t("auth.label.ref")} <span aria-hidden="true">*</span>
            </Label>
            <Textarea
              id={refId}
              rows={2}
              value={value.attestation}
              onChange={(e) => onChange({ ...value, attestation: e.target.value })}
              placeholder={t("auth.placeholder.ref")}
              autoComplete="off"
              aria-required="true"
              aria-invalid={refError ? true : undefined}
              aria-describedby={`${refId}-hint${refError ? ` ${refId}-error` : ""}`}
              className={cn("text-sm", refError && "border-destructive")}
            />
            <div className="flex items-start justify-between gap-3">
              <p id={`${refId}-hint`} className="text-[11px] text-muted-foreground">
                {t("auth.hint.ref")}
              </p>
              <span
                className={cn(
                  "mono shrink-0 text-[10px]",
                  refUsed > MAX_ATTESTATION ? "text-destructive" : "text-muted-foreground",
                )}
                aria-hidden="true"
              >
                {t("auth.counter", { used: refUsed, max: MAX_ATTESTATION })}
              </span>
            </div>
            {refError && (
              <p id={`${refId}-error`} role="alert" className="text-[11px] text-destructive">
                {refError}
              </p>
            )}
          </div>

          <div className="space-y-2">
            <Label htmlFor={pagesId} className="flex items-center gap-2">
              {t("auth.label.pageHosts")}
              <span className="text-[10px] font-normal text-muted-foreground">
                {t("auth.optional")}
              </span>
            </Label>
            <Textarea
              id={pagesId}
              rows={2}
              value={value.pageHosts}
              onChange={(e) => onChange({ ...value, pageHosts: e.target.value })}
              placeholder={t("auth.placeholder.pageHosts")}
              autoComplete="off"
              autoCapitalize="off"
              autoCorrect="off"
              spellCheck={false}
              aria-invalid={pagesError ? true : undefined}
              aria-describedby={`${pagesId}-hint ${pagesId}-allows ${pagesId}-denies${pagesError ? ` ${pagesId}-error` : ""}`}
              className={cn("mono text-xs", pagesError && "border-destructive")}
            />
            <div className="flex items-start justify-between gap-3">
              <p id={`${pagesId}-hint`} className="text-[11px] text-muted-foreground text-pretty">
                {t("auth.hint.pageHosts")}
              </p>
              <span
                className={cn(
                  "mono shrink-0 text-[10px]",
                  pagesCount > MAX_PAGE_HOSTS ? "text-destructive" : "text-muted-foreground",
                )}
                aria-hidden="true"
              >
                {t("auth.pageHosts.counter", { used: pagesCount, max: MAX_PAGE_HOSTS })}
              </span>
            </div>
            {pagesError && (
              <p id={`${pagesId}-error`} role="alert" className="text-[11px] text-destructive">
                {pagesError}
              </p>
            )}
            <p
              id={`${pagesId}-allows`}
              className="text-[11px] text-muted-foreground text-pretty"
              data-testid="authorization-page-hosts-allows"
            >
              {t("auth.pageHosts.allows")}
            </p>
            <p
              id={`${pagesId}-denies`}
              className="text-[11px] text-muted-foreground text-pretty"
              data-testid="authorization-page-hosts-denies"
            >
              {t("auth.pageHosts.denies")}
            </p>
          </div>

          {sectionError && (
            <p role="alert" className="text-[11px] text-destructive">
              {sectionError}
            </p>
          )}

          <div className="space-y-2 rounded-md border border-border bg-muted/30 p-3">
            <p className="text-[11px] font-medium text-foreground">{t("auth.scope.title")}</p>
            <p className="text-[11px] text-muted-foreground text-pretty">{t("auth.scope.exact")}</p>
            {shown.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5" data-testid="authorization-scope">
                <span className="text-[11px] text-muted-foreground">{t("auth.scope.covers")}</span>
                {shown.map((tg) => {
                  const port = explicitPort(tg);
                  return (
                    <Badge key={tg} variant="outline" className="mono gap-1 text-[10px]">
                      {tg}
                      {port && (
                        <span className="font-sans text-muted-foreground">
                          · {t("auth.scope.portOnly", { port })}
                        </span>
                      )}
                    </Badge>
                  );
                })}
                {hiddenCount > 0 && (
                  <span className="text-[11px] text-muted-foreground">
                    {t("auth.scope.more", { n: hiddenCount })}
                  </span>
                )}
              </div>
            )}
            <p className="text-[11px] text-muted-foreground text-pretty">{t("auth.scope.port")}</p>
            {scanMode === "wildcard" ? (
              <p className="text-[11px] text-muted-foreground text-pretty">
                {t("auth.scope.wildcard")}
              </p>
            ) : scanMode !== "single" ? (
              <p className="text-[11px] text-muted-foreground text-pretty">
                {t("auth.scope.domain")}
              </p>
            ) : null}
            <p
              className="text-[11px] text-muted-foreground text-pretty"
              data-testid="authorization-browser-scope"
            >
              {t("auth.scope.browser")}
            </p>
            {pages.ok && pages.hosts.length > 0 && (
              <div
                className="flex flex-wrap items-center gap-1.5"
                data-testid="authorization-page-hosts"
              >
                <span className="text-[11px] text-muted-foreground">
                  {t("auth.pageHosts.covers")}
                </span>
                {pages.hosts.map((host) => {
                  const port = pageHostPort(host);
                  return (
                    <Badge key={host} variant="outline" className="mono gap-1 text-[10px]">
                      {host}
                      <span className="font-sans text-muted-foreground">
                        · {port ? t("auth.scope.portOnly", { port }) : t("auth.pageHosts.webPorts")}
                      </span>
                    </Badge>
                  );
                })}
                <span className="text-[11px] text-muted-foreground">
                  {t("auth.pageHosts.notTargets")}
                </span>
              </div>
            )}
            <p className="text-[11px] text-muted-foreground text-pretty">{t("auth.passive")}</p>
          </div>

          {showSavedNote && (
            <p className="text-[11px] text-muted-foreground text-pretty">{t("auth.saved")}</p>
          )}
        </>
      )}
    </div>
  );

  const heading = (
    <span className="flex flex-wrap items-center gap-2">
      <ShieldCheck className="h-4 w-4" aria-hidden="true" />
      {t("auth.title")}
      {!passiveFloor && <Badge variant="warning">{t("auth.badge.required")}</Badge>}
      <Badge variant="outline" className="mono text-[10px]">
        {mode}
      </Badge>
    </span>
  );

  if (compact) {
    return (
      <section
        aria-label={t("auth.title")}
        data-testid="authorization-section"
        className="space-y-3 rounded-md border border-amber-500/40 bg-amber-500/[0.04] p-3"
      >
        <h3 className="text-sm font-medium tracking-tight">{heading}</h3>
        {body}
      </section>
    );
  }

  return (
    <Card
      role="region"
      aria-label={t("auth.title")}
      data-testid="authorization-section"
      className="border-amber-500/40 bg-amber-500/[0.04]"
    >
      <CardHeader>
        <CardTitle className="text-base">{heading}</CardTitle>
      </CardHeader>
      <CardContent>{body}</CardContent>
    </Card>
  );
}
