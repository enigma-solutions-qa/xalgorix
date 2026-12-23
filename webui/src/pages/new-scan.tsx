import { useNavigate, useSearchParams } from "react-router-dom";
import { useMemo, useRef, useState, type FormEvent } from "react";
import { useI18n } from "@/i18n";
import {
  ChevronLeft,
  Crosshair,
  FileText,
  ImageIcon,
  Loader2,
  Play,
  Radar,
  Save,
  ShieldCheck,
  Upload,
  X,
} from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Badge } from "@/components/ui/badge";
import { PHASES } from "@/components/phase-progress";
import { api, serverErrorText } from "@/api/client";
import { useAuthProfiles, useLLMSettings, useProviders, useSpecialists, useStartScan } from "@/api/queries";
import { cn } from "@/lib/utils";
import {
  SpecialistSelect,
  type SpecialistSelection,
} from "@/components/specialist-select";
import {
  AuthorizationFields,
  authorizationFieldId,
  type AuthorizationError,
} from "@/components/authorization-fields";
import {
  EMPTY_AUTHORIZATION,
  authorizationForLaunch,
  authorizationServerError,
  modeNeedsAuthorization,
  type AuthorizationDraft,
} from "@/lib/authorization";
import type { LoginConfig, SpecialistProfile } from "@/types/api";

// loginConfig builds a credential-login payload from the form fields, or
// undefined when the login URL / username / password are not all supplied.
function loginConfig(
  url: string,
  user: string,
  pass: string,
): LoginConfig | undefined {
  if (!url.trim() || !user || !pass) return undefined;
  return { login_url: url.trim(), username: user, password: pass };
}

const SCAN_MODES = [
  {
    value: "single",
    label: "Single target",
    hint: "Test exactly what you provided. No subdomain enumeration.",
  },
  {
    value: "wildcard",
    label: "Wildcard / multi",
    hint: "Enumerate subdomains, then scan each one.",
  },
  {
    value: "dast",
    label: "DAST",
    hint: "Authenticated app testing with browser-driven probes.",
  },
];

const SEVERITIES = ["info", "low", "medium", "high", "critical"];
type ActivityMode = "active" | "passive";

const ACTIVITY_OPTIONS: Array<{
  value: ActivityMode;
  label: string;
  hint: string;
}> = [
  {
    value: "passive",
    label: "Passive only",
    hint: "Public sources and existing evidence. No direct target requests.",
  },
  {
    value: "active",
    label: "Active allowed",
    hint: "Direct in-scope probes and verification are allowed.",
  },
];

export default function NewScanPage() {
  const { t } = useI18n();
  const nav = useNavigate();
  const startScan = useStartScan();
  const llmQuery = useLLMSettings();

  const [searchParams] = useSearchParams();
  // Deep-link prefill for a "go deeper" follow-up after a light pass (see
  // scan-detail.tsx): /scans/new?target=...&instruction=...&specialists=...
  // Pure prefill — the operator still reviews and submits normally, and
  // credential logins are never carried in the URL (never persisted at rest).
  const [targetsText, setTargetsText] = useState(
    () => searchParams.get("target") ?? "",
  );
  const [name, setName] = useState("");
  const [scanMode, setScanMode] = useState("single");
  const [reconMode, setReconMode] = useState<ActivityMode>("active");
  const [scanIntensity, setScanIntensity] = useState<ActivityMode>("active");
  const [instruction, setInstruction] = useState(
    () => searchParams.get("instruction") ?? "",
  );
  // Optional deep-link preselect from the Specialist Assessments page, e.g.
  // /scans/new?specialists=A,N&specialist_mode=active. Ids are validated to A–S
  // and the mode to the known postures; absent/invalid params fall back to the
  // empty default, so direct visits behave exactly as before.
  const [specialistSel, setSpecialistSel] = useState<SpecialistSelection>(() => {
    const ids = (searchParams.get("specialists") ?? "")
      .split(",")
      .map((s) => s.trim().toUpperCase())
      .filter((s) => /^[A-S]$/.test(s));
    const modeRaw = (searchParams.get("specialist_mode") ?? "").toLowerCase();
    const mode = ["passive", "active", "approval", "attended"].includes(modeRaw)
      ? (modeRaw as SpecialistSelection["specialist_mode"])
      : "";
    return { specialists: Array.from(new Set(ids)), specialist_mode: mode };
  });
  // When launched from a Specialist Assessments card (/scans/new?specialists=…),
  // surface the chosen discipline(s) up front using the real catalog so the page
  // reads as a scoped assessment, not a generic web scan. Pure UI — the backend
  // still enforces scope/safety from the submitted specialists[] + mode.
  const specialistsQuery = useSpecialists();
  const scopedProfiles = useMemo<SpecialistProfile[]>(() => {
    const byId = new Map(
      (specialistsQuery.data?.profiles ?? []).map((p) => [p.id, p] as const),
    );
    return specialistSel.specialists
      .map((id) => byId.get(id))
      .filter((p): p is SpecialistProfile => Boolean(p));
  }, [specialistsQuery.data, specialistSel.specialists]);
  const suggestedTarget = useMemo(() => {
    for (const p of scopedProfiles) {
      const m = p.local_test_target?.match(/https?:\/\/[^\s,)]+/);
      if (m) return m[0];
    }
    return "";
  }, [scopedProfiles]);
  const [selectedPhases, setSelectedPhases] = useState<number[]>([]);
  // Light pass: run only the selected discipline(s)' entry/recon + final
  // report phases first. Resolved server-side per discipline (methodology.
  // LightPhaseIDsFor) so it works the same for every specialist, not just the
  // web methodology's [1, 22]. Mutually exclusive with an explicit phase
  // selection — picking specific phases clears it, and vice versa.
  const [lightPass, setLightPass] = useState(false);
  const [severityFilter, setSeverityFilter] = useState<string[]>([]);
  const [model, setModel] = useState("");
  // Optional "<provider>:<profileId>" key naming a stored AuthProfile
  // (provider-catalog-and-oauth, R11.1, R14.4). Empty string ("default"
  // option) means "let the server pick" — don't send provider_profile
  // and the legacy / catalog-default path resolves the credentials.
  const [providerProfile, setProviderProfile] = useState("");
  const [companyName, setCompanyName] = useState("");
  const [logoPath, setLogoPath] = useState("");
  const [logoFileName, setLogoFileName] = useState("");
  const [logoUploading, setLogoUploading] = useState(false);
  const [contextPath, setContextPath] = useState("");
  const [contextInfo, setContextInfo] = useState<string>("");
  const [contextUploading, setContextUploading] = useState(false);
  const [targetAuth, setTargetAuth] = useState("");
  const [targetAuthB, setTargetAuthB] = useState("");
  // Credential login (optional) — the engine logs in and harvests the cookie.
  const [loginUrlA, setLoginUrlA] = useState("");
  const [loginUserA, setLoginUserA] = useState("");
  const [loginPassA, setLoginPassA] = useState("");
  const [loginUrlB, setLoginUrlB] = useState("");
  const [loginUserB, setLoginUserB] = useState("");
  const [loginPassB, setLoginPassB] = useState("");
  const [error, setError] = useState<string | null>(null);
  // Authorization for active / approval / attended modes (sent as
  // `authorization` on POST /api/scan; the server records it as the engagement).
  const [authDraft, setAuthDraft] = useState<AuthorizationDraft>(EMPTY_AUTHORIZATION);
  const [authError, setAuthError] = useState<AuthorizationError | null>(null);

  const targets = useMemo(
    () =>
      targetsText
        .split(/[\n,]/)
        .map((s) => s.trim())
        .filter(Boolean),
    [targetsText],
  );

  // The Authorization section is for the modes that act on the target. "Testing
  // phases: Passive only" floors the scan at passive whatever the mode says, so
  // then there is nothing to authorize and nothing is sent.
  const authSection = modeNeedsAuthorization(specialistSel.specialist_mode);
  const passiveFloor = scanIntensity === "passive";
  const authApplies = authSection && !passiveFloor;

  // Profile picker source. Profiles drive the picker; the catalog
  // (separate query) supplies the human-readable displayName per
  // entry. Both queries fail open: when neither has loaded yet (or
  // the user has no profiles configured) the picker collapses to
  // the single "Server default" option.
  const profilesQuery = useAuthProfiles();
  const catalogQuery = useProviders();
  const profileOptions = useMemo(() => {
    const profiles = profilesQuery.data ?? [];
    const catalog = catalogQuery.data ?? [];
    const byID = new Map(catalog.map((e) => [e.id, e]));
    return profiles.map((p) => {
      const entry = byID.get(p.provider);
      const display = entry?.displayName ?? p.provider;
      return {
        value: `${p.provider}:${p.profileId}`,
        label: `${display} · ${p.profileId}`,
      };
    });
  }, [profilesQuery.data, catalogQuery.data]);

  function togglePhase(id: number) {
    setLightPass(false);
    setSelectedPhases((cur) =>
      cur.includes(id)
        ? cur.filter((p) => p !== id)
        : [...cur, id].sort((a, b) => a - b),
    );
  }
  function toggleSeverity(s: string) {
    setSeverityFilter((cur) =>
      cur.includes(s) ? cur.filter((p) => p !== s) : [...cur, s],
    );
  }
  function updateScanIntensity(value: ActivityMode) {
    setScanIntensity(value);
    if (value === "passive") setReconMode("passive");
  }

  async function uploadReportLogo(file?: File) {
    if (!file) return;
    setError(null);
    if (!/\.(png|jpe?g)$/i.test(file.name)) {
      setError("Report logos must be PNG or JPEG.");
      return;
    }
    setLogoUploading(true);
    try {
      const res = await api.uploadLogo(file);
      setLogoPath(res.path);
      setLogoFileName(res.filename || file.name);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to upload logo");
    } finally {
      setLogoUploading(false);
    }
  }

  async function uploadScanContext(fileList?: FileList | null) {
    const files = fileList ? Array.from(fileList) : [];
    if (!files.length) return;
    setError(null);
    const bad = files.find(
      (f) => !/\.(json|ya?ml|har|xml|apk|apks|xapk|aab|txt)$/i.test(f.name),
    );
    if (bad) {
      setError("Context must be an OpenAPI/Swagger spec, HAR, Postman collection (+ environment), Burp export, or Android app (.json, .yaml, .yml, .har, .xml, .apk, .apks, .xapk, .aab).");
      return;
    }
    setContextUploading(true);
    try {
      const res = await api.uploadContext(files);
      setContextPath(res.path);
      const fmts = (res.formats || []).join(", ") || "context";
      const label = files.length === 1 ? files[0].name : `${files.length} files`;
      setContextInfo(
        `${label} — ${res.endpoints} endpoint${res.endpoints === 1 ? "" : "s"} seeded (${fmts})${res.has_auth ? " · auth captured" : ""}`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to upload context");
    } finally {
      setContextUploading(false);
    }
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    await submitScan(false);
  }

  // A second click or Enter can arrive before React has re-rendered the
  // disabled button (isPending is state). This ref is set in the same tick as
  // the first submit, so a double click sends one request and starts one scan.
  const submitting = useRef(false);

  async function submitScan(saveOnly: boolean) {
    if (submitting.current) return;
    setError(null);
    if (!targets.length) {
      setError("At least one target is required.");
      return;
    }
    // Authorization: validate it the way the server will, and never send one
    // with a saved scan (the server answers 400: a saved scan carries none).
    const launch = authorizationForLaunch({
      applies: authApplies,
      draft: authDraft,
      saveOnly,
    });
    if (!launch.ok) {
      setAuthError({ field: launch.field, message: launch.message });
      setError(launch.message);
      if (launch.field) {
        document
          .getElementById(authorizationFieldId("scan-auth", launch.field))
          ?.focus();
      }
      return;
    }
    setAuthError(null);
    submitting.current = true;
    try {
      const res = await startScan.mutateAsync({
        targets,
        name: name.trim() || undefined,
        scan_mode: scanMode,
        instruction: instruction.trim() || undefined,
        specialists: specialistSel.specialists.length
          ? specialistSel.specialists
          : undefined,
        specialist_mode: specialistSel.specialist_mode || undefined,
        phases: selectedPhases.length ? selectedPhases : undefined,
        light_pass: lightPass || undefined,
        recon_mode: reconMode,
        scan_intensity: scanIntensity,
        severity_filter: severityFilter.length ? severityFilter : undefined,
        model: model.trim() || undefined,
        provider_profile: providerProfile || undefined,
        company_name: companyName.trim() || undefined,
        logo_path: logoPath || undefined,
        scan_context: contextPath || undefined,
        target_auth: targetAuth.trim() || undefined,
        target_auth_b: targetAuthB.trim() || undefined,
        target_login: loginConfig(loginUrlA, loginUserA, loginPassA),
        target_login_b: loginConfig(loginUrlB, loginUserB, loginPassB),
        authorization: launch.authorization,
        save_only: saveOnly || undefined,
      });
      const id =
        (res as { id?: string; instance_id?: string })?.instance_id ||
        (res as { id?: string })?.id;
      if (id) nav(`/scans/${id}`);
      else nav("/scans");
    } catch (err) {
      // Show the server's own words (a 400 names exactly what to fix), not the
      // "HTTP 400 Bad Request:" envelope.
      const text = serverErrorText(
        err,
        saveOnly ? "Failed to save scan" : "Failed to start scan",
      );
      setError(text);
      // A refusal of the authorization goes to its section; one of the
      // page-dependency hosts goes to that field.
      const authRefusal = authApplies ? authorizationServerError(text) : null;
      if (authRefusal) setAuthError(authRefusal);
    } finally {
      // After a refusal the operator can correct the form and submit again.
      submitting.current = false;
    }
  }

  return (
    <div className="mx-auto max-w-3xl space-y-5">
      <div>
        <Button
          variant="ghost"
          size="sm"
          onClick={() => nav(-1)}
          className="text-muted-foreground"
        >
          <ChevronLeft className="h-3.5 w-3.5" /> {t("newScan.back")}
        </Button>
        <h1 className="mt-2 text-2xl font-semibold tracking-tight text-balance">
          {scopedProfiles.length
            ? `Specialist Assessment — ${scopedProfiles
                .map((p) => p.name)
                .join(", ")}`
            : t("newScan.heading")}
        </h1>
        <p className="mt-1 text-sm text-muted-foreground text-pretty">
          {scopedProfiles.length
            ? "Launch a scoped assessment for the discipline below. These options configure the engagement. In the active, approval and attended modes the agent's tools reach the target only under the authorization you record: typed capabilities, shell commands, HTTP requests and the browser are all held to it and to its scope."
            : "Configure target, scope, and methodology phases. Enigma Security orchestrates recon and active probes, then synthesizes findings with the agent."}
        </p>
      </div>

      {scopedProfiles.length > 0 && (
        <Card className="border-primary/40 bg-primary/[0.04]">
          <CardContent className="space-y-4 p-4">
            {scopedProfiles.map((p) => (
              <div key={p.id} className="space-y-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="mono flex h-7 w-7 shrink-0 items-center justify-center rounded bg-primary/15 text-sm font-semibold text-primary">
                    {p.id}
                  </span>
                  <span className="text-sm font-semibold">{p.name}</span>
                  {p.execution_modes.map((m) => (
                    <span
                      key={m}
                      title={
                        m === "passive"
                          ? t("modes.badge.passive")
                          : t("modes.badge.other")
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
                <p className="text-xs text-muted-foreground">{p.role}</p>
                {p.objectives.length > 0 && (
                  <ul className="list-disc space-y-0.5 pl-4 text-[11px] text-muted-foreground">
                    {p.objectives.slice(0, 3).map((o, i) => (
                      <li key={i}>{o}</li>
                    ))}
                  </ul>
                )}
                {p.mandatory_restrictions && (
                  <p className="text-[11px] text-muted-foreground">
                    <span className="font-medium text-foreground">Scope:</span>{" "}
                    {p.mandatory_restrictions}
                  </p>
                )}
                {p.local_test_target && (
                  <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                    <span className="font-medium text-foreground">
                      Suggested lab target:
                    </span>
                    <span className="mono text-muted-foreground">
                      {p.local_test_target}
                    </span>
                  </div>
                )}
              </div>
            ))}
            {suggestedTarget && (
              <div className="flex flex-wrap items-center gap-2 border-t border-border/60 pt-3">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="gap-1"
                  onClick={() => setTargetsText(suggestedTarget)}
                >
                  <Crosshair className="h-3.5 w-3.5" />
                  Use {suggestedTarget}
                </Button>
                <span className="text-[11px] text-muted-foreground">
                  fills the target field with this discipline&apos;s local lab
                </span>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      <form onSubmit={onSubmit} className="space-y-5">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("newScan.section.targets")}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="targets">{t("newScan.label.targets")}</Label>
              <Textarea
                id="targets"
                required
                placeholder={"example.com\nhttps://app.example.com"}
                value={targetsText}
                onChange={(e) => setTargetsText(e.target.value)}
                rows={3}
                className="mono text-xs"
              />
              <p className="text-[11px] text-muted-foreground">
                One per line, or comma-separated. Domains, hosts, or URLs.
              </p>
              {targets.length > 1 && (
                <div className="flex flex-wrap gap-1">
                  {targets.map((t) => (
                    <Badge
                      key={t}
                      variant="outline"
                      className="mono text-[10px]"
                    >
                      {t}
                    </Badge>
                  ))}
                </div>
              )}
            </div>
            <div className="space-y-2">
              <Label htmlFor="name">{t("newScan.label.displayName")}</Label>
              <Input
                id="name"
                placeholder="Auto-generated from target if blank"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("newScan.section.securityContext")}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <p className="text-[11px] text-muted-foreground text-pretty">
              Attach an <span className="font-medium text-foreground">OpenAPI/Swagger spec</span>,{" "}
              <span className="font-medium text-foreground">HAR capture</span>, or{" "}
              <span className="font-medium text-foreground">Postman collection</span>,{" "}
              <span className="font-medium text-foreground">Burp export</span>, or an{" "}
              <span className="font-medium text-foreground">Android APK</span>. Enigma Security
              seeds the scan with the target&apos;s real endpoints and parameters (and any captured
              session), so it tests the actual attack surface instead of relying on crawling. This
              is the single biggest boost to black-box coverage. You can attach{" "}
              <span className="font-medium text-foreground">multiple files at once</span> — e.g. a
              Postman collection plus its environment — and Enigma Security resolves{" "}
              <code className="text-foreground">{"{{variables}}"}</code> and auth across them.
            </p>
            <div className="flex items-center gap-3">
              <label
                htmlFor="scanContext"
                className={cn(
                  "inline-flex h-8 cursor-pointer items-center justify-center gap-2 rounded-md border border-border bg-transparent px-3 text-xs font-medium transition-colors hover:bg-accent",
                  contextUploading && "pointer-events-none opacity-60",
                )}
              >
                {contextUploading ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Upload className="h-3.5 w-3.5" />
                )}
                Attach context
              </label>
              <Input
                id="scanContext"
                type="file"
                multiple
                accept=".json,.yaml,.yml,.har,.xml,.apk,.apks,.xapk,.aab,.txt"
                disabled={contextUploading}
                className="hidden"
                onChange={(e) => {
                  void uploadScanContext(e.currentTarget.files);
                  e.currentTarget.value = "";
                }}
              />
              {contextPath && (
                <span className="inline-flex items-center gap-1.5 text-[11px] text-emerald-600 dark:text-emerald-400">
                  <FileText className="h-3.5 w-3.5" />
                  {contextInfo}
                </span>
              )}
              {contextPath && (
                <Button
                  type="button"
                  size="icon"
                  variant="ghost"
                  onClick={() => {
                    setContextPath("");
                    setContextInfo("");
                  }}
                  aria-label="Remove attached context"
                >
                  <X className="h-3.5 w-3.5" />
                </Button>
              )}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("newScan.section.authAccess")}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="targetAuth">{t("newScan.label.authSession")}</Label>
              <Textarea
                id="targetAuth"
                placeholder={"Cookie: session=abc123; Authorization: Bearer eyJ…"}
                value={targetAuth}
                onChange={(e) => setTargetAuth(e.target.value)}
                rows={2}
                className="mono text-xs"
              />
              <p className="text-[11px] text-muted-foreground text-pretty">
                Applied automatically to every request so the agent tests the post-login surface
                (IDOR/BOLA, privilege escalation, business logic). One{" "}
                <span className="mono">Header: value</span> per line, or semicolon-separated.
                Credentials are redacted from the event stream, logs, and reports.
              </p>
            </div>
            <div className="space-y-2">
              <Label htmlFor="targetAuthB">{t("newScan.label.secondAccount")}</Label>
              <Textarea
                id="targetAuthB"
                placeholder={"Cookie: session=DIFFERENT_USER…"}
                value={targetAuthB}
                onChange={(e) => setTargetAuthB(e.target.value)}
                rows={2}
                className="mono text-xs"
              />
              <p className="text-[11px] text-muted-foreground text-pretty">
                A DISTINCT second account. The agent uses it to prove horizontal access control —
                reaching account A&apos;s objects with account B&apos;s session confirms BOLA/IDOR
                with concrete evidence.
              </p>
            </div>

            <Separator />

            <div className="space-y-3">
              <div className="space-y-1">
                <Label className="text-sm font-medium">
                  {t("newScan.subsection.credentialLogin")}
                </Label>
                <p className="text-[11px] text-muted-foreground text-pretty">
                  {t("newScan.hint.credentialLogin")}
                </p>
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-2 rounded-md border border-border p-3">
                  <p className="text-[11px] font-medium text-foreground">
                    {t("newScan.label.credsAccountA")}
                  </p>
                  <div className="space-y-1.5">
                    <Label htmlFor="loginUrlA" className="text-[11px]">
                      {t("newScan.label.loginUrl")}
                    </Label>
                    <Input
                      id="loginUrlA"
                      type="url"
                      placeholder="https://app.example.com/login"
                      value={loginUrlA}
                      onChange={(e) => setLoginUrlA(e.target.value)}
                      className="mono text-xs"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="loginUserA" className="text-[11px]">
                      {t("newScan.label.loginUsername")}
                    </Label>
                    <Input
                      id="loginUserA"
                      autoComplete="off"
                      value={loginUserA}
                      onChange={(e) => setLoginUserA(e.target.value)}
                      className="mono text-xs"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="loginPassA" className="text-[11px]">
                      {t("newScan.label.loginPassword")}
                    </Label>
                    <Input
                      id="loginPassA"
                      type="password"
                      autoComplete="new-password"
                      value={loginPassA}
                      onChange={(e) => setLoginPassA(e.target.value)}
                      className="mono text-xs"
                    />
                  </div>
                </div>

                <div className="space-y-2 rounded-md border border-border p-3">
                  <p className="text-[11px] font-medium text-foreground">
                    {t("newScan.label.credsAccountB")}
                  </p>
                  <div className="space-y-1.5">
                    <Label htmlFor="loginUrlB" className="text-[11px]">
                      {t("newScan.label.loginUrl")}
                    </Label>
                    <Input
                      id="loginUrlB"
                      type="url"
                      placeholder="https://app.example.com/login"
                      value={loginUrlB}
                      onChange={(e) => setLoginUrlB(e.target.value)}
                      className="mono text-xs"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="loginUserB" className="text-[11px]">
                      {t("newScan.label.loginUsername")}
                    </Label>
                    <Input
                      id="loginUserB"
                      autoComplete="off"
                      value={loginUserB}
                      onChange={(e) => setLoginUserB(e.target.value)}
                      className="mono text-xs"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="loginPassB" className="text-[11px]">
                      {t("newScan.label.loginPassword")}
                    </Label>
                    <Input
                      id="loginPassB"
                      type="password"
                      autoComplete="new-password"
                      value={loginPassB}
                      onChange={(e) => setLoginPassB(e.target.value)}
                      className="mono text-xs"
                    />
                  </div>
                </div>
              </div>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("newScan.section.targetAccess")}</CardTitle>
          </CardHeader>
          <CardContent className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-2">
              <Label className="flex items-center gap-2">
                <Radar className="h-3.5 w-3.5 text-muted-foreground" />
                Recon phase
              </Label>
              <div className="grid gap-2">
                {ACTIVITY_OPTIONS.map((option) => {
                  const active = reconMode === option.value;
                  const disabled =
                    scanIntensity === "passive" && option.value === "active";
                  return (
                    <button
                      type="button"
                      key={option.value}
                      disabled={disabled}
                      onClick={() => setReconMode(option.value)}
                      className={cn(
                        "rounded-md border border-border bg-card p-3 text-left transition-colors",
                        "hover:border-foreground/30 disabled:cursor-not-allowed disabled:opacity-50",
                        active &&
                          "border-primary/70 bg-primary/5 ring-1 ring-primary/30",
                      )}
                    >
                      <div className="text-sm font-medium">{option.label}</div>
                      <p className="mt-1 text-[11px] text-muted-foreground text-pretty">
                        {option.hint}
                      </p>
                    </button>
                  );
                })}
              </div>
              {reconMode === "passive" && scanIntensity === "active" && (
                <p className="text-[11px] text-muted-foreground text-pretty">
                  {t("recon.passiveNote")}
                </p>
              )}
            </div>
            <div className="space-y-2">
              <Label className="flex items-center gap-2">
                <ShieldCheck className="h-3.5 w-3.5 text-muted-foreground" />
                Testing phases
              </Label>
              <div className="grid gap-2">
                {ACTIVITY_OPTIONS.map((option) => {
                  const active = scanIntensity === option.value;
                  return (
                    <button
                      type="button"
                      key={option.value}
                      onClick={() => updateScanIntensity(option.value)}
                      className={cn(
                        "rounded-md border border-border bg-card p-3 text-left transition-colors",
                        "hover:border-foreground/30",
                        active &&
                          "border-primary/70 bg-primary/5 ring-1 ring-primary/30",
                      )}
                    >
                      <div className="text-sm font-medium">{option.label}</div>
                      <p className="mt-1 text-[11px] text-muted-foreground text-pretty">
                        {option.hint}
                      </p>
                    </button>
                  );
                })}
              </div>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("newScan.section.reportBranding")}</CardTitle>
          </CardHeader>
          <CardContent className="grid gap-4 sm:grid-cols-[1fr_220px]">
            <div className="space-y-2">
              <Label htmlFor="companyName">{t("newScan.label.brandName")}</Label>
              <Input
                id="companyName"
                placeholder="Shown on the PDF cover"
                value={companyName}
                onChange={(e) => setCompanyName(e.target.value)}
              />
            </div>
            <div className="space-y-2">
              <Label>{t("newScan.label.brandLogo")}</Label>
              <div className="flex items-center gap-3">
                <div className="flex h-14 w-14 shrink-0 items-center justify-center overflow-hidden rounded-md border border-border bg-muted">
                  {logoPath ? (
                    <img
                      src={logoPath}
                      alt=""
                      className="h-full w-full object-contain"
                    />
                  ) : (
                    <ImageIcon className="h-5 w-5 text-muted-foreground" />
                  )}
                </div>
                <div className="min-w-0 flex-1 space-y-2">
                  <div className="flex items-center gap-2">
                    <label
                      htmlFor="reportLogo"
                      className={cn(
                        "inline-flex h-8 cursor-pointer items-center justify-center gap-2 rounded-md border border-border bg-transparent px-3 text-xs font-medium transition-colors hover:bg-accent",
                        logoUploading && "pointer-events-none opacity-60",
                      )}
                    >
                      {logoUploading ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <Upload className="h-3.5 w-3.5" />
                      )}
                      Upload
                    </label>
                    <Input
                      id="reportLogo"
                      type="file"
                      accept="image/png,image/jpeg"
                      disabled={logoUploading}
                      className="hidden"
                      onChange={(e) => {
                        void uploadReportLogo(e.currentTarget.files?.[0]);
                        e.currentTarget.value = "";
                      }}
                    />
                    {logoPath && (
                      <Button
                        type="button"
                        size="icon"
                        variant="ghost"
                        onClick={() => {
                          setLogoPath("");
                          setLogoFileName("");
                        }}
                        aria-label="Remove report logo"
                      >
                        <X className="h-3.5 w-3.5" />
                      </Button>
                    )}
                  </div>
                  {logoFileName && (
                    <p className="truncate text-[11px] text-muted-foreground">
                      {logoFileName}
                    </p>
                  )}
                </div>
              </div>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("newScan.section.scanMode")}</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="grid gap-3 sm:grid-cols-3">
              {SCAN_MODES.map((m) => (
                <button
                  type="button"
                  key={m.value}
                  onClick={() => setScanMode(m.value)}
                  className={cn(
                    "rounded-md border border-border bg-card p-3 text-left transition-colors",
                    "hover:border-foreground/30",
                    scanMode === m.value &&
                      "border-primary/70 bg-primary/5 ring-1 ring-primary/30",
                  )}
                >
                  <div className="text-sm font-medium">{m.label}</div>
                  <p className="mt-1 text-[11px] text-muted-foreground text-pretty">
                    {m.hint}
                  </p>
                </button>
              ))}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">
              Methodology phases
              <span className="ml-2 text-[11px] font-normal text-muted-foreground">
                {selectedPhases.length
                  ? `${selectedPhases.length} selected`
                  : "all phases (default)"}
              </span>
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
              {PHASES.map((p) => {
                const active = selectedPhases.includes(p.id);
                return (
                  <button
                    type="button"
                    key={p.id}
                    onClick={() => togglePhase(p.id)}
                    className={cn(
                      "flex min-w-0 items-center gap-2 rounded-md border border-border bg-card px-2.5 py-1.5 text-left text-xs transition-colors",
                      "hover:border-foreground/30",
                      active &&
                        "border-primary/70 bg-primary/5 text-foreground",
                      !active && "text-muted-foreground",
                    )}
                  >
                    <span
                      className={cn(
                        "mono inline-flex h-5 w-7 shrink-0 items-center justify-center rounded text-[10px]",
                        active
                          ? "bg-primary/15 text-primary"
                          : "bg-muted text-muted-foreground",
                      )}
                    >
                      {String(p.id).padStart(2, "0")}
                    </span>
                    <span className="truncate">{p.name}</span>
                  </button>
                );
              })}
            </div>
            <div className="flex items-center gap-2">
              <Button
                type="button"
                size="sm"
                variant={!lightPass && selectedPhases.length === 0 ? "default" : "ghost"}
                onClick={() => {
                  setLightPass(false);
                  setSelectedPhases([]);
                }}
              >
                All phases
              </Button>
              <Button
                type="button"
                size="sm"
                variant={lightPass ? "default" : "ghost"}
                onClick={() => {
                  setLightPass(true);
                  setSelectedPhases([]);
                }}
              >
                Light pass first
              </Button>
              <Button
                type="button"
                size="sm"
                variant="ghost"
                onClick={() => {
                  setLightPass(false);
                  setSelectedPhases([1, 22]);
                }}
              >
                Recon + report only
              </Button>
            </div>
            {lightPass && (
              <p className="text-[11px] text-muted-foreground">
                Runs only the selected discipline's entry/recon and final
                report phases, skipping the deeper testing phases. Resolved
                per specialist at scan start. Once it finishes, you can start
                a full follow-up scan from its results.
              </p>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("newScan.section.refinement")}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <Label>{t("newScan.label.severityFilter")}</Label>
              <div className="flex flex-wrap gap-1.5">
                {SEVERITIES.map((s) => {
                  const active = severityFilter.includes(s);
                  return (
                    <button
                      type="button"
                      key={s}
                      onClick={() => toggleSeverity(s)}
                      className={cn(
                        "rounded-full border px-2.5 py-1 text-[11px] capitalize transition-colors",
                        active
                          ? "border-primary/60 bg-primary/10 text-foreground"
                          : "border-border bg-card text-muted-foreground hover:text-foreground",
                      )}
                    >
                      {s}
                    </button>
                  );
                })}
              </div>
              <p className="text-[11px] text-muted-foreground">
                Report only findings at or above selected severities. Leave
                blank for all.
              </p>
            </div>
            <Separator />
            <div className="space-y-2">
              <Label htmlFor="instr">{t("newScan.label.customInstruction")}</Label>
              <Textarea
                id="instr"
                placeholder="e.g. Focus on the payment flow at /checkout and skip /static/."
                value={instruction}
                onChange={(e) => setInstruction(e.target.value)}
                rows={3}
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="model">{t("newScan.label.modelOverride")}</Label>
              <Input
                id="model"
                placeholder={llmQuery.data?.model || "model-name"}
                value={model}
                onChange={(e) => setModel(e.target.value)}
              />
              <p className="text-[11px] text-muted-foreground">
                Override the model for this scan. Leave blank to use the
                server default{llmQuery.data?.model ? ` (${llmQuery.data.model})` : ""}.
              </p>
            </div>
            <div className="space-y-2">
              <Label>{t("newScan.label.providerProfile")}</Label>
              <Select
                value={providerProfile || "default"}
                onValueChange={(v) =>
                  setProviderProfile(v === "default" ? "" : v)
                }
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="default">Server default</SelectItem>
                  {profileOptions.map((opt) => (
                    <SelectItem key={opt.value} value={opt.value}>
                      {opt.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <p className="text-[11px] text-muted-foreground">
                Pick a stored credential profile to route this scan
                through. Manage profiles under Settings → Providers.
              </p>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <ShieldCheck className="h-4 w-4" />
              Specialists (A–S)
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <p className="text-[11px] text-muted-foreground">
              Pick the penetration-testing discipline(s) that guide the agent, or
              let it auto-detect from your instruction. Selection shapes the
              agent&apos;s system prompt and preferred skills. The execution mode
              below decides what the scan may do to the target: outside passive,
              its typed capabilities, shell commands, HTTP requests and browser
              all need the authorization. That holds when you choose none as
              well: the server assigns disciplines from the full instruction
              it builds for the scan.
            </p>
            <SpecialistSelect
              value={specialistSel}
              onChange={setSpecialistSel}
              instruction={instruction}
              target={targetsText}
            />
          </CardContent>
        </Card>

        {authSection && (
          <AuthorizationFields
            idPrefix="scan-auth"
            mode={specialistSel.specialist_mode}
            targets={targets}
            scanMode={scanMode}
            passiveFloor={passiveFloor}
            showSavedNote
            value={authDraft}
            onChange={(next) => {
              setAuthDraft(next);
              setAuthError(null);
              setError(null);
            }}
            error={authError}
          />
        )}

        {error && (
          <div
            role="alert"
            className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm text-destructive"
          >
            {error}
          </div>
        )}

        <div className="flex flex-col-reverse gap-2 border-t border-border pt-3 sm:flex-row sm:items-center sm:justify-end">
          <Button type="button" variant="outline" onClick={() => nav(-1)}>
            {t("common.cancel")}
          </Button>
          <Button
            type="button"
            variant="outline"
            disabled={!targets.length || startScan.isPending}
            onClick={() => void submitScan(true)}
          >
            {startScan.isPending ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Save className="h-3.5 w-3.5" />
            )}
            {t("newScan.btn.saveForLater")}
          </Button>
          <Button
            type="submit"
            disabled={!targets.length || startScan.isPending}
          >
            {startScan.isPending ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Play className="h-3.5 w-3.5" />
            )}
            {t("newScan.btn.startScan")}
          </Button>
        </div>
      </form>
    </div>
  );
}
