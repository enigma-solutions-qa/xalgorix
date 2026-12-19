import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  Bluetooth,
  ChevronLeft,
  Crosshair,
  Loader2,
  Play,
  Radio,
  RefreshCw,
  Settings2,
  ShieldCheck,
  Target,
  Wifi,
  Wrench,
} from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";
import { modeTooltip } from "@/lib/execution-modes";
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
import { serverErrorText } from "@/api/client";
import {
  useSpecialists,
  useStartScan,
  useTools,
  useWirelessAdapters,
} from "@/api/queries";
import type {
  SpecialistExecutionMode,
  ToolInfo,
  WirelessAdapter,
  WirelessInventory,
} from "@/types/api";
import type { UseQueryResult } from "@tanstack/react-query";

// Disciplines whose launcher shows the Wi-Fi adapter picker, keyed by stable
// slug (not the A–R id, which is only display ordering) so re-lettering never
// hides it. The original combined Wi-Fi/Bluetooth discipline was split into C
// (Wi-Fi) and D (Bluetooth); each radio discipline gets its own adapter
// picker — C selects the Wi-Fi interface, D the Bluetooth HCI (see
// BLUETOOTH_PICKER_SLUGS). The pre-split slug is kept for older builds.
// Use a set, not a single slug, so the next re-letter/split can't silently
// orphan the picker again.
const WIRELESS_PICKER_SLUGS = new Set<string>([
  "wifi-security", // C — Wi-Fi Security (post-split)
  "wifi-bluetooth-security", // legacy combined discipline (pre-split)
]);

// Disciplines whose launcher shows the BLUETOOTH (HCI) adapter picker — D
// (Bluetooth & BLE), split from C on 2026-12-14. Bluetooth adapters are NOT
// "used automatically": the operator selects the HCI the assessment runs on,
// exactly like C's Wi-Fi adapter picker. Same slug-set pattern (never the
// display letter) so a re-letter cannot orphan it.
const BLUETOOTH_PICKER_SLUGS = new Set<string>([
  "bluetooth-security", // D — Bluetooth and BLE Security (post-split)
  "bluetooth-ble-security", // defensive: alternate slug form
]);

// A keeps the web target example and the plain tool list; every other discipline
// shows its own target hint and its tagged registry entries.
const WEB_SLUG = "web-application-security";

// The wireless assessment methodology (W1-W3 passive posture) is live: a
// discipline-C scan runs a deterministic RF posture assessment via the sidecar,
// not the web 22-phase pipeline. Active validation (W4-W5) remains attended.
const WIRELESS_METHODOLOGY_READY = true;

// Radio disciplines (C=Wi-Fi, D=Bluetooth, plus the legacy combined slug) show a
// hardware readiness row distinct from the tool count. The SAFE dashboard
// container cannot see USB/HCI, so the row is read browser-direct from the host
// operator console's read-only GET /api/hardware (same host, :7683, GET-only
// CORS). It never inspects hardware in-container and never scans.
const RADIO_SLUGS = new Set<string>([
  "wifi-security",
  "bluetooth-security",
  "wifi-bluetooth-security",
]);
const CONSOLE_PORT = "7683";
const BT_ADDRESS = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;

type RadioReadiness = {
  discipline: string;
  runnable: boolean;
  reason: string;
  monitor_adapter_present?: boolean;
  hci_state?: string;
};
type RadioHardware = {
  generated_at?: number;
  wifi?: Array<{ iface?: string; name?: string; monitor_supported?: boolean }>;
  bluetooth?: {
    adapters?: Array<{
      hci?: string | null;
      state?: string; // UP | DOWN | ABSENT
      vendor?: string | null;
      usb_id?: string | null;
      driver?: string | null;
    }>;
  };
  readiness?: RadioReadiness[];
  note?: string;
  error?: string;
};

function useRadioHardware(enabled: boolean, nonce: number) {
  const [data, setData] = useState<RadioHardware | null>(null);
  const [state, setState] = useState<"idle" | "loading" | "error" | "ok">(
    "idle",
  );
  useEffect(() => {
    if (!enabled) return;
    let alive = true;
    setState("loading");
    const url = `${window.location.protocol}//${window.location.hostname}:${CONSOLE_PORT}/api/hardware`;
    fetch(url, { credentials: "omit" })
      .then((r) => (r.ok ? r.json() : Promise.reject(r.status)))
      .then((d: RadioHardware) => {
        if (alive) {
          setData(d);
          setState("ok");
        }
      })
      .catch(() => {
        if (alive) setState("error");
      });
    return () => {
      alive = false;
    };
  }, [enabled, nonce]);
  return { data, state };
}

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
  // Keyed so each discipline starts with its own empty form: the route element
  // is shared, and a typed target or posture would otherwise carry over.
  return <SpecialistDetail key={wantId} wantId={wantId} />;
}

function SpecialistDetail({ wantId }: { wantId: string }) {
  const nav = useNavigate();
  const { data, isLoading } = useSpecialists();
  const { data: toolsCat, isError: toolsFailed } = useTools();
  const startScan = useStartScan();

  const [target, setTarget] = useState("");
  const [mode, setMode] = useState("");
  const [instruction, setInstruction] = useState("");
  const [wirelessIface, setWirelessIface] = useState("");
  const [btAdapter, setBtAdapter] = useState("");
  const [btDevice, setBtDevice] = useState("");
  const [btOwned, setBtOwned] = useState(false);
  const [btPairing, setBtPairing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Authorization for a non-passive posture (sent as `authorization`; the server
  // records it as the scan's engagement). Radio launchers (Wi-Fi / Bluetooth)
  // keep their own adapter and device gates and do not use it.
  const [authDraft, setAuthDraft] = useState<AuthorizationDraft>(EMPTY_AUTHORIZATION);
  const [authError, setAuthError] = useState<AuthorizationError | null>(null);

  const profile = useMemo(
    () => (data?.profiles ?? []).find((p) => p.id === wantId),
    [data, wantId],
  );
  const isWireless = !!profile && WIRELESS_PICKER_SLUGS.has(profile.slug);
  const isBluetooth = !!profile && BLUETOOTH_PICKER_SLUGS.has(profile.slug);
  const isRadioLauncher = isWireless || isBluetooth;
  const isWebDiscipline = profile?.slug === WEB_SLUG;
  const adaptersQ = useWirelessAdapters(Boolean(isWireless));
  // C/D also surface host radio-hardware readiness (adapter / HCI), read from
  // the operator console since the SAFE container cannot see USB/HCI. The
  // Bluetooth picker below is driven by the same read-only inventory (it has
  // the real host HCI state: UP/DOWN, vendor, USB id).
  const isRadioDiscipline = !!profile && RADIO_SLUGS.has(profile.slug);
  const [radioNonce, setRadioNonce] = useState(0);
  const radio = useRadioHardware(isRadioDiscipline || isBluetooth, radioNonce);
  const radioReadiness = radio.data?.readiness?.find(
    (r) => r.discipline === wantId,
  );
  const wifiAdapters = adaptersQ.data?.wifi ?? [];
  const btAdapters = useMemo(
    () => radio.data?.bluetooth?.adapters ?? [],
    [radio.data],
  );
  // Default to the first monitor-capable adapter (or the first visible one) so
  // the operator usually just clicks Run; they can still change it.
  useEffect(() => {
    if (!isWireless || wirelessIface || wifiAdapters.length === 0) return;
    const best =
      wifiAdapters.find((a) => a.monitor_capable) ?? wifiAdapters[0];
    if (best) setWirelessIface(best.name);
  }, [isWireless, wirelessIface, wifiAdapters]);
  // Default the Bluetooth picker to the first UP HCI (or the first listed).
  useEffect(() => {
    if (!isBluetooth || btAdapter || btAdapters.length === 0) return;
    const best =
      btAdapters.find((a) => a.state === "UP" && a.hci) ?? btAdapters[0];
    if (best?.hci) setBtAdapter(best.hci);
  }, [isBluetooth, btAdapter, btAdapters]);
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

  const authApplies = !isRadioLauncher && modeNeedsAuthorization(effectiveMode);

  async function run() {
    if (!profile) return;
    const tgt = target.trim();
    if (isWireless) {
      if (!wirelessIface) {
        setError("Choose a wireless adapter to assess with.");
        return;
      }
    } else if (isBluetooth) {
      if (!btAdapter) {
        setError("Choose a Bluetooth adapter (HCI) to assess with.");
        return;
      }
      if (btDevice.trim() && !BT_ADDRESS.test(btDevice.trim())) {
        setError("Enter the device address as AA:BB:CC:DD:EE:FF.");
        return;
      }
      if (btDevice.trim() && !btOwned) {
        setError("Confirm that you own this device or may test it.");
        return;
      }
    } else if (!tgt) {
      setError("Enter a target to assess.");
      return;
    }
    const launch = authorizationForLaunch({
      applies: authApplies,
      draft: authDraft,
      saveOnly: false,
    });
    if (!launch.ok) {
      setAuthError({ field: launch.field, message: launch.message });
      setError(launch.message);
      if (launch.field) {
        document
          .getElementById(authorizationFieldId("assess-auth", launch.field))
          ?.focus();
      }
      return;
    }
    setAuthError(null);
    setError(null);
    try {
      // Radio discovery has no URL target: the subject is the local RF
      // environment reached through the chosen adapter. Send a clear sentinel so
      // the non-empty-targets contract holds; the operator's optional text (an
      // SSID/BSSID/area note for C, a BLE device MAC/name/area note for D) is
      // used when given. A D scan never carries a generic web URL target.
      const targets = isWireless
        ? [tgt || "wireless-rf-environment"]
        : isBluetooth
          ? [tgt || "bluetooth-rf-environment"]
          : [tgt];
      const res = await startScan.mutateAsync({
        targets,
        specialists: [profile.id],
        specialist_mode: effectiveMode || undefined,
        scan_intensity: intensityFor(effectiveMode),
        recon_mode: intensityFor(effectiveMode),
        instruction: instruction.trim() || undefined,
        authorization: launch.authorization,
        wireless_interface: isWireless ? wirelessIface : undefined,
        bluetooth_adapter: isBluetooth ? btAdapter : undefined,
        ...(isBluetooth && btDevice.trim()
          ? {
              bluetooth_device: btDevice.trim().toUpperCase(),
              bluetooth_device_owned: btOwned,
              bluetooth_pairing_approved: btPairing,
            }
          : {}),
      });
      const sid =
        (res as { instance_id?: string }).instance_id ||
        (res as { id?: string }).id;
      nav(sid ? `/scans/${sid}` : "/scans");
    } catch (err) {
      const text = serverErrorText(err, "Failed to start assessment");
      setError(text);
      // A refusal of the authorization goes to its section; one of the
      // page-dependency hosts goes to that field.
      const authRefusal = authApplies ? authorizationServerError(text) : null;
      if (authRefusal) setAuthError(authRefusal);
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

  const registryTools = (toolsCat?.tools ?? []).filter((t) =>
    t.disciplines.includes(profile.id),
  );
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
                  title={modeTooltip(m)}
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
          {isWireless && (
            <WirelessAdapterPicker
              query={adaptersQ}
              selected={wirelessIface}
              onSelect={setWirelessIface}
            />
          )}
          {isBluetooth && (
            <BluetoothAdapterPicker
              adapters={btAdapters}
              state={radio.state}
              selected={btAdapter}
              onSelect={setBtAdapter}
              onRescan={() => setRadioNonce((n) => n + 1)}
            />
          )}
          <div className="space-y-2">
            <Label htmlFor="target" className="flex items-center gap-2">
              <Target className="h-3.5 w-3.5 text-muted-foreground" />{" "}
              {isWireless ? (
                <>
                  Scope note{" "}
                  <span className="font-normal text-muted-foreground">
                    (optional — an SSID/BSSID or area to focus on)
                  </span>
                </>
              ) : isBluetooth ? (
                <>
                  Scope note{" "}
                  <span className="font-normal text-muted-foreground">
                    (optional — a label for this scan, such as a room or site)
                  </span>
                </>
              ) : (
                "Target"
              )}
            </Label>
            <Input
              id="target"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder={
                isWireless
                  ? "e.g. CorpWiFi, or AA:BB:CC:DD:EE:FF — leave blank to discover all"
                  : isBluetooth
                    ? "e.g. Meeting room 2"
                    : isWebDiscipline
                      ? suggestedTarget ||
                        "example.com or https://app.example.com"
                      : profile.target_hint || "Target for this discipline"
              }
              className="mono text-xs"
            />
            {!isRadioLauncher && suggestedTarget && (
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

          {isBluetooth && (
            <div className="space-y-2">
              <Label htmlFor="bt-device">
                Device to check{" "}
                <span className="font-normal text-muted-foreground">
                  (optional — leave blank to only discover devices)
                </span>
              </Label>
              <Input
                id="bt-device"
                value={btDevice}
                onChange={(e) => {
                  // Consent belongs to one address: a new one needs it again.
                  setBtDevice(e.target.value);
                  setBtOwned(false);
                  setBtPairing(false);
                }}
                placeholder="AA:BB:CC:DD:EE:FF"
                className="mono text-xs"
              />
              {btDevice.trim() && (
                <div className="space-y-1.5 text-xs">
                  <label className="flex items-start gap-2">
                    <input
                      type="checkbox"
                      className="mt-0.5"
                      checked={btOwned}
                      onChange={(e) => {
                        setBtOwned(e.target.checked);
                        if (!e.target.checked) setBtPairing(false);
                      }}
                    />
                    <span>
                      I own this device or am authorised to test it. The scan
                      will connect to it and list its BLE services.
                    </span>
                  </label>
                  <label className="flex items-start gap-2">
                    <input
                      type="checkbox"
                      className="mt-0.5"
                      checked={btPairing}
                      disabled={!btOwned}
                      onChange={(e) => setBtPairing(e.target.checked)}
                    />
                    <span>
                      Also run the pairing check for this scan (Bluetooth
                      Classic only). It connects to the device but does not pair.
                    </span>
                  </label>
                </div>
              )}
            </div>
          )}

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

          {authApplies && (
            <AuthorizationFields
              compact
              idPrefix="assess-auth"
              mode={effectiveMode}
              targets={target.trim() ? [target.trim()] : []}
              scanMode=""
              value={authDraft}
              onChange={(next) => {
                setAuthDraft(next);
                setAuthError(null);
                setError(null);
              }}
              error={authError}
            />
          )}

          {isWireless && !WIRELESS_METHODOLOGY_READY && (
            <div className="rounded-md border border-warning/40 bg-warning/[0.06] px-3 py-2 text-xs text-muted-foreground">
              <span className="font-medium text-foreground">
                Wireless assessment methodology is in progress.
              </span>{" "}
              Adapter detection and the radio sidecar are live and testable
              above, but launching is disabled until discipline C has its own
              wireless flow (so it can’t run the web-app methodology by mistake).
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm text-destructive"
            >
              {error}
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2">
            <Button
              onClick={run}
              disabled={
                (isWireless
                  ? !wirelessIface || !WIRELESS_METHODOLOGY_READY
                  : isBluetooth
                    ? !btAdapter
                    : !target.trim()) ||
                startScan.isPending
              }
            >
              {startScan.isPending ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Play className="h-3.5 w-3.5" />
              )}
              Run assessment
            </Button>
            {/* The full scan form is for URL targets and has no adapter picker. */}
            {!isRadioLauncher && (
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
            )}
          </div>
          <p className="text-[11px] text-muted-foreground">
            Starts a scan scoped to this discipline and opens its live view. The
            agent runs the discipline&apos;s tools. In the active, approval and
            attended postures they reach the target only under the authorization
            above: typed capabilities, shell commands, HTTP requests and the
            browser are all held to it and to its scope.
          </p>
        </CardContent>
      </Card>

      {/* Tools this assessment runs */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Wrench className="h-4 w-4" /> Tools this assessment runs
            <span className="ml-1 text-[11px] font-normal text-muted-foreground">
              {isWebDiscipline
                ? `${installedTools.length}/${tools.length} installed here`
                : toolsCat &&
                  `${registryTools.filter((t) => t.installed).length}/${registryTools.length} installed here`}
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-[11px] text-muted-foreground text-pretty">
            The agent prefers these tool families for this discipline and
            verifies each in the tool registry before use.
          </p>
          {!isWebDiscipline && (
            <RegistryToolList
              tools={toolsCat ? registryTools : undefined}
              failed={toolsFailed}
            />
          )}
          {isWebDiscipline && installedTools.length > 0 && (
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
          {isWebDiscipline && missingTools.length > 0 && (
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

      {/* Radio hardware (C/D) — read from the host operator console, since the
          SAFE dashboard container cannot see USB/HCI. Distinct from tool count. */}
      {isRadioDiscipline && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Radio className="h-4 w-4" /> Radio hardware
              <span className="ml-1 text-[11px] font-normal text-muted-foreground">
                host sidecar · read-only
              </span>
              <Button
                type="button"
                size="sm"
                variant="ghost"
                className="ml-auto h-7 gap-1 text-xs text-muted-foreground"
                onClick={() => setRadioNonce((n) => n + 1)}
              >
                <RefreshCw className="h-3.5 w-3.5" /> Recheck
              </Button>
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 text-xs">
            {radio.state === "loading" && (
              <div className="flex items-center gap-2 text-muted-foreground">
                <Loader2 className="h-3.5 w-3.5 animate-spin" /> Checking host
                radios…
              </div>
            )}
            {radio.state === "error" && (
              <div className="rounded-md border border-warning/40 bg-warning/[0.06] px-3 py-2 text-muted-foreground">
                <span className="font-medium text-foreground">
                  Operator console not reachable (:{CONSOLE_PORT}).
                </span>{" "}
                The SAFE dashboard cannot see USB/HCI itself. Start it with{" "}
                <span className="mono">./webterm.sh console-up</span> (or tunnel
                :{CONSOLE_PORT}) to show radio readiness.
              </div>
            )}
            {radio.state === "ok" && !radioReadiness && (
              <div className="text-muted-foreground">
                No radio readiness reported for discipline {wantId}.
              </div>
            )}
            {radio.state === "ok" && radioReadiness && (
              <>
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-2 text-foreground">
                    {wantId === "D" ? (
                      <Bluetooth className="h-3.5 w-3.5 text-muted-foreground" />
                    ) : (
                      <Wifi className="h-3.5 w-3.5 text-muted-foreground" />
                    )}
                    {wantId === "D" ? "Bluetooth HCI" : "Monitor-mode adapter"}
                  </span>
                  {wantId === "D" ? (
                    <Badge
                      variant={
                        radioReadiness.hci_state === "UP" ? "success" : "muted"
                      }
                      className="text-[10px]"
                    >
                      HCI {radioReadiness.hci_state ?? "ABSENT"}
                    </Badge>
                  ) : (
                    <Badge
                      variant={
                        radioReadiness.monitor_adapter_present
                          ? "success"
                          : "muted"
                      }
                      className="text-[10px]"
                    >
                      {radioReadiness.monitor_adapter_present
                        ? "adapter · monitor ✓"
                        : "no monitor adapter"}
                    </Badge>
                  )}
                </div>
                {wantId !== "D" && (radio.data?.wifi?.length ?? 0) > 0 && (
                  <div className="flex flex-wrap gap-1">
                    {radio.data!.wifi!.map((a) => (
                      <span
                        key={a.iface || a.name}
                        className="mono rounded-sm border border-border px-1 py-0.5 text-[10px] text-muted-foreground"
                      >
                        {a.iface || a.name}
                        {a.monitor_supported ? " ✓mon" : ""}
                      </span>
                    ))}
                  </div>
                )}
                <p className="text-pretty text-muted-foreground">
                  {radioReadiness.reason}
                </p>
                <div className="flex items-center gap-1.5 pt-0.5">
                  <ShieldCheck className="h-3.5 w-3.5 text-muted-foreground" />
                  <span className="text-muted-foreground">
                    {radioReadiness.runnable
                      ? "Hardware ready — an owned / isolated-lab RF target must still be asserted."
                      : "RF run deferred — attended + owned target required; no scanning is performed here."}
                  </span>
                </div>
              </>
            )}
          </CardContent>
        </Card>
      )}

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

// RegistryToolList shows one discipline's registry entries: the executable each
// label resolved to, or MISSING with the reason the backend gave.
function RegistryToolList({
  tools,
  failed,
}: {
  tools: ToolInfo[] | undefined;
  failed: boolean;
}) {
  if (!tools) {
    return (
      <p className="text-[11px] text-muted-foreground">
        {failed
          ? "Could not read the tool registry, so availability is unknown."
          : "Checking which tools are installed…"}
      </p>
    );
  }
  return (
    <ul className="divide-y divide-border/60">
      {tools.map((t) => (
        <li
          key={t.name}
          className="flex flex-wrap items-center gap-x-2 gap-y-0.5 py-1.5 text-[11px]"
        >
          <span className="mono text-foreground">{t.name}</span>
          {t.installed && t.executable && t.executable !== t.name && (
            <span className="mono text-muted-foreground">{t.executable}</span>
          )}
          {!t.installed && t.reason && (
            <span className="text-muted-foreground">{t.reason}</span>
          )}
          <Badge
            variant={t.installed ? "success" : "warning"}
            className="ml-auto text-[10px]"
          >
            {t.installed ? "installed" : "MISSING"}
          </Badge>
        </li>
      ))}
    </ul>
  );
}

// WirelessAdapterPicker lets the operator choose the radio the assessment runs
// against. It lists only adapters the scanner can actually see (via the wireless
// sidecar), and when none are visible it says so honestly — matching the
// discipline's rule never to imply a radio test ran when no hardware was there.
function WirelessAdapterPicker({
  query,
  selected,
  onSelect,
}: {
  query: UseQueryResult<WirelessInventory>;
  selected: string;
  onSelect: (iface: string) => void;
}) {
  const inv = query.data;
  const wifi = inv?.wifi ?? [];

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between">
        <Label className="flex items-center gap-2">
          <Wifi className="h-3.5 w-3.5 text-muted-foreground" /> Wireless adapter
        </Label>
        <Button
          type="button"
          size="sm"
          variant="ghost"
          className="h-7 gap-1 text-xs text-muted-foreground"
          onClick={() => query.refetch()}
          disabled={query.isFetching}
        >
          <RefreshCw
            className={cn("h-3.5 w-3.5", query.isFetching && "animate-spin")}
          />
          Rescan
        </Button>
      </div>

      {query.isLoading ? (
        <div className="flex items-center gap-2 rounded-md border border-border px-3 py-3 text-xs text-muted-foreground">
          <Loader2 className="h-3.5 w-3.5 animate-spin" /> Looking for adapters…
        </div>
      ) : wifi.length === 0 ? (
        <div className="rounded-md border border-warning/40 bg-warning/[0.06] px-3 py-3 text-xs text-muted-foreground">
          <p className="font-medium text-foreground">
            No wireless adapter is visible to the scanner.
          </p>
          <p className="mt-1 text-pretty">
            {inv?.reason ||
              "Wireless assessment runs in the wireless sidecar, which needs host radio access. Start it (or plug in a supported adapter), then Rescan."}
          </p>
        </div>
      ) : (
        <div className="space-y-1.5">
          {wifi.map((a) => (
            <AdapterRow
              key={a.name}
              adapter={a}
              active={selected === a.name}
              onSelect={() => onSelect(a.name)}
            />
          ))}
        </div>
      )}
    </div>
  );
}

// BluetoothAdapterPicker lets the operator choose the HCI the Bluetooth (D)
// assessment runs against — mirroring the Wi-Fi adapter picker, fed by the
// operator console's read-only host inventory (which has the real HCI state:
// UP/DOWN, vendor, USB id; the SAFE container cannot see USB/HCI itself).
function BluetoothAdapterPicker({
  adapters,
  state,
  selected,
  onSelect,
  onRescan,
}: {
  adapters: Array<{
    hci?: string | null;
    state?: string;
    vendor?: string | null;
    usb_id?: string | null;
    driver?: string | null;
  }>;
  state: "idle" | "loading" | "error" | "ok";
  selected: string;
  onSelect: (hci: string) => void;
  onRescan: () => void;
}) {
  const named = adapters.filter((a) => a.hci);
  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between">
        <Label className="flex items-center gap-2">
          <Bluetooth className="h-3.5 w-3.5 text-muted-foreground" /> Bluetooth
          adapter (HCI)
        </Label>
        <Button
          type="button"
          size="sm"
          variant="ghost"
          className="h-7 gap-1 text-xs text-muted-foreground"
          onClick={onRescan}
          disabled={state === "loading"}
        >
          <RefreshCw
            className={cn("h-3.5 w-3.5", state === "loading" && "animate-spin")}
          />
          Rescan
        </Button>
      </div>

      {state === "loading" ? (
        <div className="flex items-center gap-2 rounded-md border border-border px-3 py-3 text-xs text-muted-foreground">
          <Loader2 className="h-3.5 w-3.5 animate-spin" /> Looking for Bluetooth
          adapters…
        </div>
      ) : state === "error" ? (
        <div className="rounded-md border border-warning/40 bg-warning/[0.06] px-3 py-3 text-xs text-muted-foreground">
          <p className="font-medium text-foreground">
            Operator console not reachable (:7683).
          </p>
          <p className="mt-1 text-pretty">
            The SAFE dashboard cannot see USB/HCI itself. Start the console
            with <span className="mono">./webterm.sh console-up</span> to list
            the host&apos;s Bluetooth adapters.
          </p>
        </div>
      ) : named.length === 0 ? (
        <div className="rounded-md border border-warning/40 bg-warning/[0.06] px-3 py-3 text-xs text-muted-foreground">
          <p className="font-medium text-foreground">
            No Bluetooth adapter (HCI) is visible on the host.
          </p>
          <p className="mt-1 text-pretty">
            Plug in a Bluetooth/BLE adapter (or fix firmware/rfkill so the HCI
            binds), then Rescan. The assessment fails closed without one.
          </p>
        </div>
      ) : (
        <div className="space-y-1.5">
          {named.map((a) => (
            <button
              type="button"
              key={a.hci!}
              onClick={() => onSelect(a.hci!)}
              className={cn(
                "flex w-full items-center justify-between gap-2 rounded-md border px-3 py-2 text-left transition-colors",
                selected === a.hci
                  ? "border-primary/70 bg-primary/10"
                  : "border-border hover:border-primary/40",
              )}
            >
              <span className="flex items-center gap-2">
                <span
                  className={cn(
                    "h-2 w-2 shrink-0 rounded-full",
                    selected === a.hci
                      ? "bg-primary"
                      : "bg-muted-foreground/40",
                  )}
                />
                <span className="mono text-xs text-foreground">{a.hci}</span>
                {(a.vendor || a.usb_id || a.driver) && (
                  <span className="text-[11px] text-muted-foreground">
                    {[a.vendor, a.usb_id, a.driver]
                      .filter(Boolean)
                      .join(" · ")}
                  </span>
                )}
              </span>
              <Badge
                variant={a.state === "UP" ? "success" : "muted"}
                className="text-[10px]"
              >
                {a.state ?? "UNKNOWN"}
              </Badge>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

function AdapterRow({
  adapter,
  active,
  onSelect,
}: {
  adapter: WirelessAdapter;
  active: boolean;
  onSelect: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onSelect}
      className={cn(
        "flex w-full items-center justify-between gap-2 rounded-md border px-3 py-2 text-left transition-colors",
        active
          ? "border-primary/70 bg-primary/10"
          : "border-border hover:border-primary/40",
      )}
    >
      <span className="flex items-center gap-2">
        <span
          className={cn(
            "h-2 w-2 shrink-0 rounded-full",
            active ? "bg-primary" : "bg-muted-foreground/40",
          )}
        />
        <span className="mono text-xs text-foreground">{adapter.name}</span>
        {(adapter.driver || adapter.bus) && (
          <span className="text-[11px] text-muted-foreground">
            {[adapter.bus, adapter.driver].filter(Boolean).join(" · ")}
          </span>
        )}
      </span>
      <span className="flex items-center gap-1.5">
        {adapter.current_mode && (
          <Badge variant="muted" className="text-[10px]">
            {adapter.current_mode}
          </Badge>
        )}
        <Badge
          variant={adapter.monitor_capable ? "success" : "muted"}
          className="text-[10px]"
        >
          {adapter.monitor_capable ? "monitor ✓" : "no monitor"}
        </Badge>
      </span>
    </button>
  );
}
