import { cn } from "@/lib/utils";
// Canonical 22-phase methodology list, GENERATED from the Go registry
// (internal/methodology) via `go run ./tools/gen-webui-phases`. A Go test
// (internal/methodology TestWebuiPhaseListInSync) fails the build when this
// file drifts from the backend definitions — the phase IDs and names here
// are the same ones used by plan tasks, phase restrictions, scan records,
// reports and the phase-filter instructions.
import methodologyPhases from "@/methodology-phases.json";

// Enigma Security 22-phase methodology. The backend reports `current_phase`,
// `phase_status` (authoritative per-phase disposition) and `phases` as
// 1-based ids into this list, and the New Scan form lets the operator opt
// into any subset.
export const PHASES: { id: number; name: string }[] = methodologyPhases;

// The Wi-Fi/Bluetooth discipline (C) runs a dedicated 7-phase wireless
// methodology instead of the web 22. Kept in sync with
// internal/methodology/wireless.go (WirelessPhases). W1-W3 passive posture;
// W4-W5 attended active validation; W6 Bluetooth; W7 reporting.
export const WIRELESS_PHASES: { id: number; name: string }[] = [
  { id: 1, name: "RF Environment Discovery" },
  { id: 2, name: "Wi-Fi Security Posture" },
  { id: 3, name: "Client & Exposure Analysis" },
  { id: 4, name: "Active Validation (attended)" },
  { id: 5, name: "Credential Recovery (attended)" },
  { id: 6, name: "Bluetooth Assessment" },
  { id: 7, name: "Reporting" },
];

// isWirelessScan decides whether a scan ran the wireless methodology (the W1-W7
// phase strip) rather than the web 22 phases.
//
// The authoritative signal is the server-computed `wireless_methodology` flag:
// the backend keys it off the SELECTED Wi-Fi/Bluetooth discipline (matched by
// slug, so it is split- and re-letter-agnostic) OR an attached radio adapter, so
// it is true even with no adapter. The UI only receives discipline ids (A–S),
// not slugs, so it cannot reproduce that match itself — it must trust the flag.
//
// The `wireless_interface` fallback keeps older payloads (served before the flag
// existed) working for adapter-backed scans.
export function isWirelessScan(scan: {
  wireless_methodology?: boolean;
  wireless_interface?: string;
  specialists?: string[];
}): boolean {
  if (scan.wireless_methodology) return true;
  if (scan.wireless_interface) return true;
  return false;
}

// phaseLabel returns a human phase label for a scan, wireless-aware. The W
// prefix and the 1-7 numbering come from WIRELESS_PHASES; web scans keep the
// "Phase N" numbering into the 22-phase list.
export function phaseLabel(
  phaseId: number | undefined,
  wireless: boolean,
): string {
  if (!phaseId) return wireless ? "Not started" : "Pending";
  const list = wireless ? WIRELESS_PHASES : PHASES;
  const p = list.find((x) => x.id === phaseId);
  if (!p) return wireless ? `W${phaseId}` : `Phase ${phaseId}`;
  return wireless ? `W${p.id}: ${p.name}` : `Phase ${p.id}: ${p.name}`;
}

// Phase dispositions as reported by the backend `phase_status` map. These
// are DERIVED from engine evidence (completed plan tasks, hypothesis
// dispositions, recon dimensions, terminal lifecycle) — never from LLM
// prose or from "phase number N is past".
export type PhaseStatus =
  | "completed"
  | "active"
  | "pending"
  | "blocked"
  | "not_applicable"
  | "not_selected";

export function isPhaseStatus(value: string | undefined): value is PhaseStatus {
  return (
    value === "completed" ||
    value === "active" ||
    value === "pending" ||
    value === "blocked" ||
    value === "not_applicable" ||
    value === "not_selected"
  );
}

export const PHASE_STATUS_LABEL: Record<PhaseStatus, string> = {
  completed: "Completed",
  active: "Active",
  pending: "Pending",
  blocked: "Blocked",
  not_applicable: "Not applicable",
  not_selected: "Not selected",
};

type PhaseVisual = {
  className: string;
  status: PhaseStatus;
};

// phaseVisual computes the rendering state for one phase tile. When the
// backend provides an authoritative `phase_status` entry it is used
// directly. The legacy fallback (records written before phase_status
// existed) marks a phase completed ONLY when it appears in `phases_worked`
// — the engine's observed-work ledger — never merely because its number is
// below `current`. This is what stops the progress bar from painting every
// phase below the current one green.
export function phaseVisual(
  id: number,
  opts: {
    current?: number;
    isRunning?: boolean;
    phaseStatus?: Record<string, string>;
    worked?: number[];
  },
): PhaseVisual {
  const raw = opts.phaseStatus?.[String(id)];
  if (isPhaseStatus(raw)) {
    switch (raw) {
      case "completed":
        return { className: "bg-emerald-500/70", status: raw };
      case "active":
        return { className: "bg-amber-400 pulse-dot", status: raw };
      case "blocked":
        return { className: "bg-rose-500/60", status: raw };
      case "not_applicable":
        return { className: "bg-sky-500/30", status: raw };
      case "not_selected":
        return { className: "bg-muted/40", status: raw };
      default:
        return { className: "bg-muted", status: raw };
    }
  }
  // Legacy fallback: only WORKED phases count as executed coverage. A
  // phase below the current one that was never worked stays muted.
  if (opts.worked?.includes(id)) {
    return { className: "bg-emerald-500/70", status: "completed" };
  }
  if (opts.isRunning && opts.current === id) {
    return { className: "bg-amber-400 pulse-dot", status: "active" };
  }
  return { className: "bg-muted", status: "pending" };
}

export function PhaseProgress({
  current,
  selected,
  status,
  phaseStatus,
  worked,
  phases,
  className,
}: {
  current?: number;
  selected?: number[];
  status?: string;
  phaseStatus?: Record<string, string>;
  worked?: number[];
  className?: string;
  // Render set. Defaults to the canonical web PHASES; a single-discipline scan
  // (incl. a wireless W1-W7 scan) passes its own methodology phases so the bar
  // reflects that discipline.
  phases?: { id: number; name: string }[];
}) {
  const list = phases && phases.length ? phases : PHASES;
  const isRunning = (status || "").toLowerCase() === "running";
  const selectedSet = new Set(
    selected && selected.length ? selected : list.map((p) => p.id),
  );
  return (
    <div
      className={cn("flex items-center gap-1", className)}
      role="progressbar"
      aria-valuemin={1}
      aria-valuemax={list.length}
      aria-valuenow={current ?? undefined}
      aria-label="Scan phase progress"
    >
      {list.map((p) => {
        const isSelected = selectedSet.has(p.id);
        const visual = phaseVisual(p.id, {
          current,
          isRunning,
          phaseStatus,
          worked,
        });
        const excludedByStatus = visual.status === "not_selected";
        return (
          <div
            key={p.id}
            title={`${p.id}. ${p.name}${
              isSelected || excludedByStatus ? "" : " (not selected)"
            } — ${PHASE_STATUS_LABEL[visual.status]}`}
            className={cn(
              "h-1.5 flex-1 rounded-sm transition-colors",
              !isSelected && !excludedByStatus && "bg-muted/40",
              isSelected && visual.status === "pending" && "bg-muted",
              isSelected && visual.className,
              !isSelected && excludedByStatus && "bg-muted/40",
            )}
          />
        );
      })}
    </div>
  );
}
