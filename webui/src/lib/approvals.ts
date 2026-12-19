// Pure helpers for the approvals panel (no React, no path aliases), so the node
// test runner can exercise them directly (see tests/approvals.test.ts).

// How long ago, in the unit an operator reads at a glance. Pending requests
// expire server-side after 24h, so days are the outer bound.
export function ageLabel(iso: string, now: number): string {
  const ms = now - Date.parse(iso);
  if (!Number.isFinite(ms) || ms < 1000) return "just now";
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h}h`;
  return `${Math.floor(h / 24)}d`;
}

// A scan's engagement is "eng-<instance id>" (internal/web/scan_engagement.go);
// the dashboard can map it back to the scan for a plain-slug id. A hashed id
// (a long caller-chosen dispatch id) has no readable form, so it stays as is.
export function scanIdFromEngagement(engagementId: string): string | undefined {
  return engagementId.startsWith("eng-") ? engagementId.slice(4) : undefined;
}

// Statuses after which nothing is left to repeat a held call. A paused scan is
// NOT in this set: it resumes and may repeat the call. An unknown or missing
// status is not "ended" either, so a request is never made harder to approve
// just because the scan list has not loaded.
const ENDED_STATUSES = new Set(["finished", "completed", "stopped", "failed"]);

export function scanHasEnded(status: string | undefined): boolean {
  return status !== undefined && ENDED_STATUSES.has(status.trim().toLowerCase());
}

// ---------------------------------------------------------------------------
// Held calls that are not typed capabilities.
//
// The server also holds a state-changing HTTP request, a browser action and a
// shell command for approval (internal/enforce, effect.go). Such a request says
// which door asked (kind) and carries the tool, the method and the destination,
// so the panel can label it with what the operator is deciding on instead of one
// opaque target string.

export type HeldCallKind = "request" | "browser" | "shell" | "capability";

// The fields of an approval request these helpers read (ApprovalRequest in
// src/types/api.ts satisfies it).
export interface HeldCallFields {
  capability_id: string;
  tool_name?: string;
  target: string;
  effect?: string;
  kind?: string;
  method?: string;
  destination?: string;
  detail?: string;
}

export interface HeldCallView {
  // Which door asked. A request with no kind, or one this dashboard does not
  // know, is shown as a typed capability: its target string is all it has.
  kind: HeldCallKind;
  tool: string;
  // HTTP method, browser action group, or program. Absent for a capability.
  method?: string;
  // Host and port the approval covers. Absent when the call names none of its
  // own (an action on the page the browser has open).
  destination?: string;
  // The destructive action a URL names, when the hold turned on it. It is part
  // of what the approval covers.
  action?: string;
  // An intrusive call only runs in an attended scan, with the operator present.
  intrusive: boolean;
  // One line that names the call: tool, method, destination.
  title: string;
  // The call that asked, as the server recorded it (secrets masked).
  detail?: string;
}

const HELD_KINDS = new Set(["request", "browser", "shell"]);

const clean = (v: string | undefined): string | undefined => {
  const s = (v ?? "").trim();
  return s === "" ? undefined : s;
};

export function heldCallView(req: HeldCallFields): HeldCallView {
  const tool = clean(req.tool_name) ?? req.capability_id;
  const rawKind = (req.kind ?? "").trim().toLowerCase();
  const intrusive = (req.effect ?? "").trim().toLowerCase() === "intrusive";
  if (!HELD_KINDS.has(rawKind)) {
    return { kind: "capability", tool, intrusive, title: tool };
  }
  const method = clean(req.method);
  const destination = clean(req.destination);
  // The reach ends in " action=<word>" when a URL's destructive word is what
  // holds the call (enforce.HeldCall.Reach).
  const action = / action=([A-Za-z0-9_-]+)(?: \[intrusive\])?$/.exec(req.target ?? "")?.[1];
  return {
    kind: rawKind as HeldCallKind,
    tool,
    method,
    destination,
    action,
    intrusive,
    title: [tool, method, destination].filter(Boolean).join(" "),
    detail: clean(req.detail),
  };
}

// Translation keys, picked here so the node tests can check that each one
// exists in the dictionary.

export function kindLabelKey(kind: HeldCallKind): string {
  return `approvals.kind.${kind}`;
}

// What the "method" of a held call is called, per door.
export function methodFieldKey(kind: HeldCallKind): string {
  switch (kind) {
    case "browser":
      return "approvals.field.action";
    case "shell":
      return "approvals.field.program";
    default:
      return "approvals.field.method";
  }
}

// What to show where a held call names no destination of its own.
export function noDestinationKey(kind: HeldCallKind): string {
  return kind === "browser" ? "approvals.dest.openPage" : "approvals.dest.none";
}

// The confirm dialog and toast copy differ for a held call: one approval covers
// every later call with the same reach, and a denial stands for the whole scan
// (a denied capability may be asked for again).
export function confirmKeys(view: HeldCallView, approve: boolean): { title: string; body: string; toast: string } {
  const held = view.kind !== "capability";
  if (approve) {
    return {
      title: "approvals.confirm.approve.title",
      body: !held
        ? "approvals.confirm.approve.body"
        : view.intrusive
          ? "approvals.confirm.approve.held.intrusive"
          : "approvals.confirm.approve.held",
      toast: "approvals.toast.approved",
    };
  }
  return {
    title: "approvals.confirm.deny.title",
    body: held ? "approvals.confirm.deny.held" : "approvals.confirm.deny.body",
    toast: held ? "approvals.toast.denied.held" : "approvals.toast.denied",
  };
}
