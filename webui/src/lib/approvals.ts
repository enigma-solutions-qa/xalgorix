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
