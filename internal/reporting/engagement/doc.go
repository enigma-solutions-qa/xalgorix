// Package engagement builds the master-prompt "Phase 7" reporting deliverables
// — an individual professional report for every assigned penetration-testing
// specialist (A–R) and one consolidated engagement report — from the SAME
// honest, structured scan projection the branded-PDF generator already consumes
// (internal/reporting.Scan / Vuln / Event).
//
// It is deliberately a COMPOSITION layer, not a second reporting engine:
//
//   - Severity rollups, risk scoring and CWE/OWASP/PTES mappings are reused
//     from the parent package (internal/reporting), never re-implemented.
//   - Finding-to-specialist attribution reuses the existing DETERMINISTIC
//     specialist classifier (internal/specialist.Catalog.Classify) — no new
//     keyword table that could drift from it.
//   - Duplicate/related correlation reuses the same normalisation rule as the
//     canonical finding-identity in internal/tools/reporting (Title/Target/
//     Endpoint/Method/CVE, case- and whitespace-folded).
//
// Honesty guarantees required by the master prompt are enforced structurally:
//
//   - A specialist report is produced ONLY for an assigned specialist.
//   - A specialist with no recorded tool executions and no attributed findings
//     is emitted as a clearly-labelled LIMITED report, never as a completed
//     penetration test.
//   - Tool-execution and evidence rows are derived from recorded scan events;
//     fields the projection does not carry (per-event timestamps, tool version,
//     exit code) are left empty rather than fabricated.
//   - The consolidated report PRESERVES every specialist's original findings and
//     records correlations as separate relationship records; it never silently
//     merges findings or inflates severity.
//
// The package has no dependency on the in-process web server or its session/
// storage state, mirroring the parent package's design: a caller converts its
// own scan record into reporting.Scan and the resolved specialist profiles, then
// invokes Build. Output is available as structured JSON (the machine-readable
// source of truth) and as self-contained HTML suitable for the dashboard. PDF
// emission and report versioning layer on top in a later slice.
package engagement
