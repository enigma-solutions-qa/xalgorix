// Translation dictionaries for the Enigma Security dashboard.
//
// English is the source of truth: every key MUST exist in `en`. Other locales
// may be partial — the `t()` helper falls back to the English string (and then
// to the raw key) when a translation is missing, so a missing entry degrades
// gracefully instead of rendering blank.
//
// Keys are dot-namespaced by surface (nav.*, topbar.*, common.*) so the map
// stays browsable as coverage grows across the app.

export type LanguageCode = "en" | "zh-CN";

// Supported UI languages, in display order. Keep the `code` values in sync with
// the backend config.SupportedLanguages() list.
export const LANGUAGES: { code: LanguageCode; label: string; nativeLabel: string }[] = [
  { code: "en", label: "English", nativeLabel: "English" },
  { code: "zh-CN", label: "Simplified Chinese", nativeLabel: "简体中文" },
];

export const DEFAULT_LANGUAGE: LanguageCode = "en";

export function isLanguageCode(value: string | null | undefined): value is LanguageCode {
  return value === "en" || value === "zh-CN";
}

// Normalize a raw code/name (e.g. from the backend or localStorage) to a
// supported LanguageCode, falling back to English for anything unknown.
export function normalizeLanguage(raw: string | null | undefined): LanguageCode {
  if (!raw) return DEFAULT_LANGUAGE;
  const key = raw.trim().toLowerCase();
  if (key === "en" || key === "en-us" || key === "english") return "en";
  if (
    key === "zh" ||
    key === "zh-cn" ||
    key === "zh_cn" ||
    key === "zh-hans" ||
    key === "chinese" ||
    key === "simplified chinese"
  ) {
    return "zh-CN";
  }
  return DEFAULT_LANGUAGE;
}

type Dict = Record<string, string>;

const en: Dict = {
  // Sidebar navigation
  "nav.overview": "Overview",
  "nav.newScan": "New Scan",
  "nav.scans": "Scans",
  "nav.schedules": "Schedules",
  "nav.instances": "Instances",
  "nav.findings": "Findings",
  "nav.live": "Live Feed",
  "nav.email": "Email Triage",
  "nav.reports": "Reports",
  "nav.integrations": "Integrations",
  "nav.settings": "Settings",
  "nav.assistant": "AI Assistant",
  "nav.engagements": "Engagements",
  "nav.specialists": "Specialists",
  "nav.tools": "Tool Explorer",
  "nav.evidence": "Evidence",
  "nav.liveOps": "Live Operations",
  "nav.soon": "soon",
  "nav.section.assess": "Assess",
  "nav.section.operate": "Operate",
  "nav.section.manage": "Manage",
  "nav.section.system": "System",
  "sidebar.localScanner": "Local scanner",
  "sidebar.commandHint": "Ctrl+K for actions",
  "sidebar.operator": "Operator",
  "sidebar.terminal": "Terminal",
  "sidebar.terminalTitle": "Open the browser terminal (:7681)",
  "sidebar.console": "Console",
  "sidebar.consoleTitle": "Open the operator console — tools & health (:7683)",
  "sidebar.securityScanner": "security scanner",
  "sidebar.navigation": "Main navigation",

  // Topbar
  "topbar.searchLong": "Search scans, findings, actions…",
  "topbar.searchShort": "Search…",
  "topbar.openPalette": "Open command palette",
  "topbar.toggleMenu": "Toggle menu",
  "topbar.newScan": "New Scan",
  "topbar.stopAll": "Stop all",
  "topbar.scanning": "Scanning",
  "topbar.activeScan": "active scan",
  "topbar.activeScans": "active scans",
  "topbar.language": "Language",
  "topbar.theme": "Theme",
  "theme.light": "Light",
  "theme.dark": "Dark",
  "theme.system": "System",

  // Severity labels (shared across findings, badges, tables)
  "severity.critical": "Critical",
  "severity.high": "High",
  "severity.medium": "Medium",
  "severity.low": "Low",
  "severity.info": "Info",

  // Scan status labels (shared across scans, instances, pills)
  "status.running": "Running",
  "status.pending": "Pending",
  "status.paused": "Paused",
  "status.saved": "Saved",
  "status.completed": "Completed",
  "status.finished": "Completed",
  "status.stopped": "Stopped",
  "status.failed": "Failed",
  "status.unknown": "Unknown",

  // Common
  "common.loading": "Loading…",
  "common.save": "Save",
  "common.cancel": "Cancel",
  "common.open": "Open",
  "common.delete": "Delete",
  "common.somethingWrong": "Something went wrong",
  "common.findings": "findings",
  "common.tokens": "tokens",

  // States
  "states.noData": "No data",

  // Reports page
  "reports.title": "Reports",
  "reports.subtitle": "PDF reports for every completed scan. Generated on demand by the server.",
  "reports.searchPlaceholder": "Search reports by target or scan ID…",
  "reports.emptyTitle": "No reports yet",
  "reports.emptyDescription": "Run a scan and a PDF report will be available here.",
  "reports.confirmDelete": "Permanently delete this report and scan record?",

  // Overview page
  "overview.title": "Overview",
  "overview.recentScans": "Recent Scans",
  "overview.liveActivity": "Live Activity",
  "overview.systemHealth": "System Health",
  "overview.criticalFindings": "Critical Findings",
  "overview.findingMix": "Finding Mix",
  "overview.operations": "Operations",
  "overview.latestScan": "Latest scan",

  // Findings page
  "findings.title": "Findings",
  "findings.allSeverities": "All severities",

  // Exploit lookup (Exploit references / Reference commands)
  "exploit.find": "Exploit references",
  "exploit.panelTitle": "Reference commands",
  "exploit.note": "Local lookup only. Nothing runs until you copy it or approve a gated run.",
  "exploit.loading": "Looking up local databases…",
  "exploit.error": "Lookup failed",
  "exploit.outOfScope": "Target not in engagement — no candidates offered.",
  "exploit.empty": "No local references found. Nothing was run.",
  "exploit.skipped": "Sources skipped",
  "exploit.unverified": "unverified",
  "exploit.prereqs": "Prereqs",
  "exploit.copy": "Copy command",
  "exploit.copied": "Copied",
  "exploit.copyFailed": "Copy failed — select the command manually.",
  "exploit.openTerminal": "Open in terminal",
  "exploit.pasteHint": "command copied; paste in terminal",
  "exploit.runGate": "Run via capability gate",
  "exploit.runGateHint":
    "Intrusive: set XALGORIX_APPROVE_INTRUSIVE=1 and run attended.",
  "exploit.recommendation": "Recommendation",
  "exploit.recommended": "Recommended",
  "exploit.why": "Why",
  "exploit.alternatives": "Alternatives",
  "exploit.manualReview": "Manual review — no single recommendation; choose from the candidates below.",

  // Exploit payload export (Phase 0) + local blockchain execution (Phase 1)
  "exploit.payload.button": "Export PoC",
  "exploit.payload.panelTitle": "PoC export",
  "exploit.payload.note":
    "Turns this finding's stored poc_script into a ready-to-run artifact. Export only — nothing runs here.",
  "exploit.payload.loading": "Building the export…",
  "exploit.payload.error": "Export failed",
  "exploit.payload.outOfScope": "Target not in engagement — export refused.",
  "exploit.payload.runnable": "Runnable",
  "exploit.payload.notRunnable": "Needs manual review",
  "exploit.payload.filePath": "Written to",
  "exploit.payload.copy": "Copy",
  "exploit.payload.copied": "Copied",
  "exploit.payload.runLocally": "Run locally (local anvil, no broadcast)",
  "exploit.payload.runDisabledOff": "Local execution is off (Settings → Runtime).",
  "exploit.payload.runDisabledNotRunnable": "Export is not runnable — see the note above.",
  "exploit.payload.confirmTitle": "Run this PoC against a local anvil instance?",
  "exploit.payload.confirmBody":
    "This executes the exported test file against a fresh, ephemeral, local-only anvil chain (127.0.0.1, torn down afterward). It never connects to a live or test network and never broadcasts a transaction anywhere. This is a real execution, not a reference lookup.",
  "exploit.payload.confirmRun": "Run it",
  "exploit.payload.confirmCancel": "Cancel",
  "exploit.payload.running": "Running against a local anvil instance…",
  "exploit.payload.runError": "Run failed",
  "exploit.payload.runResultTitle": "Result",

  // Live/remote replay (Phase 2, web findings only)
  "exploit.payload.runLive": "Run live (replays the finding's own request)",
  "exploit.payload.runLiveDisabledOff": "Live execution is off (Settings → Runtime).",
  "exploit.payload.confirmLiveTitle": "Replay this PoC against the live target?",
  "exploit.payload.confirmLiveBody":
    "This sends one real HTTP request — the finding's own method and URL only, never free text — to the LIVE target this engagement authorized. It is held for operator approval (Approvals queue) unless already approved, and refused outright if it is classified destructive and the engagement has not recorded the client's sign-off for active testing.",
  "exploit.payload.confirmLiveRun": "Replay it",
  "exploit.payload.runningLive": "Replaying against the live target…",
  "exploit.payload.signOffRequired":
    "This PoC is classified destructive. It will not run until the engagement records that the client explicitly accepted active/destructive testing.",
  "exploit.payload.signOffButton": "Record client sign-off and retry",
  "exploit.payload.signOffSaving": "Recording sign-off…",
  "exploit.payload.signOffFailed": "Could not record sign-off",

  // Scans page
  "scans.title": "Scans",
  "scans.subtitle": "All historical and in-flight scans.",
  "scans.allStatuses": "All statuses",
  "scans.col.findings": "Findings",
  "scans.col.tokens": "Tokens",
  "scans.col.started": "Started",
  "scans.col.status": "Status",
  "scans.col.actions": "Actions",

  // New Scan page
  "newScan.back": "Back",
  "newScan.heading": "Start a new scan",
  "newScan.section.targets": "Targets",
  "newScan.label.targets": "Targets *",
  "newScan.label.displayName": "Display name (optional)",
  "newScan.section.securityContext": "Security context (optional)",
  "newScan.section.authAccess": "Authenticated access (optional)",
  "newScan.label.authSession": "Authenticated session",
  "newScan.label.secondAccount": "Second account (for IDOR/BOLA proof)",
  "newScan.subsection.credentialLogin": "Credential login",
  "newScan.hint.credentialLogin":
    "Optional. Give the scanner a username and password and it will sign in before testing. Fill both accounts to check for cross-account access (BOLA/IDOR).",
  "newScan.label.credsAccountA": "Account A",
  "newScan.label.credsAccountB": "Account B",
  "newScan.label.loginUrl": "Login URL",
  "newScan.label.loginUsername": "Username",
  "newScan.label.loginPassword": "Password",
  "newScan.section.targetAccess": "Target access",
  "newScan.section.reportBranding": "Report branding",
  "newScan.label.brandName": "Target brand name",
  "newScan.label.brandLogo": "Target brand logo",
  "newScan.section.scanMode": "Scan mode",
  "newScan.section.refinement": "Refinement",
  "newScan.label.severityFilter": "Severity filter",
  "newScan.label.customInstruction": "Custom instruction",
  "newScan.label.modelOverride": "Model override",
  "newScan.label.providerProfile": "Provider profile",
  "newScan.btn.saveForLater": "Save for later",
  "newScan.btn.startScan": "Start scan",

  // Authorization section (New Scan, quick-scan dialog, specialist launcher).
  // The server records it as the scan's engagement; see internal/web/scan_engagement.go.
  "auth.title": "Authorization",
  "auth.badge.required": "Required",
  "auth.intro":
    "Active, approval and attended modes act on the target, so no tool the scan's agent calls may reach it without a recorded authorization: not a typed capability, not a shell command, not an HTTP request, not the browser. Say who authorized this test and what that rests on. It is saved with the scan, and every call that reaches for the target, run or refused, is written to the audit log.",
  "auth.label.by": "Authorized by",
  "auth.hint.by": "The person or team who authorized testing these targets. Up to 200 characters.",
  "auth.placeholder.by": "e.g. Dana Ops, Head of Security",
  "auth.label.ref": "Authorization reference",
  "auth.hint.ref":
    "The ticket, rules-of-engagement document or written approval this rests on. Up to 1000 characters.",
  "auth.placeholder.ref": "e.g. RoE-2026-17 / CHG-4412, or a link to the written approval",
  "auth.scope.title": "What this authorizes",
  "auth.scope.exact":
    "The scope is exactly the targets entered above, nothing else, and it cannot be widened after the scan starts. Any other host, port or domain is refused.",
  "auth.scope.port":
    "A port in a target pins the scope to that port: juice-shop:3000 does not cover juice-shop:8080. Leave the port off to cover that host on every port.",
  "auth.scope.wildcard":
    "A Wildcard scan also covers the target's root domain and its subdomains.",
  "auth.scope.domain":
    "Outside Single target mode, a bare domain such as example.com also covers its subdomains.",
  "auth.scope.browser":
    "The scan's browser is held to the same scope: a page loads only from these hosts and from the page-dependency hosts listed above. Whatever it pulls from any other host (a CDN script or font, an analytics tag, a third-party sign-in page) is refused. List such a host as a page dependency to let pages load from it without making it a target. Add a host as a target only if you are authorized to test it: a target can be attacked, not just loaded.",
  "auth.label.pageHosts": "Page-dependency hosts",
  "auth.optional": "Optional",
  "auth.placeholder.pageHosts": "cdn.example.net\nlogin.example.org:8443",
  "auth.hint.pageHosts":
    "Hosts that are not targets but that a target's pages need: the CDN a page loads its scripts or fonts from, a third-party sign-in page. One exact host name per line, at most 20. A bare name allows ports 80 and 443; name:port allows that port only. No wildcards, subdomains, addresses or URLs.",
  "auth.pageHosts.allows":
    "What listing a host allows: the scan's browser may connect to it when a page asks for it, and nothing limits what that page sends there. A script in a page can send any request to a listed host, and over HTTPS the scan sees the host name and nothing of the request. So can a script of the scan's own: the agent can run script in a target's page once you have approved it, and that approval request names the listed hosts. If a target's login page hands over to a listed host, the scan's sign-in types the login credentials you gave it into that host's page.",
  "auth.pageHosts.denies":
    "What it does not allow: a listed host is not a target. No tool may be aimed at it: not a typed capability, not a shell command, not an HTTP request, not a browser navigation. Browser tools do not act on its pages either (click, type, run script, read the page). A host on the scanner's own machine stays refused, and a host cannot be both a target and a page dependency.",
  "auth.pageHosts.counter": "{used}/{max} hosts",
  "auth.pageHosts.covers": "Browser may also load from",
  "auth.pageHosts.webPorts": "ports 80 and 443",
  "auth.pageHosts.notTargets": "(not targets)",
  "auth.scope.covers": "Covers",
  "auth.scope.portOnly": "port {port} only",
  "auth.scope.more": "+{n} more",
  "auth.passive":
    "Passive scans need no authorization. In passive mode only local file work and lookups of public sources (certificate transparency, web archives, passive DNS, search engines) run; every other shell command and HTTP request, all Python code and the browser are refused.",
  "auth.floor":
    "Testing phases is set to Passive only, so this scan stays passive whatever the execution mode says. No authorization is needed and none is sent.",
  "auth.saved":
    "Save for later keeps no authorization. A saved scan that is started later runs without one, so in active, approval and attended modes none of its tools can reach the target. Start the scan from here with the authorization instead.",
  "auth.counter": "{used}/{max}",

  // Execution-mode honesty (what is enforced and what is not)
  "modes.passive":
    "Passive is a hard floor, enforced on every scan with or without a discipline. Only local file work, notes, web search and lookups of a fixed list of public sources (certificate transparency, web archives, passive DNS, search engines) run. Every other shell command and HTTP request, all Python code, the browser, the automatic re-test of a finding and typed capabilities that touch the target are refused and written to the audit log. No authorization is needed. The same floor holds while Recon phase is set to Passive only with testing left active: for the whole run of a discovery-only or recon-and-report scan, and in a full scan until its passive reconnaissance step is complete.",
  "scanDetail.stop.authorizationRequired.title": "Stopped: this scan needs an authorization",
  "scanDetail.stop.authorizationRequired.body":
    "The scan ran specialist disciplines in a mode that is not passive, and no recorded authorization covered its target, so every call that would reach the target was refused and the engine ended the scan. The target was not tested: an empty result here is not a clean result. To test it, start the scan from New Scan with the execution mode set to active, approval or attended and the Authorization card filled in. Start, schedules and saved scans relaunch it without an authorization, so it would end the same way. A passive scan needs no authorization.",
  "recon.passiveNote":
    "Passive only is a floor while the scan does its passive reconnaissance: only local file work, web search and lookups of a fixed list of public sources run, and every other shell command and HTTP request, all Python code and the browser are refused. That is the whole run of a discovery-only or recon-and-report scan. A full scan moves on to active testing once that first step is complete.",
  "modes.gated":
    "Active, approval and attended are enforced on the tools a specialist scan's agent uses to reach the target: typed capabilities, shell commands, HTTP requests and the browser. Each needs a recorded authorization with the target in scope. What changes the target also waits for your approval, whichever of them sends it: a typed capability that changes the target, an HTTP request that is more than a plain read (POST, PUT or PATCH, a request with a body, a URL that names a destructive action such as delete or reset), a click, typed input, submitted form or script in the browser, and a shell command or Python code that reaches the target with anything but a tool known to only read. For a request, a browser action or a shell command, one approval covers one tool with one method and one destination for that scan, and a denial stands for the rest of it. What is intrusive (a typed exploitation capability, a DELETE or method-override request, an exploitation tool or a radio tool in the shell) also needs attended mode with you present, and never runs in a scan started with an API token. Plain reads and local work are not held. Where an administrator withholds the shell from specialist scans (XALGORIX_SPECIALIST_HIDE_SHELL), a discipline with typed capabilities gets no shell at all, whatever the authorization.",
  "modes.limits":
    "Limits: the shell and request checks read the text of the command or URL. They are not a sandbox, so in an authorized scan a script file, or a program the check does not recognize, can still reach a host outside the scope. The approval hold reads the call too, not what the target does with it: the method, body and URL of a request, the browser command, the program and its flags. So a GET that changes state under a harmless-looking URL, a request a page sends by itself once it has loaded, and a script file or unrecognized program that names no host are not held for approval. Every scan started from the dashboard or the API is assigned disciplines by the server, whether or not you chose any, so it is held to the authorization checks. A scan started from the terminal (the command line or the terminal UI) has no discipline and is outside them.",
  "modes.default":
    "Profile default sends no authorization, so a specialist scan's tools cannot reach the target: typed capabilities, shell commands, HTTP requests and the browser are refused, while passive lookups, notes and local file work still run. Choose active, approval or attended to authorize the scan.",
  "modes.default.noauth":
    "Profile default sends no authorization, so a specialist scan's tools cannot reach the target when it runs: typed capabilities, shell commands, HTTP requests and the browser are refused.",
  "modes.badge.passive": "Hard floor: nothing that touches the target runs",
  "modes.badge.other":
    "Typed capabilities, shell commands, HTTP requests and the browser need a recorded authorization with the target in scope; whichever of them changes the target also waits for your approval",
  "modes.option.passive": "hard floor",
  "modes.option.other": "authorization and scope required",

  // Approvals panel (pending operator approvals for held capabilities)
  "approvals.title": "Waiting for your approval",
  "approvals.count.one": "1 action is on hold",
  "approvals.count.many": "{n} actions are on hold",
  "approvals.hint":
    "A scan asked to do something that can change the target. It stays on hold until you decide. An approval covers exactly what its row says, for this scan only: one capability on one target, or one tool with one method and one destination for an HTTP request, a browser action or a shell command. The scan's agent then has to repeat the call for it to run.",
  "approvals.ended":
    "This scan has ended, so nothing is waiting on this request any more. Deny it to clear it from the list.",
  "approvals.show": "Show",
  "approvals.hide": "Hide",
  "approvals.approve": "Approve",
  "approvals.deny": "Deny",
  "approvals.field.target": "Target",
  "approvals.field.why": "Why it is held",
  "approvals.field.scan": "Scan",
  "approvals.field.capability": "Capability",
  "approvals.field.tool": "Tool",
  "approvals.field.method": "Method",
  "approvals.field.action": "Action",
  "approvals.field.program": "Program",
  "approvals.field.destination": "Destination",
  "approvals.field.call": "Call",
  "approvals.field.covers": "Approval covers",
  "approvals.kind.request": "HTTP request",
  "approvals.kind.browser": "Browser action",
  "approvals.kind.shell": "Shell command",
  "approvals.kind.capability": "Capability",
  "approvals.dest.openPage": "the page the scan's browser has open",
  "approvals.dest.none": "none named in the call",
  "approvals.covers.action": "only URLs that name the action \"{action}\"",
  "approvals.intrusive":
    "Intrusive: it runs only in an attended scan started from this dashboard, with you present.",
  "approvals.waiting": "waiting {age}",
  "approvals.confirm.approve.title": "Approve {tool}?",
  "approvals.confirm.approve.body":
    "{tool} ({effect}) may act on {target}.\nThis covers exactly this capability on exactly this target for this scan. The scan's agent still has to repeat the call for it to run. A decision cannot be changed afterwards.",
  "approvals.confirm.deny.title": "Deny {tool}?",
  "approvals.confirm.deny.body":
    "{tool} stays refused on {target} for this scan.\nA decision cannot be changed afterwards. If the agent asks again, a new request will appear here.",
  "approvals.confirm.approve.held":
    "{title} ({effect}) may run.\nThis covers this call and every later call of this scan with the same tool, method and destination ({covers}), whatever its path, body or arguments. Nothing else is released. The scan's agent still has to repeat the call for it to run. A decision cannot be changed afterwards.",
  "approvals.confirm.approve.held.intrusive":
    "{title} ({effect}) may run. It is intrusive: it can remove data on the target or take it over.\nThis covers this call and every later call of this scan with the same tool, method and destination ({covers}), whatever its path, body or arguments. Nothing else is released. The scan's agent still has to repeat the call for it to run. A decision cannot be changed afterwards.",
  "approvals.confirm.deny.held":
    "{title} stays refused for the rest of this scan.\nThe denial covers every call with the same tool, method and destination ({covers}). The agent is told not to repeat it and it will not be asked for again. A decision cannot be changed afterwards.",
  "approvals.toast.approved": "Approved. The scan can repeat the call now.",
  "approvals.toast.denied": "Denied. If the agent asks again, a new request will appear here.",
  "approvals.toast.denied.held": "Denied. The call stays refused for the rest of this scan.",

  // Schedules page
  "schedules.authorization.note":
    "A schedule cannot hold an authorization yet, so each scheduled run starts without one. In active, approval and attended modes a specialist scan's tools then cannot reach the target: typed capabilities, shell commands, HTTP requests and the browser are refused. Passive work still runs from a schedule. To run active testing, start the scan from New Scan with the authorization filled in.",
  "schedules.title": "Schedules",
  "schedules.subtitle": "Manage automated recurring scans running on configured intervals.",
  "schedules.new": "New schedule",
  "schedules.create": "Create schedule",
  "schedules.emptyTitle": "No scheduled scans",
  "schedules.emptyDescription": "Automate recurring testing across your target landscape.",
  "schedules.never": "Never",
  "schedules.label.name": "Schedule Name *",
  "schedules.label.interval": "Frequency Interval *",
  "schedules.label.runAt": "Run at",
  "schedules.label.timezone": "Timezone",
  "schedules.label.targets": "Targets *",
  "schedules.label.scanMode": "Scan Mode",
  "schedules.label.providerProfile": "Provider profile",
  "schedules.label.reconAccess": "Recon Access",
  "schedules.label.testingAccess": "Testing Access",
  "schedules.label.modelOverride": "Model override",
  "schedules.label.severityFilter": "Severity filter",
  "schedules.label.companyName": "Branding Company Name",
  "schedules.label.brandLogo": "Target Brand Logo",
  "schedules.saving": "Saving…",
  "schedules.saveSchedule": "Save schedule",
  "schedules.runNow": "Run now",
  "schedules.editSettings": "Edit settings",
  "schedules.deleteSchedule": "Delete schedule",

  // Instances page
  "instances.title": "Instances",
  "instances.subtitle": "Active scan instances and global host pressure. Completed scans are historical records.",
  "instances.allStatuses": "All statuses",
  "instances.allModes": "All modes",
  "instances.emptyTitle": "No instances match",
  "instances.emptyDescription": "Adjust the search or filters to see more.",
  "instances.loadError": "Could not load instances",

  // Integrations page
  "integrations.title": "Integrations",
  "integrations.category.AI": "AI",
  "integrations.category.Email": "Email",
  "integrations.category.Notifications": "Notifications",
  "integrations.category.Engagement": "Engagement",
  "integrations.connected": "Connected",
  "integrations.notConnected": "Not connected",

  // Live page
  "live.title": "Live Feed",

  // Email triage page
  "email.title": "Email Triage",
  "email.subtitle": "Live AgentMail events and ingestion status.",
  "email.pod": "AgentMail pod",
  "email.apiKey": "API key",
  "email.status": "Status",
  "email.notConfigured": "not configured",
  "email.set": "set",
  "email.missing": "missing",
  "email.listening": "listening",
  "email.setupRequired": "setup required",

  // Scan detail page
  "scanDetail.phaseProgress": "Phase progress",
  "scanDetail.riskOverview": "Risk overview",
  "scanDetail.wildcardCoverage": "Wildcard coverage",
  "scanDetail.tab.tokens": "Token usage",
  // Token usage tab
  "scanDetail.token.total": "Total token usage",
  "scanDetail.token.requests": "LLM requests",
  "scanDetail.token.agents": "Token usage by agent",
  "scanDetail.token.context": "Context growth",
  "scanDetail.token.contextHint": "Prompt tokens per LLM request over the scan. A steadily rising line is accumulated conversation history being resent on every iteration.",
  "scanDetail.token.sources": "Active context composition",
  "scanDetail.token.sourcesHint": "Approximate composition of each agent's most recent outbound request.",
  "scanDetail.token.recovery": "Recovery loops",
  "scanDetail.token.loading": "Loading token usage…",
  "scanDetail.token.unavailable": "Token usage data is not available for this scan.",
  "scanDetail.tab.findings": "Findings",
  "scanDetail.tab.events": "Events",
  "scanDetail.tab.subdomains": "Subdomains",
  "scanDetail.tab.config": "Config",
  "scanDetail.guideScan": "Guide this scan",

  // Settings page
  "settings.title": "Settings",
  "settings.tab.llm": "LLM",
  "settings.tab.engagement": "Engagement",
  "settings.tab.notifications": "Notifications",
  "settings.tab.email": "Email",
  "settings.tab.environment": "Environment",
  "settings.backup.title": "Backup & migration",
  "settings.backup.desc":
    "Export the full configuration (environment variables, LLM profiles, provider keys) to a file, or import a previous backup into this install. Import merges — values not in the file are left untouched.",
  "settings.backup.export": "Export configuration",
  "settings.backup.import": "Import configuration",
  "settings.backup.confirm": "Import this backup into this scanner?",
  "settings.tab.account": "Account",
  "settings.card.llmProvider": "LLM provider",
  "settings.card.rateLimits": "Rate limits",
  "settings.card.discord": "Discord notifications",
  "settings.card.telegram": "Telegram notifications",
  "settings.card.agentMail": "AgentMail",
  "settings.card.account": "Account",
  "settings.account.desc": "Session and access.",
  "settings.savedIndicator": "Saved",
  "settings.searchVariables": "Search variables...",
};

const zhCN: Dict = {
  // Sidebar navigation
  "nav.overview": "概览",
  "nav.newScan": "新建扫描",
  "nav.scans": "扫描任务",
  "nav.schedules": "计划任务",
  "nav.instances": "实例",
  "nav.findings": "漏洞发现",
  "nav.live": "实时动态",
  "nav.email": "邮件分诊",
  "nav.reports": "报告",
  "nav.assistant": "AI 助手",
  "nav.engagements": "评估项目",
  "nav.specialists": "专家",
  "nav.tools": "工具浏览器",
  "nav.evidence": "证据",
  "nav.liveOps": "实时操作",
  "nav.soon": "即将推出",
  "nav.section.assess": "评估",
  "nav.section.operate": "运行",
  "nav.section.manage": "管理",
  "nav.section.system": "系统",
  "nav.integrations": "集成",
  "nav.settings": "设置",
  "sidebar.localScanner": "本地扫描器",
  "sidebar.commandHint": "按 Ctrl+K 打开操作面板",
  "sidebar.operator": "操作台",
  "sidebar.terminal": "终端",
  "sidebar.terminalTitle": "打开浏览器终端 (:7681)",
  "sidebar.console": "控制台",
  "sidebar.consoleTitle": "打开操作控制台 — 工具与健康 (:7683)",
  "sidebar.securityScanner": "安全扫描器",
  "sidebar.navigation": "主导航",

  // Topbar
  "topbar.searchLong": "搜索扫描、漏洞、操作…",
  "topbar.searchShort": "搜索…",
  "topbar.openPalette": "打开命令面板",
  "topbar.toggleMenu": "切换菜单",
  "topbar.newScan": "新建扫描",
  "topbar.stopAll": "全部停止",
  "topbar.scanning": "正在扫描",
  "topbar.activeScan": "个进行中的扫描",
  "topbar.activeScans": "个进行中的扫描",
  "topbar.language": "语言",
  "topbar.theme": "主题",
  "theme.light": "浅色",
  "theme.dark": "深色",
  "theme.system": "跟随系统",

  // Severity labels
  "severity.critical": "严重",
  "severity.high": "高危",
  "severity.medium": "中危",
  "severity.low": "低危",
  "severity.info": "信息",

  // Scan status labels
  "status.running": "运行中",
  "status.pending": "等待中",
  "status.paused": "已暂停",
  "status.saved": "已保存",
  "status.completed": "已完成",
  "status.finished": "已完成",
  "status.stopped": "已停止",
  "status.failed": "已失败",
  "status.unknown": "未知",

  // Common
  "common.loading": "加载中…",
  "common.save": "保存",
  "common.cancel": "取消",
  "common.open": "打开",
  "common.delete": "删除",
  "common.somethingWrong": "出错了",
  "common.findings": "个漏洞",
  "common.tokens": "个令牌",

  // States
  "states.noData": "暂无数据",

  // Reports page
  "reports.title": "报告",
  "reports.subtitle": "为每个已完成的扫描生成 PDF 报告，由服务器按需生成。",
  "reports.searchPlaceholder": "按目标或扫描 ID 搜索报告…",
  "reports.emptyTitle": "暂无报告",
  "reports.emptyDescription": "运行一次扫描后，PDF 报告将显示在此处。",
  "reports.confirmDelete": "确定要永久删除此报告和扫描记录吗？",

  // Overview page
  "overview.title": "概览",
  "overview.recentScans": "最近扫描",
  "overview.liveActivity": "实时活动",
  "overview.systemHealth": "系统健康",
  "overview.criticalFindings": "严重漏洞",
  "overview.findingMix": "漏洞分布",
  "overview.operations": "运行统计",
  "overview.latestScan": "最近一次扫描",

  // Findings page
  "findings.title": "漏洞发现",
  "findings.allSeverities": "全部严重级别",

  // Exploit lookup (Exploit references / Reference commands)
  "exploit.find": "漏洞利用参考",
  "exploit.panelTitle": "参考命令",
  "exploit.note": "仅本地查询。在您复制命令或批准受控运行之前，不会运行任何内容。",
  "exploit.loading": "正在查询本地数据库……",
  "exploit.error": "查询失败",
  "exploit.outOfScope": "目标不在授权范围内——不提供候选。",
  "exploit.empty": "未找到本地参考。未运行任何内容。",
  "exploit.skipped": "已跳过的来源",
  "exploit.unverified": "未验证",
  "exploit.prereqs": "前置条件",
  "exploit.copy": "复制命令",
  "exploit.copied": "已复制",
  "exploit.copyFailed": "复制失败——请手动选择命令。",
  "exploit.openTerminal": "在终端中打开",
  "exploit.pasteHint": "命令已复制；请在终端中粘贴",
  "exploit.runGate": "通过能力门限运行",
  "exploit.runGateHint": "具有侵入性：请设置 XALGORIX_APPROVE_INTRUSIVE=1 并在有人值守下运行。",
  "exploit.recommendation": "推荐",
  "exploit.recommended": "推荐",
  "exploit.why": "原因",
  "exploit.alternatives": "备选",
  "exploit.manualReview": "人工审查——没有单一推荐；请从下方候选中选择。",

  // Scans page
  "scans.title": "扫描任务",
  "scans.subtitle": "所有历史扫描与进行中的扫描。",
  "scans.allStatuses": "全部状态",
  "scans.col.findings": "漏洞数",
  "scans.col.tokens": "令牌数",
  "scans.col.started": "开始时间",
  "scans.col.status": "状态",
  "scans.col.actions": "操作",

  // New Scan page
  "newScan.back": "返回",
  "newScan.heading": "开始新扫描",
  "newScan.section.targets": "目标",
  "newScan.label.targets": "目标 *",
  "newScan.label.displayName": "显示名称（可选）",
  "newScan.section.securityContext": "安全上下文（可选）",
  "newScan.section.authAccess": "已认证访问（可选）",
  "newScan.label.authSession": "已认证会话",
  "newScan.label.secondAccount": "第二个账户（用于 IDOR/BOLA 验证）",
  "newScan.section.targetAccess": "目标访问",
  "newScan.section.reportBranding": "报告品牌",
  "newScan.label.brandName": "目标品牌名称",
  "newScan.label.brandLogo": "目标品牌 Logo",
  "newScan.section.scanMode": "扫描模式",
  "newScan.section.refinement": "细化设置",
  "newScan.label.severityFilter": "严重级别筛选",
  "newScan.label.customInstruction": "自定义指令",
  "newScan.label.modelOverride": "模型覆盖",
  "newScan.label.providerProfile": "提供商配置",
  "newScan.btn.saveForLater": "稍后保存",
  "newScan.btn.startScan": "开始扫描",

  // Schedules page
  "schedules.title": "计划任务",
  "schedules.subtitle": "管理按配置的时间间隔运行的自动化周期性扫描。",
  "schedules.new": "新建计划",
  "schedules.create": "创建计划",
  "schedules.emptyTitle": "暂无计划扫描",
  "schedules.emptyDescription": "为你的目标范围设置自动化周期性测试。",
  "schedules.never": "从未",
  "schedules.label.name": "计划名称 *",
  "schedules.label.interval": "频率间隔 *",
  "schedules.label.runAt": "运行时间",
  "schedules.label.timezone": "时区",
  "schedules.label.targets": "目标 *",
  "schedules.label.scanMode": "扫描模式",
  "schedules.label.providerProfile": "提供商配置",
  "schedules.label.reconAccess": "侦察访问",
  "schedules.label.testingAccess": "测试访问",
  "schedules.label.modelOverride": "模型覆盖",
  "schedules.label.severityFilter": "严重级别筛选",
  "schedules.label.companyName": "品牌公司名称",
  "schedules.label.brandLogo": "目标品牌 Logo",
  "schedules.saving": "保存中…",
  "schedules.saveSchedule": "保存计划",
  "schedules.runNow": "立即运行",
  "schedules.editSettings": "编辑设置",
  "schedules.deleteSchedule": "删除计划",

  // Instances page
  "instances.title": "实例",
  "instances.subtitle": "活动扫描实例与全局主机负载。已完成的扫描为历史记录。",
  "instances.allStatuses": "全部状态",
  "instances.allModes": "全部模式",
  "instances.emptyTitle": "没有匹配的实例",
  "instances.emptyDescription": "请调整搜索或筛选条件以查看更多。",
  "instances.loadError": "无法加载实例",

  // Integrations page
  "integrations.title": "集成",
  "integrations.category.AI": "AI",
  "integrations.category.Email": "邮件",
  "integrations.category.Notifications": "通知",
  "integrations.category.Engagement": "测试参数",
  "integrations.connected": "已连接",
  "integrations.notConnected": "未连接",

  // Live page
  "live.title": "实时动态",

  // Email triage page
  "email.title": "邮件分诊",
  "email.subtitle": "实时 AgentMail 事件与接收状态。",
  "email.pod": "AgentMail Pod",
  "email.apiKey": "API 密钥",
  "email.status": "状态",
  "email.notConfigured": "未配置",
  "email.set": "已设置",
  "email.missing": "缺失",
  "email.listening": "监听中",
  "email.setupRequired": "需要配置",

  // Scan detail page
  "scanDetail.phaseProgress": "阶段进度",
  "scanDetail.riskOverview": "风险概览",
  "scanDetail.wildcardCoverage": "通配符覆盖",
  "scanDetail.tab.tokens": "Token 用量",
  // Token usage tab
  "scanDetail.token.total": "Token 总用量",
  "scanDetail.token.requests": "LLM 请求数",
  "scanDetail.token.agents": "按 Agent 统计",
  "scanDetail.token.context": "上下文增长",
  "scanDetail.token.contextHint": "每次 LLM 请求的 prompt token 数。曲线持续上升说明每次迭代都在重发不断增长的会话历史。",
  "scanDetail.token.sources": "活跃上下文构成",
  "scanDetail.token.sourcesHint": "每个 Agent 最近一次出站请求的近似构成。",
  "scanDetail.token.recovery": "恢复循环",
  "scanDetail.token.loading": "正在加载 Token 用量…",
  "scanDetail.token.unavailable": "该扫描没有可用的 Token 用量数据。",
  "scanDetail.tab.findings": "漏洞发现",
  "scanDetail.tab.events": "事件",
  "scanDetail.tab.subdomains": "子域名",
  "scanDetail.tab.config": "配置",
  "scanDetail.guideScan": "引导此扫描",

  // Settings page
  "settings.title": "设置",
  "settings.tab.llm": "大模型",
  "settings.tab.engagement": "测试参数",
  "settings.tab.notifications": "通知",
  "settings.tab.email": "邮件",
  "settings.tab.environment": "环境变量",
  "settings.backup.title": "备份与迁移",
  "settings.backup.desc":
    "将完整配置（环境变量、LLM 配置文件、提供商密钥）导出为文件，或将之前的备份导入本实例。导入采用合并方式——文件中不存在的配置保持不变。",
  "settings.backup.export": "导出配置",
  "settings.backup.import": "导入配置",
  "settings.backup.confirm": "将此备份导入到当前扫描器？",
  "settings.tab.account": "账户",
  "settings.card.llmProvider": "大模型提供商",
  "settings.card.rateLimits": "速率限制",
  "settings.card.discord": "Discord 通知",
  "settings.card.telegram": "Telegram 通知",
  "settings.card.agentMail": "AgentMail",
  "settings.card.account": "账户",
  "settings.account.desc": "会话与访问权限。",
  "settings.savedIndicator": "已保存",
  "settings.searchVariables": "搜索变量…",
};

export const translations: Record<LanguageCode, Dict> = {
  en,
  "zh-CN": zhCN,
};
