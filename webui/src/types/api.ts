// Types mirror Go structs in internal/web/server.go.
// These are inferred from the actual backend, not invented.

import type { ScanAuthorization } from "@/lib/authorization";

export interface VulnSummary {
  id: string;
  source_scan_id?: string;
  title: string;
  severity: string;
  target?: string;
  endpoint: string;
  cvss: number;
  cvss_vector?: string;
  description?: string;
  impact?: string;
  method?: string;
  cve?: string;
  cwe_id?: string;
  owasp?: string;
  technical_analysis?: string;
  poc_description?: string;
  poc_script?: string;
  remediation?: string;
  fix?: string;
  exploitation_proof?: string;
  verification_method?: string;
  verified?: boolean;
  // Machine-readable labels. Always carries a verification tag:
  // "verified" (independently reproduced) or "needs-manual-verification"
  // (preserved but not confirmed — a human must review it).
  tags?: string[];
}

export interface WSEvent {
  type: string;
  content?: string;
  tool_name?: string;
  tool_args?: Record<string, string>;
  output?: string;
  error?: string;
  agent_id?: string;
  instance_id?: string;
  timestamp?: string;
  vulns?: VulnSummary[];
  target_index?: number;
  total_targets?: number;
  target?: string;
  total_tokens?: number;
  sub_target_index?: number;
  sub_target_total?: number;
  parent_target?: string;
  current_phase?: number;
}

export interface AssessmentOutcome {
  completion?: "full" | "partial";
  plan_present?: boolean;
  plan_tasks_total?: number;
  plan_tasks_completed?: number;
  plan_tasks_skipped?: number;
  plan_tasks_unfinished?: number;
}

export interface ScanInstance extends AssessmentOutcome {
  id: string;
  name?: string;
  targets: string;
  parent_target?: string;
  status: string;
  started_at: string;
  finished_at?: string;
  stop_reason?: string;
  iterations: number;
  tool_calls: number;
  vuln_count: number;
  total_tokens: number;
  scan_mode: string;
  instruction?: string;
  severity_filter?: string[];
  phases?: number[];
  // light_pass: this scan ran (or was asked to run) only its discipline(s)'
  // entry/recon + final-report phases. The UI offers a "go deeper" follow-up
  // scan once a light-pass scan reaches a terminal status.
  light_pass?: boolean;
  recon_mode?: "active" | "passive";
  scan_intensity?: "active" | "passive";
  specialists?: string[];
  specialist_mode?: string;
  wireless_interface?: string;
  // Server-computed: true when the Wi-Fi/Bluetooth discipline was selected (or a
  // radio adapter attached), so the UI renders the W1-W7 phase strip even with
  // no adapter. Authoritative over wireless_interface for isWirelessScan().
  wireless_methodology?: boolean;
  // HCI adapter a Bluetooth/BLE (D) scan ran against, and the server-computed
  // flag marking the scan as running D's Bluetooth methodology (B1-B7).
  bluetooth_adapter?: string;
  bluetooth_methodology?: boolean;
  company_name?: string;
  logo_path?: string;
  vulns?: VulnSummary[];
  current_phase?: number;
  phase_status?: Record<string, string>;
  phases_worked?: number[];
  sub_scans?: SubScanSummary[];
  sub_scan_total?: number;
  sub_scan_completed?: number;
  sub_scan_running?: number;
  sub_scan_remaining?: number;
  discovery?: SubScanSummary;
  sub_scan_skipped?: number;
}

export interface SubScanSummary extends AssessmentOutcome {
  id: string;
  target: string;
  started_at?: string;
  finished_at?: string;
  status: string;
  vuln_count: number;
  total_tokens: number;
  stop_reason?: string;
}

// MethodologyPhase is one phase of a scan's resolved methodology, served when
// the scan selected a single non-web specialist discipline (e.g. Wi-Fi).
export interface MethodologyPhase {
  id: number;
  name: string;
  description?: string;
}

export interface ScanRecord extends AssessmentOutcome {
  id: string;
  instance_id?: string;
  name?: string;
  target: string;
  parent_target?: string;
  started_at: string;
  finished_at?: string;
  status: string;
  stop_reason?: string;
  scan_mode?: string;
  instruction?: string;
  severity_filter?: string[];
  discord_webhook?: string;
  discord_webhook_configured?: boolean;
  telegram_configured?: boolean;
  recon_mode?: "active" | "passive";
  scan_intensity?: "active" | "passive";
  // A–R specialist selection recorded on the scan request, surfaced in the
  // Config tab. specialists[] empty = auto-classify; specialist_mode "" = each
  // profile's own default execution mode.
  specialists?: string[];
  specialist_mode?: string;
  // wireless_interface names the radio adapter a Wi-Fi/Bluetooth (discipline C)
  // scan ran against. Its presence marks the scan as wireless so the phase
  // surfaces render the W1-W7 wireless methodology.
  wireless_interface?: string;
  // Server-computed: true when the Wi-Fi/Bluetooth discipline was selected (or a
  // radio adapter attached), so the W1-W7 methodology renders even with no
  // adapter. Authoritative over wireless_interface for isWirelessScan().
  wireless_methodology?: boolean;
  // HCI adapter a Bluetooth/BLE (D) scan ran against + server-computed
  // Bluetooth-methodology flag (D's B1-B7 phase set).
  bluetooth_adapter?: string;
  bluetooth_methodology?: boolean;
  events: WSEvent[];
  // GET /api/scans/{id} returns only the most recent events inline. When the
  // scan's log is longer, events_truncated is true and events_total is the
  // full count; older events are paged via GET /api/scans/{id}/events.
  events_total?: number;
  events_truncated?: boolean;
  vulns: VulnSummary[];
  total_tokens: number;
  iterations: number;
  tool_calls: number;
  company_name?: string;
  logo_path?: string;
  phases?: number[];
  // light_pass: this scan ran (or was asked to run) only its discipline(s)'
  // entry/recon + final-report phases, not the full methodology.
  light_pass?: boolean;
  current_phase?: number;
  // phase_status is the authoritative per-phase disposition derived by the
  // backend from engine evidence (plan tasks, hypothesis ledger, recon
  // dimensions, terminal lifecycle): "completed" | "active" | "pending" |
  // "blocked" | "not_applicable" | "not_selected", keyed by phase id.
  phase_status?: Record<string, string>;
  // phases_worked lists phases the engine observed concrete work for.
  phases_worked?: number[];
  // methodology_phases is the ordered phase set for a single non-web specialist
  // discipline (e.g. Wi-Fi); present only then. The UI renders it instead of
  // the built-in 22-phase web list, so a wireless scan shows wireless phases.
  methodology_phases?: MethodologyPhase[];
  sub_scans?: SubScanSummary[];
  sub_scan_total?: number;
  sub_scan_completed?: number;
  sub_scan_running?: number;
  sub_scan_remaining?: number;
  discovery?: SubScanSummary;
  sub_scan_skipped?: number;
}

/** One page of a scan's event log, from GET /api/scans/{id}/events. */
export interface ScanEventsPage {
  events: WSEvent[];
  total: number;
  offset: number;
  limit: number;
}

export interface ScanListItem {
  id: string;
  target: string;
  started_at: string;
  status: string;
  scan_mode?: string;
  vuln_count: number;
  total_tokens: number;
  sub_scan_total?: number;
  sub_scan_completed?: number;
  sub_scan_running?: number;
  sub_scan_remaining?: number;
  /** A–R discipline ids this engagement ran (present when specialists were selected). */
  specialists?: string[];
  /** Server-computed: true for a Wi-Fi/Bluetooth-discipline scan (W1-W7 methodology), set even with no radio adapter. */
  wireless_methodology?: boolean;
}

/** Generic server-side pagination envelope: { items, total, page, size }. */
export interface Paginated<T> {
  items: T[];
  total: number;
  page: number;
  size: number;
}

/** Query params accepted by the paginated list endpoints. */
export interface ListParams {
  page: number;
  size: number;
  q?: string;
  status?: string;
  mode?: string;
}

export interface InstancesResponse {
  instances: ScanInstance[];
  // Present when the request used server-side pagination/filtering.
  total?: number;
  page?: number;
  size?: number;
  /** Distinct scan modes across all instances, for the filter dropdown. */
  modes?: string[];
  resources: {
    cpu_cores: number;
    cpu_load_1m: number;
    ram_total_mb: number;
    ram_available_mb: number;
    disk_free_mb: number;
    process_rss_mb?: number;
    go_heap_alloc_mb?: number;
    go_heap_sys_mb?: number;
    goroutines?: number;
    level: string;
    reason: string;
    max_instances: number;
    manual_max_instances: number;
    effective_max_instances: number;
    running_instances?: number;
    unreflected_admissions?: number;
    available_instance_slots?: number;
    active_tool_leases?: number;
    active_heavy_tool_leases?: number;
    heavy_tool_slots?: number;
    light_tool_slots?: number;
    tool_mem_limit_mb?: number;
    scan_memory_budget_mb?: number;
    heavy_tool_cpu_load?: number;
    go_memory_limit_mb?: number;
  };
}

export interface StatusResponse {
  running: boolean;
  scan_id: string;
  instance_id: string;
  current_phase: number;
  vulns: number;
  running_instances: number;
}

export interface VersionInfo {
  version: string;
  ai?: {
    configured: boolean;
    provider: string;
    model?: string;
    gateway?: string;
  };
  /**
   * Whether the exploit-reference lookup feature ("Find Exploits" panel on
   * findings) is enabled. Off by default; operators opt in via Settings. The UI
   * hides the per-finding button when this is falsy. Mirrors Go's
   * exploitLookupEnabled() in internal/web/exploit_candidates.go.
   */
  exploitLookup?: boolean;
  /**
   * Whether the "Export PoC" payload-export action (Phase 0) is enabled. Off
   * by default; also false whenever the exploit kill switch is on. Mirrors
   * Go's exploitPayloadsEnabled() in internal/web/exploit_payload.go.
   */
  exploitPayloads?: boolean;
  /**
   * Whether the "Run locally" local-blockchain-execution action (Phase 1) is
   * enabled. Off by default; also false whenever the exploit kill switch is
   * on. Mirrors Go's exploitExecuteEnabled() in internal/web/exploit_execute.go.
   */
  exploitExecute?: boolean;
  /**
   * Whether the "Run live" live/remote-replay action (Phase 2 — any finding
   * with a routable host: web, network, api, cloud, ... — never blockchain
   * or wifi/bluetooth) is enabled. Off by default; a SEPARATE switch from
   * exploitExecute above, and also false whenever the exploit kill switch
   * is on. A true
   * value only means the UI may show the action — the server still gates
   * every call on the finding's own engagement scope, approval queue, and
   * (for a destructive PoC) the engagement's recorded client sign-off.
   * Mirrors Go's exploitExecuteLiveEnabled() in internal/web/exploit_execute.go.
   */
  exploitExecuteLive?: boolean;
}

/** One supported tool with its container availability (GET /api/tools). */
export interface ToolInfo {
  name: string;
  installed: boolean;
  executable?: string; // the binary the label resolved to
  path?: string;
  reason?: string; // why it is missing; absent when installed
  disciplines: string[]; // specialist ids (A–S) that list this tool
}

/** The supported toolbox envelope from GET /api/tools. */
export interface ToolsCatalog {
  generated_at: string;
  total: number;
  installed: number;
  missing: number;
  tools: ToolInfo[];
}

export interface AuthStatus {
  auth_enabled: boolean;
  authenticated: boolean;
}

// LoginConfig is an operator-supplied credential login for the target. The
// engine drives its embedded browser to login_url, fills username/password, and
// captures the resulting session cookie as the role's auth. The optional
// selectors override the conventional field heuristics for pages they miss.
export interface LoginConfig {
  login_url: string;
  username: string;
  password: string;
  username_selector?: string;
  password_selector?: string;
  submit_selector?: string;
}

export interface ScanRequest {
  targets: string[];
  instruction?: string;
  scan_mode?: string;
  model?: string;
  api_key?: string;
  api_base?: string;
  discord_webhook?: string;
  severity_filter?: string[];
  name?: string;
  save_only?: boolean;
  phases?: number[];
  // light_pass requests a light first pass: when phases is left unset, the
  // server substitutes each selected discipline's entry/recon + final-report
  // phases instead of its full methodology.
  light_pass?: boolean;
  recon_mode?: "active" | "passive";
  scan_intensity?: "active" | "passive";
  company_name?: string;
  logo_path?: string;
  // Server-side path to an uploaded context artifact (OpenAPI/Swagger, HAR, or
  // Postman collection). The engine parses it into a seeded attack surface and
  // harvests any captured auth. Set via POST /api/upload-context.
  scan_context?: string;
  // Authenticated-session material applied automatically to http_request
  // ("Cookie: …; Authorization: Bearer …"). Enables post-login testing.
  target_auth?: string;
  // A SECOND account's auth (same format), surfaced to the agent to prove
  // horizontal access-control flaws (IDOR/BOLA). Not auto-applied.
  target_auth_b?: string;
  // Credential login for the PRIMARY identity (role A): the engine logs in to
  // the target with these credentials at scan start, captures the session
  // cookie, and uses it as target_auth. For operators who have a
  // username/password but no copied cookie or HAR.
  target_login?: LoginConfig;
  // Credential login for the SECOND account (role B), for IDOR/BOLA.
  target_login_b?: LoginConfig;
  // Optional "<provider>:<profileId>" key naming the AuthProfile to
  // use for this scan. When unset the legacy / catalog-default path
  // applies. Mirrors the Go ScanRequest.ProviderProfile field on
  // /api/scan and is honored only for authenticated operators
  // (Requirement 11.1, 11.5).
  provider_profile?: string;
  // A–S specialist disciplines for this scan (ids "A".."S" or slugs). When
  // non-empty the backend validates + uses them (manual/multi); when empty it
  // auto-classifies instruction+target. specialist_mode is the execution mode
  // applied to all selected profiles; empty = each profile's own default.
  // "passive" is a hard floor. In active/approval/attended a specialist scan's
  // typed capabilities, shell commands, HTTP requests and browser reach the
  // target solely under a recorded `authorization` with the target in scope
  // (typed capabilities that change it also wait for an operator approval). Mirrors
  // ScanRequest.Specialists/SpecialistMode, already wired into scan execution.
  specialists?: string[];
  specialist_mode?: SpecialistExecutionMode | "";
  // Radio adapter (e.g. "wlan0") the Wi-Fi/Bluetooth specialist assesses. When
  // set, the agent's radio tools run on the wireless sidecar bound to this
  // interface. Mirrors ScanRequest.WirelessInterface.
  wireless_interface?: string;
  // HCI adapter (e.g. "hci0") the Bluetooth/BLE specialist (D) assesses,
  // executed through the wireless sidecar. Mirrors ScanRequest.BluetoothAdapter.
  bluetooth_adapter?: string;
  // The one device the GATT and pairing checks may contact, the operator's
  // statement that they may test it, and approval of the intrusive pairing
  // check for this scan only.
  bluetooth_device?: string;
  bluetooth_device_owned?: boolean;
  bluetooth_pairing_approved?: boolean;
  // The recorded authorization for this scan: who authorized it and the ticket /
  // rules-of-engagement / written approval behind it. The server persists an
  // active engagement scoped to exactly the targets above and binds the scan to
  // it; without one a specialist scan still runs, but every typed capability
  // that is not purely passive and read-only, every shell command that can reach
  // a target, and every HTTP request and browser call is refused at execution.
  // Not accepted with save_only (400): a saved scan carries none. Its optional
  // page_hosts are hosts the scan's browser may load from when a page asks for
  // them; they are not targets, and no tool may be aimed at one. Mirrors
  // ScanRequest.Authorization.
  authorization?: ScanAuthorization;
}

// ---------------------------------------------------------------------------
// Operator approvals (GET /api/approvals, POST /api/approvals/decide)
//
// Mirror internal/approval.Request. A capability the gate holds for approval
// (mutating, or an approval-mode one) queues one of these; only an interactive
// dashboard session can list or decide them. An approval covers exactly one
// (engagement, capability, target) and a decision cannot be flipped (409).

export type ApprovalState = "pending" | "approved" | "denied" | "expired";

export interface ApprovalRequest {
  id: string;
  engagement_id: string;
  capability_id: string;
  tool_name?: string;
  target: string;
  effect?: string; // the capability's effect class, e.g. "mutating"
  reason?: string; // why approval is required
  state: ApprovalState;
  requested_at: string;
  decided_at?: string;
  decided_by?: string;
  note?: string;
  // Set for a held call that is not a typed capability (internal/enforce,
  // effect.go): a request tool, the scan's browser or a shell command. `target`
  // is then the approval's whole reach, written out.
  kind?: string; // "request" | "browser" | "shell"
  method?: string; // HTTP method, browser action group, or program ("curl POST")
  destination?: string; // host:port the approval covers; absent when the call names none
  detail?: string; // the call that asked, secrets masked
}

// `pending` is null (not []) when nothing is waiting: Go marshals a nil slice.
export interface ApprovalsResponse {
  pending: ApprovalRequest[] | null;
}

export interface ApprovalDecisionRequest {
  id: string;
  approve: boolean;
  note?: string;
}

export interface ApprovalDecisionResponse {
  status: "approved" | "denied";
  id: string;
}

// ---------------------------------------------------------------------------
// Wi-Fi/Bluetooth specialist radio-adapter inventory (GET /api/wireless/adapters)
//
// Mirrors internal/wireless.Inventory. radio_access is false (with a reason)
// when no adapter is visible to the scanner — the picker shows that honestly
// instead of a broken, empty menu.

export interface WirelessAdapter {
  name: string; // wlan0, wlx00c0cabe238f, hci0
  kind: "wifi" | "bluetooth";
  driver?: string;
  mac?: string;
  state?: string; // operstate: up/down/unknown
  phy?: string; // phy0 (wifi only)
  bus?: string; // usb | pci (wifi only)
  monitor_capable: boolean;
  current_mode?: string; // managed | monitor
}

export interface WirelessInventory {
  radio_access: boolean;
  reason?: string;
  wifi: WirelessAdapter[];
  bluetooth: WirelessAdapter[];
}

// ---------------------------------------------------------------------------
// A–R specialist profile catalog types (GET /api/specialists[/classify])
//
// Mirror the JSON served by internal/web/specialist_api.go — a stable view of
// the embedded internal/specialist catalog already used by scans.
// ---------------------------------------------------------------------------

// SpecialistExecutionMode is an operator-selectable execution posture. "passive"
// is a hard backend floor (agent.WithSpecialists forces passive scan intensity).
// In "active"/"approval"/"attended" three backend gates hold a specialist scan's
// typed capabilities, shell commands, and HTTP requests and browser to a recorded
// authorization with the target in scope. Typed capabilities that change the
// target also need an operator approval, intrusive ones attended mode. The shell
// and request gates read the command or URL text (not a sandbox) and hold nothing
// for approval, and a scan with no specialist is under none of them — so never
// present these modes as fully hard-enforced. The `enforced` flag from
// /api/specialists is true only for passive and is unchanged on purpose.
export type SpecialistExecutionMode = "passive" | "active" | "approval" | "attended";

export interface SpecialistExecutionModeOption {
  id: SpecialistExecutionMode;
  enforced: boolean;
}

export interface SpecialistProfile {
  id: string; // canonical "A".."S"
  name: string;
  slug: string;
  // maturity tier: "thin" (formerly "gap") = shallow depth, NOT absent.
  status: "strong" | "working" | "thin";
  // caps_wired: a typed capability layer (internal/capability) is registered for
  // this discipline. Independent of status — a "thin" discipline can be wired;
  // only O (AI/LLM) is caps_wired=false today.
  caps_wired: boolean;
  // caps_note: present when caps_wired is false — explains why (engagement-hosted,
  // e.g. Red Team, or not yet implemented). Keeps "typed caps: no" from misreading.
  caps_note?: string;
  default_mode: string;
  role: string;
  objectives: string[];
  skill_categories: string[];
  key_skills: string[];
  relevant_tools: string[];
  execution_modes: string[];
  mandatory_restrictions: string;
  local_test_target: string;
  target_hint?: string; // example for the empty target field (not set for A, C, D)
  gaps: string;
  new_skills_needed: string[];
}

export interface SpecialistCatalog {
  version: string;
  updated: string;
  execution_modes: SpecialistExecutionModeOption[];
  profiles: SpecialistProfile[];
}

// GET /api/specialists/classify?instruction=&target= — the ids the deterministic
// classifier would select, in canonical A–R order (matches scan-time selection).
export interface SpecialistClassifyResult {
  ids: string[];
}

// ---------------------------------------------------------------------------
// Provider catalog + auth profile contract types
//
// Mirror the JSON shapes returned by the catalog and profile HTTP
// surface added in this feature. The on-the-wire field names are
// pinned by the design — keep these types in sync with
// internal/providers/types.go (CatalogEntry ↔ providers.Entry) and
// internal/auth/profile.go (AuthProfile ↔ auth.Profile, masked at
// the HTTP boundary by internal/web/masks.go).
// ---------------------------------------------------------------------------

// CatalogEntry mirrors providers.Entry. The compiled-in LLM
// provider catalog returned by GET /api/providers in v4.4.22+.
export interface CatalogEntry {
  id: string;
  displayName: string;
  baseURL: string;
  models?: string[];
  headerStyle: "openai" | "openai_responses" | "anthropic" | "gemini";
  // v4.4.22 surfaces AuthMethods so the dashboard can render the
  // matching sub-form (api_key / oauth / none) without duplicating
  // the catalog's policy. Older servers omit this field entirely.
  authMethods?: Array<"api_key" | "oauth" | "none">;
  flow?: "" | "pkce" | "device_code" | "setup_token" | "claude_cli_reuse" | "codex_cli_reuse";
  clientID?: string;
  authorizationEndpoint?: string;
  tokenEndpoint?: string;
  deviceAuthorizationEndpoint?: string;
  revocationEndpoint?: string;
  scopes?: string[];
  audience?: string;
  // Free-form per-provider caveat surfaced as a hint in the LLM
  // tab (beta status, env-var overrides, etc.).
  notes?: string;
}

// AuthProfileType discriminates between the two stored credential
// shapes returned by GET /api/auth/profiles.
export type AuthProfileType = "api_key" | "oauth";

// AuthProfile mirrors auth.Profile. Credential strings (apiKey,
// accessToken, refreshToken) are MASKED on the wire — the server
// returns "****" for empty/short values and "****<last8>" for longer
// ones (see internal/web/masks.go, Requirements 5.1, 5.2). The
// expiresAt and updatedAt fields are RFC3339 / ISO 8601 timestamps.
export interface AuthProfile {
  // Canonical "<provider>:<profileId>" key the rest of the system
  // uses to reference this profile. Older servers (pre-v4.4.22)
  // may omit it; consumers that need a key should fall back to
  // ${provider}:${profileId}.
  key?: string;
  provider: string;
  profileId: string;
  type: AuthProfileType;
  // API_Key fields. Masked credential string when type === "api_key".
  apiKey?: string;
  // hasApiKey / hasAccessToken are convenience booleans returned by
  // the LLM settings handler (handlers_profiles.go returns the
  // masked credential directly; the LLM tab surface adds these to
  // make truthiness checks straightforward).
  hasApiKey?: boolean;
  apiBaseOverride?: string;
  // OAuth fields. Masked credential strings when type === "oauth".
  accessToken?: string;
  hasAccessToken?: boolean;
  refreshToken?: string;
  expiresAt?: string;
  scopes?: string[];
  tokenType?: string;
  requiresReauth?: boolean;
  updatedAt?: string;
}

// OAuthStartMode discriminates the three shapes returned by
// POST /api/auth/profiles/oauth/start. "loopback" includes authURL
// for an ephemeral 127.0.0.1 callback; "device" includes userCode
// and verificationURI for the device-code flow; "paste" returns
// authURL plus a flowId the dashboard feeds back to
// POST /api/auth/profiles/oauth/complete.
export type OAuthStartMode = "loopback" | "device" | "paste";

// OAuthStartSubmode disambiguates the three "paste" variants the
// dashboard renders differently. "paste_code" is the PKCE OOB
// fallback (textarea for the authorization code); "setup_token"
// is the setup_token driver (textarea for the one-time
// vendor-issued token). The empty / unspecified case is the
// claude_cli_reuse confirm-and-import UI (no input field — the
// credential file is already on disk and Complete reads it
// directly). Mirrors the Submode field on auth.StartResult (H9).
export type OAuthStartSubmode = "" | "paste_code" | "setup_token";

// OAuthStartResponse mirrors the auth.StartResult JSON envelope.
// Optional fields are populated per mode:
//   loopback: authURL, expiresAt
//   device:   userCode, verificationURI, expiresAt
//   paste:    authURL, expiresAt, submode
export interface OAuthStartResponse {
  flowId: string;
  mode: OAuthStartMode;
  // submode is only populated for mode === "paste"; older servers
  // omit it entirely. The dashboard treats undefined the same as
  // "" (claude_cli_reuse confirm-and-import) to stay backward-
  // compatible.
  submode?: OAuthStartSubmode;
  authURL?: string;
  userCode?: string;
  verificationURI?: string;
  expiresAt?: string;
}

export interface QueueStatus {
  available: boolean;
  queue_count?: number;
  total_remaining?: number;
  instance_id?: string;
  targets?: string[];
  current_idx?: number;
  remaining?: number;
  instruction?: string;
  scan_mode?: string;
  recon_mode?: "active" | "passive";
  scan_intensity?: "active" | "passive";
  paused?: boolean;
  active_target?: string;
  active_scan_id?: string;
  wildcard_active_target?: string;
  wildcard_active_scan_id?: string;
  wildcard_sub_index?: number;
  wildcard_subdomains_total?: number;
  started_at?: string;
}

export interface RateLimitSettings {
  requests: number;
  window: number;
}

export interface AgentMailSettings {
  pod: string;
  apiKey: string;
  hasApiKey: boolean;
}

export interface LLMSettings {
  model: string;
  apiBase: string;
  apiKey: string;
  hasApiKey: boolean;
  reasoningEffort: string;
  ollamaCompatible: boolean;
  llmMaxRetries: number;
  memoryCompressorTimeout: number;
  maxIterations: number;
  geminiApiKey: string;
  hasGeminiApiKey: boolean;
  envFile: string;
  // v4.4.22: catalog-aware fields driving the new LLM Settings tab.
  // Provider mirrors the active provider id. AuthMethod tracks
  // which branch the resolver currently dispatches through.
  // Profiles is the masked list of saved profiles for the active
  // provider only.
  provider?: string;
  authMethod?: "" | "api_key" | "oauth" | "none";
  activeProfileKey?: string;
  profiles?: LLMProfileSummary[];
}

// LLMProfileSummary is the masked, dashboard-friendly view of one
// auth.Profile filtered to the active provider in the LLM tab.
export interface LLMProfileSummary {
  key: string;
  provider: string;
  profileId: string;
  type: AuthProfileType;
  hasAccessToken: boolean;
  hasApiKey: boolean;
  apiBaseOverride?: string;
  expiresAt?: string;
  requiresReauth?: boolean;
}

// LLMSettingsRequest is the POST body shape accepted by
// PUT /api/settings/llm. The v4.4.22 fields (provider/authMethod/
// profileId/activeProfileKey/apiBaseOverride) drive the catalog-
// aware path; if any of those is supplied the handler dispatches
// through applyCatalogLLMSettings. Otherwise the legacy fields
// (model/apiBase/apiKey/...) take the v4.4.21 free-text path.
export interface LLMSettingsRequest {
  model?: string;
  apiBase?: string;
  apiKey?: string;
  reasoningEffort?: string;
  ollamaCompatible?: boolean;
  llmMaxRetries?: number;
  memoryCompressorTimeout?: number;
  maxIterations?: number;
  geminiApiKey?: string;
  // v4.4.22 catalog-aware fields.
  provider?: string;
  authMethod?: "api_key" | "oauth" | "none";
  profileId?: string;
  apiBaseOverride?: string;
  activeProfileKey?: string;
}

export interface EnvironmentVariableSetting {
  key: string;
  label: string;
  category: string;
  description: string;
  defaultValue?: string;
  placeholder?: string;
  inputType:
    | "text"
    | "url"
    | "path"
    | "secret"
    | "number"
    | "boolean"
    | "select"
    | "multiselect";
  options?: string[];
  sensitive: boolean;
  requiresRestart: boolean;
  value: string;
  hasValue: boolean;
}

export interface EnvironmentSettings {
  envFile: string;
  variables: EnvironmentVariableSetting[];
  restartRequired?: boolean;
}

export interface ScanSchedule {
  id: string;
  name: string;
  interval: string;
  // Wall-clock time of day the schedule fires, "HH:MM" in 24h form and
  // interpreted in `timezone`. Empty/absent keeps the legacy behavior of
  // running one interval after creation or the last run. For the "hourly"
  // interval only the minutes apply.
  run_at?: string;
  // Day within the interval: weekday for "weekly" (0=Sunday … 6=Saturday) and
  // day of month for "monthly" (1-31, clamped to the last day of shorter
  // months). Ignored for "hourly" and "daily".
  run_day?: number;
  // IANA timezone name `run_at`/`run_day` are read in, e.g.
  // "America/Argentina/Buenos_Aires". Empty means the server's local time.
  timezone?: string;
  next_run: string;
  last_run?: string;
  enabled: boolean;
  targets: string[];
  instruction?: string;
  scan_mode: string;
  severity_filter?: string[];
  phases?: number[];
  recon_mode?: "active" | "passive";
  scan_intensity?: "active" | "passive";
  company_name?: string;
  logo_path?: string;
  discord_webhook?: string;
  model?: string;
  // Optional "<provider>:<profileId>" key naming the AuthProfile this
  // schedule should run scans under (provider-catalog-and-oauth, R14.4).
  // Mirrors ScanRequest.provider_profile; persisted on the schedule
  // and re-applied on each trigger.
  provider_profile?: string;
  // A–R specialist selection persisted on the schedule (mirrors ScanRequest).
  specialists?: string[];
  specialist_mode?: SpecialistExecutionMode | "";
}

// Response shape of GET /api/findings/summary. Polled every 10s by the
// Findings and Overview pages; counts are deduplicated server-side by
// (target, endpoint, title, severity) so the totals strip and the
// row list always agree. The same query key (qk.findingsSummary) is
// used on both pages so the React Query cache is shared.
export interface FindingsSummaryResponse {
  totals: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  as_of: string;
  etag: string;
}

/**
 * Settings backup & migration (GET/POST /api/settings/export|import).
 * The backup carries plaintext secrets — the export route is operator-only.
 */
export interface SettingsBackup {
  version: number;
  exported_at: string;
  env: Record<string, string>;
  profiles?: Array<Record<string, unknown>>;
  llm_keys?: Array<{
    provider_id: string;
    api_key: string;
    header_style?: string;
    base_url?: string;
  }>;
}

export interface SettingsImportResult {
  ok: boolean;
  env_applied: number;
  env_skipped?: string[];
  profiles_applied: number;
  profile_warnings?: string[];
  llm_keys_applied: number;
  llm_key_warnings?: string[];
  restart_required?: boolean;
  general_warnings?: string[];
}
