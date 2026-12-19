package engagement

import (
	"time"

	"github.com/xalgord/xalgorix/v4/internal/reporting"
	"github.com/xalgord/xalgorix/v4/internal/specialist"
)

// Attribution records how confidently a finding belongs to a specialist.
type Attribution string

const (
	// AttributedSingle: the finding classified to exactly one assigned specialist.
	AttributedSingle Attribution = "attributed"
	// AttributedShared: the finding classified to several assigned specialists; it
	// appears under each, flagged, and is counted once in the consolidated rollup.
	AttributedShared Attribution = "shared"
	// Unattributed: the finding classified to no assigned specialist (or to none at
	// all). It is never dropped — it surfaces in the consolidated report.
	Unattributed Attribution = "unattributed"
)

// Input is the complete, structured source for a report build. The caller
// converts its own scan record into reporting.Scan (the projection the PDF
// generator already consumes) and resolves the assigned specialist profiles in
// A–R order. Nothing here reaches back into live server state.
type Input struct {
	// EngagementID identifies the engagement (typically the scan id). Required.
	EngagementID string
	// Scan is the honest scan projection: target, timing, status, methodology
	// dispositions, findings and recorded events.
	Scan reporting.Scan
	// Assigned are the specialist profiles selected for this engagement, in A–R
	// order. A report is produced for each; none → no specialist reports.
	Assigned []specialist.Profile
	// OperatingMode is the effective engagement execution mode
	// (passive/active/approval/attended) as enforced by the backend. Reported
	// verbatim; this package does not interpret or widen it.
	OperatingMode string
	// Version is the report version (>=1). A re-run produces a higher version
	// rather than overwriting history. Zero is treated as 1.
	Version int
	// Now is injected so builds are deterministic in tests. Zero → time.Now().
	Now time.Time
	// Catalog is injected so tests can supply a fixed catalog. Nil → the embedded
	// built-in catalog (specialist.Builtin).
	Catalog *specialist.Catalog
	// AttackPaths are cross-discipline attack-path narratives (internal/evidence),
	// built by the caller from findings that carry pivots and passed through to the
	// consolidated report. Optional: empty means none were supplied (the report
	// then shows no attack-path section rather than a fabricated one).
	AttackPaths []AttackPathView
}

// ToolExecRow is one recorded tool execution, derived from scan events. Only
// fields the event projection actually carries are populated; Version, Timeout
// and ExitCode are intentionally absent because the projection does not record
// them and this package never fabricates execution detail.
type ToolExecRow struct {
	Tool      string `json:"tool"`
	Target    string `json:"target"`
	Operation string `json:"operation"`
	Result    string `json:"result"`
	Status    string `json:"status"` // EXECUTED | EXECUTED WITH ERRORS
}

// EvidenceRow is one evidence item in the register, derived from a tool event.
// Timestamp is blank when the projection does not carry it (the authoritative
// per-event time lives in the live scan log); this is stated in the report
// limitations rather than guessed.
type EvidenceRow struct {
	ID          string `json:"id"`
	SourceTool  string `json:"source_tool"`
	Target      string `json:"target"`
	Timestamp   string `json:"timestamp,omitempty"`
	Description string `json:"description"`
}

// FindingView is the report-side projection of one finding, enriched with
// inferred framework mappings and its attribution to the specialist.
type FindingView struct {
	ID               string   `json:"id"`
	Title            string   `json:"title"`
	Severity         string   `json:"severity"`
	Confidence       string   `json:"confidence"`
	Verified         bool     `json:"verified"`
	Asset            string   `json:"asset"`
	Endpoint         string   `json:"endpoint,omitempty"`
	Method           string   `json:"method,omitempty"`
	CVSS             float64  `json:"cvss,omitempty"`
	CWE              string   `json:"cwe,omitempty"`
	CWEName          string   `json:"cwe_name,omitempty"`
	OWASP            string   `json:"owasp,omitempty"`
	OWASPName        string   `json:"owasp_name,omitempty"`
	Description      string   `json:"description,omitempty"`
	TechnicalDetails string   `json:"technical_details,omitempty"`
	Evidence         string   `json:"evidence,omitempty"`
	Impact           string   `json:"impact,omitempty"`
	Remediation      string   `json:"remediation,omitempty"`
	Fix              string   `json:"fix,omitempty"`
	Attribution      Attribution `json:"attribution"`
	SharedWith       []string `json:"shared_with,omitempty"` // other specialist ids, when shared
}

// SpecialistReport is the individual professional report for one assigned
// specialist. Its fields map 1:1 onto the master prompt's mandatory §11.2
// structure, in order.
type SpecialistReport struct {
	// §1 Report information
	ReportID         string `json:"report_id"`
	Title            string `json:"title"`
	EngagementID     string `json:"engagement_id"`
	SpecialistID     string `json:"specialist_id"`
	SpecialistName   string `json:"specialist_name"`
	Version          int    `json:"version"`
	GeneratedAt      string `json:"generated_at"`
	AssessmentStatus string `json:"assessment_status"`
	AssessmentPeriod string `json:"assessment_period"`
	// Limited marks a blocked/partial assessment (no executed tests / no
	// attributed findings). LimitedReason states why.
	Limited       bool   `json:"limited"`
	LimitedReason string `json:"limited_reason,omitempty"`

	// §2 Executive summary
	ExecutiveSummary string  `json:"executive_summary"`
	OverallRisk      string  `json:"overall_risk"`
	RiskScore        float64 `json:"risk_score"`

	// §3 Scope
	AuthorizedTargets     []string `json:"authorized_targets"`
	OperatingMode         string   `json:"operating_mode"`
	MandatoryRestrictions string   `json:"mandatory_restrictions,omitempty"`

	// §4 Methodology
	Objectives   []string `json:"objectives,omitempty"`
	Methodology  string   `json:"methodology"`
	RelevantTools []string `json:"relevant_tools,omitempty"`

	// §5 Tool execution summary
	ToolExecutions []ToolExecRow `json:"tool_executions"`

	// §6 Findings summary
	Severity reporting.SeverityCounts `json:"severity_summary"`

	// §7 Detailed findings
	Findings []FindingView `json:"findings"`

	// §8 Evidence register
	Evidence []EvidenceRow `json:"evidence"`

	// §9 Tests not completed
	TestsNotCompleted []string `json:"tests_not_completed"`

	// §10 Recommendations
	Recommendations []string `json:"recommendations"`

	// §11 Retesting requirements
	Retesting []string `json:"retesting"`

	// §12 Assessment limitations
	Limitations []string `json:"limitations"`

	// §13 Conclusion
	Conclusion string `json:"conclusion"`
}

// SpecialistRef is a lightweight pointer to a specialist report in the
// consolidated document.
type SpecialistRef struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	ReportID     string `json:"report_id"`
	Status       string `json:"status"` // the profile's maturity: strong|partial|gap
	FindingCount int    `json:"finding_count"`
	Limited      bool   `json:"limited"`
}

// CorrelationKind classifies a relationship between findings.
type CorrelationKind string

const (
	// CorrelationDuplicate: findings share the canonical identity (same
	// id + normalised title/target/endpoint/method/cve).
	CorrelationDuplicate CorrelationKind = "duplicate"
	// CorrelationSameAsset: distinct findings affect the same target+endpoint.
	CorrelationSameAsset CorrelationKind = "same-asset"
)

// Correlation is an explicit relationship record. Originals are preserved in the
// specialist reports; this never mutates or merges them.
type Correlation struct {
	Kind       CorrelationKind `json:"kind"`
	Asset      string          `json:"asset,omitempty"`
	FindingIDs []string        `json:"finding_ids"`
	Note       string          `json:"note"`
}

// AttackPathStep is one finding in an attack-path narrative.
type AttackPathStep struct {
	CapabilityID string `json:"capability_id"`
	Discipline   string `json:"discipline"`
	Target       string `json:"target,omitempty"`
	Severity     string `json:"severity,omitempty"`
	Title        string `json:"title"`
	// Via is the pivot reason that led from the previous step to this one; empty
	// on the first step.
	Via string `json:"via,omitempty"`
	// Lateral marks a step that moved to a different target than the previous one.
	Lateral bool `json:"lateral,omitempty"`
}

// AttackPathView is one ordered, evidence-backed attack-path narrative across
// findings (see internal/evidence). CrossDiscipline marks a path that spans more
// than one discipline — the chained risk a single finding does not show.
type AttackPathView struct {
	Steps           []AttackPathStep `json:"steps"`
	CrossDiscipline bool             `json:"cross_discipline"`
}

// ConsolidatedReport is the single engagement-level report (master prompt §11.4).
// It correlates and de-duplicates across specialists WITHOUT discarding the
// per-specialist originals.
type ConsolidatedReport struct {
	ReportID     string `json:"report_id"`
	Title        string `json:"title"`
	EngagementID string `json:"engagement_id"`
	Version      int    `json:"version"`
	GeneratedAt  string `json:"generated_at"`

	ExecutiveSummary string  `json:"executive_summary"`
	OverallRisk      string  `json:"overall_risk"`
	RiskScore        float64 `json:"risk_score"`

	Scope         []string `json:"scope"`
	OperatingMode string   `json:"operating_mode"`

	Specialists []SpecialistRef `json:"specialists"`

	CombinedSeverity       reporting.SeverityCounts `json:"combined_severity"`
	CombinedToolExecutions []ToolExecRow            `json:"combined_tool_executions"`

	Correlations         []Correlation    `json:"correlations"`
	AttackPaths          []AttackPathView `json:"attack_paths,omitempty"`
	UnattributedFindings []FindingView    `json:"unattributed_findings"`

	AttackSurface       []string `json:"attack_surface"`
	CriticalRemediation []string `json:"critical_remediation"`
	OutstandingTesting  []string `json:"outstanding_testing"`
	Limitations         []string `json:"limitations"`
	Conclusion          string   `json:"conclusion"`
}

// Result is the full set of Phase-7 deliverables for one build.
type Result struct {
	EngagementID string             `json:"engagement_id"`
	Version      int                `json:"version"`
	GeneratedAt  string             `json:"generated_at"`
	Specialists  []SpecialistReport `json:"specialist_reports"`
	Consolidated ConsolidatedReport `json:"consolidated_report"`
}
