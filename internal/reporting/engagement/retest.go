package engagement

import (
	"fmt"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/reporting"
)

// RetestStatus is the disposition of a PRIOR finding after a retest run. These
// are the five master-prompt §13 outcomes. A sixth category — findings that are
// NEW on the retest — is tracked separately (RetestResult.NewFindings), not as a
// status of a prior finding.
type RetestStatus string

const (
	RetestOpen           RetestStatus = "OPEN"            // still present at equivalent severity
	RetestFixed          RetestStatus = "FIXED"           // not reproduced AND the retest exercised the asset
	RetestPartiallyFixed RetestStatus = "PARTIALLY_FIXED" // still present but materially reduced
	RetestRegression     RetestStatus = "REGRESSION"      // still present and worse than before
	RetestUnverified     RetestStatus = "UNVERIFIED"      // not reproduced, but the retest did not exercise the asset
)

// RetestInput compares a prior engagement's findings against a retest run. The
// live re-testing is performed upstream by the agent/orchestrator; this layer
// consumes the recorded results and classifies them — it never probes a target.
type RetestInput struct {
	EngagementID      string          // the retest (current) engagement id
	PriorEngagementID string          // the engagement being retested
	Prior             []reporting.Vuln // findings from the previous engagement
	CurrentScan       reporting.Scan   // the retest run: its findings + recorded events
	Version           int              // updated-report version (>=1; 0 → 1)
	Now               time.Time        // injectable for deterministic tests
}

// RetestFinding is the retest disposition of a single prior finding.
type RetestFinding struct {
	ID              string       `json:"id"`
	Title           string       `json:"title"`
	Asset           string       `json:"asset"`
	Endpoint        string       `json:"endpoint,omitempty"`
	PriorSeverity   string       `json:"prior_severity"`
	CurrentSeverity string       `json:"current_severity,omitempty"` // empty when not reproduced
	PriorVerified   bool         `json:"prior_verified"`
	CurrentVerified bool         `json:"current_verified"`
	Status          RetestStatus `json:"status"`
	Rationale       string       `json:"rationale"`
}

// RetestResult is the structured retest & regression comparison.
type RetestResult struct {
	EngagementID      string          `json:"engagement_id"`
	PriorEngagementID string          `json:"prior_engagement_id"`
	ReportID          string          `json:"report_id"`
	Title             string          `json:"title"`
	Version           int             `json:"version"`
	GeneratedAt       string          `json:"generated_at"`
	Findings          []RetestFinding `json:"findings"`
	NewFindings       []FindingView   `json:"new_findings"`
	Summary           map[string]int  `json:"summary"`
	Conclusion        string          `json:"conclusion"`
}

// Retest classifies each prior finding against the retest run and lists findings
// that are new since the prior engagement. It never assumes a finding is fixed
// merely because it is absent: FIXED requires evidence that the retest actually
// exercised that asset; otherwise the outcome is UNVERIFIED.
func Retest(in RetestInput) RetestResult {
	version := in.Version
	if version < 1 {
		version = 1
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	engID := strings.TrimSpace(in.EngagementID)
	if engID == "" {
		engID = strings.TrimSpace(in.CurrentScan.ID)
	}

	// Index current findings by canonical identity (first occurrence wins).
	current := make(map[string]reporting.Vuln, len(in.CurrentScan.Vulns))
	for _, v := range in.CurrentScan.Vulns {
		k := normalizeIdentity(v)
		if _, ok := current[k]; !ok {
			current[k] = v
		}
	}

	priorKeys := make(map[string]bool, len(in.Prior))
	findings := make([]RetestFinding, 0, len(in.Prior))
	summary := map[string]int{
		string(RetestOpen): 0, string(RetestFixed): 0, string(RetestPartiallyFixed): 0,
		string(RetestRegression): 0, string(RetestUnverified): 0,
	}
	for _, p := range in.Prior {
		k := normalizeIdentity(p)
		priorKeys[k] = true
		status, rationale, cur := retestStatus(p, current, in.CurrentScan)
		rf := RetestFinding{
			ID:            firstNonEmpty(p.ID, "(no-id)"),
			Title:         p.Title,
			Asset:         firstNonEmpty(p.Target, "(unspecified)"),
			Endpoint:      p.Endpoint,
			PriorSeverity: strings.ToUpper(firstNonEmpty(p.Severity, "info")),
			PriorVerified: p.Verified,
			Status:        status,
			Rationale:     rationale,
		}
		if cur != nil {
			rf.CurrentSeverity = strings.ToUpper(firstNonEmpty(cur.Severity, "info"))
			rf.CurrentVerified = cur.Verified
		}
		findings = append(findings, rf)
		summary[string(status)]++
	}

	// New findings: present on the retest, absent (by identity) in the prior set.
	var newFindings []FindingView
	for _, v := range in.CurrentScan.Vulns {
		if !priorKeys[normalizeIdentity(v)] {
			newFindings = append(newFindings, buildFindingView(v, attribution{}, ""))
		}
	}
	summary["NEW"] = len(newFindings)

	return RetestResult{
		EngagementID:      engID,
		PriorEngagementID: strings.TrimSpace(in.PriorEngagementID),
		ReportID:          fmt.Sprintf("XAL-%s-RETEST-v%d", sanitizeID(engID), version),
		Title:             "Retest & Regression Report",
		Version:           version,
		GeneratedAt:       now.UTC().Format(time.RFC3339),
		Findings:          findings,
		NewFindings:       newFindings,
		Summary:           summary,
		Conclusion:        retestConclusion(summary, len(in.Prior)),
	}
}

func retestStatus(p reporting.Vuln, current map[string]reporting.Vuln, scan reporting.Scan) (RetestStatus, string, *reporting.Vuln) {
	if c, ok := current[normalizeIdentity(p)]; ok {
		pr, cr := sevRank(p.Severity), sevRank(c.Severity)
		switch {
		case cr > pr || (c.Verified && !p.Verified):
			return RetestRegression,
				fmt.Sprintf("Still present and worse than the prior engagement (severity %s->%s%s).",
					sevLabel(p.Severity), sevLabel(c.Severity), verifiedDelta(p, c)),
				&c
		case cr < pr || (!c.Verified && p.Verified):
			return RetestPartiallyFixed,
				fmt.Sprintf("Still present but materially reduced (severity %s->%s%s).",
					sevLabel(p.Severity), sevLabel(c.Severity), verifiedDelta(p, c)),
				&c
		default:
			return RetestOpen, "Still present at equivalent severity; not remediated.", &c
		}
	}
	if assetExercised(scan, p) {
		return RetestFixed, "Not reproduced on retest, and the retest demonstrably exercised this asset; appears remediated.", nil
	}
	return RetestUnverified, "Not reproduced, but the retest did not demonstrably exercise this asset, so remediation cannot be confirmed.", nil
}

// assetExercised reports whether the retest run demonstrably touched the prior
// finding's asset. Strongest signal: the endpoint string appears in a recorded
// tool event. Weaker but acceptable: the retest targeted the same host:port and
// recorded at least one tool execution. When neither holds, the asset was not
// shown to be exercised and the caller must not claim the finding is fixed.
func assetExercised(scan reporting.Scan, p reporting.Vuln) bool {
	// Only treat the endpoint as an "exercised" signal when it is specific enough
	// to mean something. A root/empty endpoint ("" or "/") is a substring of
	// essentially every recorded URL, so matching on it would falsely mark
	// unrelated assets as exercised — exactly the "assume fixed" trap §13 forbids.
	ep := strings.TrimSpace(p.Endpoint)
	if len(ep) >= 2 {
		for _, e := range scan.Events {
			if strings.Contains(e.Output, ep) || strings.Contains(e.Content, ep) || argsContain(e.ToolArgs, ep) {
				return true
			}
		}
	}
	if sameAuthority(scan.Target, p.Target) {
		for _, e := range scan.Events {
			if strings.TrimSpace(e.ToolName) != "" {
				return true
			}
		}
	}
	return false
}

func argsContain(args map[string]string, sub string) bool {
	for _, v := range args {
		if strings.Contains(v, sub) {
			return true
		}
	}
	return false
}

// sameAuthority compares the host[:port] authority of two targets, ignoring
// scheme, path and case.
func sameAuthority(a, b string) bool {
	ha, hb := authorityOf(a), authorityOf(b)
	return ha != "" && ha == hb
}

func authorityOf(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	return s
}

func sevRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	default:
		return 1
	}
}

func sevLabel(s string) string {
	if strings.TrimSpace(s) == "" {
		return "ABSENT"
	}
	return strings.ToUpper(s)
}

func verifiedDelta(p, c reporting.Vuln) string {
	switch {
	case c.Verified && !p.Verified:
		return ", now independently verified"
	case !c.Verified && p.Verified:
		return ", no longer independently verified"
	default:
		return ""
	}
}

func retestConclusion(summary map[string]int, priorTotal int) string {
	keys := []string{string(RetestFixed), string(RetestPartiallyFixed), string(RetestOpen), string(RetestRegression), string(RetestUnverified)}
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%d %s", summary[k], k))
	}
	newN := summary["NEW"]
	return fmt.Sprintf("Of %d prior finding(s): %s. %d new finding(s) appeared on the retest. UNVERIFIED items were not shown to be exercised and must not be treated as fixed; REGRESSION and new findings need immediate attention.",
		priorTotal, strings.Join(parts, ", "), newN)
}
