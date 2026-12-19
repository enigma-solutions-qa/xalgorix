package web

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/approval"
	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/enforce"
	"github.com/xalgord/xalgorix/v4/internal/engagement"
)

// Scan authorization and scope enforcement at launch.
//
// A scan only gets to run active, approval or attended capabilities when it runs
// under an ACTIVE, AUTHORIZED engagement whose scope contains the target. This
// file is where a launch request becomes (or does not become) that engagement:
//
//   - POST /api/scan with an "authorization" object (who authorized it, and the
//     reference to the written approval / rules of engagement) creates a persisted
//     engagement "eng-<instance>" scoped to the request's targets and binds the
//     scan to it. Nothing else creates an authorization.
//   - That object may also list "page_hosts": hosts the scan's browser may load
//     from when a page asks for them, which are not targets (see
//     internal/engagement/pagehosts.go). They are validated here and stored on the
//     engagement next to the scope, never in it.
//   - A scan launched without one runs exactly as before for everything passive,
//     and every capability that needs authorization is refused at execution with a
//     reason that says so (see internal/enforce, internal/capability.Decide).
//
// The engagement is resolved by instance id when the scan session starts, so a
// resumed or restarted scan finds it without any queue/dispatch state carrying it.

// ScanAuthorization is the operator's recorded authorization for a scan: who
// authorized it and the reference behind it (ticket, rules-of-engagement
// document, written approval). Both are required; an authorization with either
// blank is rejected rather than treated as "none".
type ScanAuthorization struct {
	AuthorizedBy string `json:"authorized_by"`
	Attestation  string `json:"attestation"`
	// PageHosts are page-dependency hosts: exact host names (optionally
	// "host:port") the scan's browser may load from when a page asks for them,
	// such as the CDN a single-page app takes its framework from. They are not
	// targets: no tool may be aimed at one. Optional; at most
	// engagement.MaxPageHosts.
	PageHosts []string `json:"page_hosts,omitempty"`
}

const (
	maxAuthorizedByLen = 200
	maxAttestationLen  = 1000
	// approvalPendingTTL bounds how long an unanswered approval request stays
	// actionable. Approved requests do not expire; they are scoped to one
	// engagement, capability and target.
	approvalPendingTTL = 24 * time.Hour
)

// scanEngagementPlan is a validated authorization, ready to be persisted once the
// scan has an instance id.
type scanEngagementPlan struct {
	authorizedBy string
	attestation  string
	scope        engagement.Scope
	pageHosts    []string
	name         string
	mode         string
	disciplines  []string
	origin       string
}

var plainInstanceSlug = regexp.MustCompile(`^[a-z0-9]{1,48}$`)

// engagementIDForScan is the deterministic engagement id of a scan. Random slugs
// (32 hex characters) map to "eng-<slug>"; a caller-chosen dispatch id, which may
// be long or mixed-case and would collide once the store sanitizes it into a file
// name, maps to a hash of itself.
func engagementIDForScan(instanceID string) string {
	id := strings.TrimSpace(instanceID)
	if plainInstanceSlug.MatchString(id) {
		return "eng-" + id
	}
	sum := sha256.Sum256([]byte(id))
	return "eng-" + hex.EncodeToString(sum[:])[:32]
}

func cleanAuditText(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		s = s[:max]
	}
	return s
}

// planScanEngagement validates the request's authorization and derives the
// engagement scope from its targets. It returns (nil, nil) when the request
// carries no authorization (the scan then runs fail-closed), and an error —
// reported to the caller as a 400 — when the authorization is present but
// unusable. Nothing is persisted here.
func planScanEngagement(req ScanRequest, scanCfg *config.Config) (*scanEngagementPlan, error) {
	if req.Authorization == nil {
		return nil, nil
	}
	if req.SaveOnly {
		return nil, errors.New("authorization is not stored with a saved scan: start the scan with the authorization instead of saving it")
	}
	by := cleanAuditText(req.Authorization.AuthorizedBy, maxAuthorizedByLen+1)
	att := cleanAuditText(req.Authorization.Attestation, maxAttestationLen+1)
	if by == "" || att == "" {
		return nil, errors.New("authorization requires both authorized_by (who authorized the test) and attestation (the ticket, rules-of-engagement or written approval it rests on)")
	}
	if len(by) > maxAuthorizedByLen || len(att) > maxAttestationLen {
		return nil, fmt.Errorf("authorization is too long (authorized_by max %d characters, attestation max %d)", maxAuthorizedByLen, maxAttestationLen)
	}
	scope := scopeFromScanRequest(req, scanCfg)
	if !scope.NonEmpty() {
		return nil, errors.New("authorization needs at least one target to scope it to")
	}
	// Page-dependency hosts: exact names only, a small maximum, and none that the
	// scope already holds as a target or excludes. A list that fails is refused
	// as a whole; it is never trimmed to the entries that pass.
	pageHosts, err := engagement.NormalizePageHosts(req.Authorization.PageHosts)
	if err == nil {
		err = scope.CheckPageHosts(pageHosts)
	}
	if err != nil {
		return nil, fmt.Errorf("authorization page_hosts: %w", err)
	}
	origin := "operator"
	if req.MachineOrigin {
		origin = "machine"
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Authorized scan"
	}
	return &scanEngagementPlan{
		authorizedBy: by,
		attestation:  att,
		scope:        scope,
		pageHosts:    pageHosts,
		name:         name,
		mode:         strings.ToLower(strings.TrimSpace(req.SpecialistMode)),
		disciplines:  append([]string(nil), req.Specialists...),
		origin:       origin,
	}, nil
}

// scopeFromScanRequest derives the engagement scope from what the operator asked
// to scan, mirroring how the scan itself reads its targets:
//
//   - every target is in scope verbatim (host, host:port, URL, wildcard token);
//   - a wildcard scan also covers its authorized root domain, which is what it
//     enumerates subdomains of;
//   - outside a "single" scan, a bare registrable domain (example.com) is
//     domain-level, exactly as the agent treats it (subdomains are owed
//     coverage); a target that pins a port stays on that port;
//   - a single-target scan is that host only.
//
// Wildcard exclusion patterns (server default + per scan) become scope
// exclusions, except for patterns that match a host the operator asked for by
// name: an explicit scope decision never drops its own target (the same rule
// filterExcludedSubdomains applies).
func scopeFromScanRequest(req ScanRequest, scanCfg *config.Config) engagement.Scope {
	var sc engagement.Scope
	seen := map[string]bool{}
	add := func(t string) {
		t = strings.TrimSpace(t)
		if t == "" || seen[strings.ToLower(t)] {
			return
		}
		seen[strings.ToLower(t)] = true
		sc.Targets = append(sc.Targets, t)
	}
	mode := strings.ToLower(strings.TrimSpace(req.ScanMode))
	wildcard := mode == "wildcard"
	single := mode == "single"

	var mandatory []string
	for _, t := range req.Targets {
		if strings.TrimSpace(t) == "" {
			continue
		}
		add(t)
		wt := parseWildcardTarget(t)
		if wt.Host == "" || net.ParseIP(wt.Host) != nil {
			continue
		}
		mandatory = append(mandatory, wt.Host)
		switch {
		case wildcard:
			mandatory = append(mandatory, wt.Root)
			add("domain:" + wt.Root)
		case !single && wt.Host == wt.Root && !hasExplicitPort(t):
			add("domain:" + wt.Root)
		}
	}

	if wildcard {
		for _, p := range effectiveWildcardExcludes(scanCfg, req) {
			keep := true
			for _, m := range mandatory {
				if subdomainMatchesExclusion(m, p) {
					keep = false
					break
				}
			}
			if keep {
				sc.Exclude = append(sc.Exclude, p)
			}
		}
	}
	return sc
}

// hasExplicitPort reports whether a target names a port ("host:8080",
// "https://host:8443/x"), which pins it to that port.
func hasExplicitPort(t string) bool {
	s := strings.TrimSpace(t)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	_, p, err := net.SplitHostPort(s)
	return err == nil && p != ""
}

func (s *Server) engagementStore() *engagement.Store { return engagement.NewStore(s.dataDir) }

// commitScanEngagement persists the scan's authorization as an active engagement,
// or — when the launch carried none — makes sure a stale engagement under the same
// instance id (a caller-chosen dispatch id that is being reused) cannot authorize
// this scan. It must run before the scan starts; a failure means the scan must not
// start, because starting it would silently drop the authorization the operator
// supplied.
func (s *Server) commitScanEngagement(plan *scanEngagementPlan, instanceID string) error {
	store := s.engagementStore()
	id := engagementIDForScan(instanceID)
	if plan == nil {
		if old, err := store.Get(id); err == nil && old != nil && old.Status == engagement.StatusActive {
			old.Status = engagement.StatusAborted
			if err := store.Save(old); err != nil {
				return fmt.Errorf("could not retire a stale engagement for %s: %w", instanceID, err)
			}
		}
		return nil
	}
	eng := &engagement.Engagement{
		ID:   id,
		Name: plan.name,
		Scope: engagement.Scope{
			Targets: plan.scope.Targets,
			Exclude: plan.scope.Exclude,
		},
		PageHosts: plan.pageHosts,
		Authorization: &engagement.Authorization{
			AuthorizedBy: plan.authorizedBy,
			Attestation:  plan.attestation,
			GrantedAt:    time.Now(),
		},
		Disciplines: plan.disciplines,
		Mode:        plan.mode,
		Origin:      plan.origin,
	}
	if err := eng.Activate(); err != nil {
		return err
	}
	eng.AddScan(instanceID)
	return store.Create(eng)
}

// scanEnforcement builds the authorization context for one scan session: the
// engagement the scan runs under (looked up by instance id — a fresh engagement
// per launch, found again on resume), the server's approval queue and the audit
// log. A scan with no engagement gets an Enforcement with a nil engagement, which
// the gate treats as "not authorized". Any lookup error also leaves it nil: the
// failure mode of this function is always "less is allowed".
func (s *Server) scanEnforcement(instanceID string) *enforce.Enforcement {
	enf := &enforce.Enforcement{
		ScanID:    instanceID,
		Approvals: s.approvalQueue(),
		Audit:     enforce.NewFileSink(enforce.AuditPath(s.dataDir)),
	}
	if strings.TrimSpace(instanceID) == "" {
		return enf
	}
	eng, err := s.engagementStore().Get(engagementIDForScan(instanceID))
	if err != nil {
		return enf
	}
	listed := false
	for _, id := range eng.ScanIDs {
		if id == instanceID {
			listed = true
			break
		}
	}
	if !listed {
		return enf // a record that does not list this scan does not authorize it
	}
	enf.Engagement = eng
	return enf
}

// expireScanApprovals expires the approval requests a scan left pending when it
// ended, and returns how many. A request waits for the scan to repeat the held
// call; once the scan has ended nobody will, so the operator's panel should not
// keep asking (a pending request otherwise stays actionable for
// approvalPendingTTL). Requests are found by the scan's own engagement, which a
// launch creates per scan, so no other scan's requests are touched; decided
// requests are left as the operator decided them. If the scan is started again
// under the same engagement, a call that is still held asks again.
func (s *Server) expireScanApprovals(instanceID, status string) int {
	if strings.TrimSpace(instanceID) == "" {
		return 0
	}
	q := s.approvalQueue()
	if q == nil {
		return 0
	}
	n, err := q.ExpirePending(engagementIDForScan(instanceID), "expired: the scan ended ("+status+") before an operator answered")
	if err != nil {
		log.Printf("[approvals] scan %s ended (%s) but its pending approval requests could not be expired: %v", instanceID, status, err)
	}
	if n > 0 {
		log.Printf("[approvals] expired %d pending approval request(s) of scan %s: the scan ended (%s)", n, instanceID, status)
	}
	return n
}

// approvalQueue returns the server's operator approval queue, opening it on first
// use. If it cannot be opened it returns nil, which means no approval can ever be
// granted (approval-held capabilities stay refused) — never a free pass.
func (s *Server) approvalQueue() *approval.Queue {
	s.approvalsMu.Lock()
	defer s.approvalsMu.Unlock()
	if s.approvals != nil {
		return s.approvals
	}
	q, err := approval.Open(approval.DefaultPath(s.dataDir), approvalPendingTTL)
	if err != nil {
		log.Printf("[approvals] cannot open the approval queue (%v): held capabilities will stay refused", err)
		return nil
	}
	s.approvals = q
	return q
}
