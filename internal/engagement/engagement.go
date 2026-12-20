// Package engagement is the first-class record that sits ABOVE discipline runs
// (scans): one authorized piece of work with a defined scope, a set of selected
// disciplines, and the scan ids it groups. It formalizes what the platform today
// keeps implicitly across a ScanInstance and config — in particular the
// authorization and scope that must exist before any intrusive work runs.
//
// It is additive: it references scan ids, it does not replace ScanInstance or
// the scan store. Persistence is one JSON file per engagement under DataDir,
// matching the platform's no-database state model.
package engagement

import (
	"errors"
	"strings"
	"time"
)

// Status is the engagement lifecycle. An engagement starts Draft; it may only
// become Active once it is Authorized (see Engagement.Authorized).
type Status string

const (
	StatusDraft     Status = "draft"
	StatusActive    Status = "active"
	StatusCompleted Status = "completed"
	StatusAborted   Status = "aborted"
)

// Authorization records that a named operator authorized the engagement and the
// attestation (ticket, RoE reference, written approval) behind it. Intrusive
// work must never run without this.
type Authorization struct {
	AuthorizedBy string    `json:"authorized_by"`
	Attestation  string    `json:"attestation"` // reference to the rules-of-engagement / written approval
	GrantedAt    time.Time `json:"granted_at"`
	// ActiveTestingOK records that the client explicitly accepted active,
	// potentially destructive exploitation for this engagement — never
	// inferred from scope, mode, or anything else. Default false. The
	// capability gate's destructive-PoC check (web.replay_poc) refuses a PoC
	// its own classification marks destructive unless this is true; a
	// read-only/non-destructive PoC is unaffected and only needs the
	// ordinary scope+approval path. See EXPLOIT_EXECUTION_DESIGN.md §2.5.
	ActiveTestingOK bool `json:"active_testing_ok"`
}

// Valid reports whether the authorization is populated enough to rely on.
func (a *Authorization) Valid() bool {
	return a != nil && strings.TrimSpace(a.AuthorizedBy) != "" && strings.TrimSpace(a.Attestation) != ""
}

// Scope is the engagement's authorized target set.
type Scope struct {
	Targets []string `json:"targets"`
	Exclude []string `json:"exclude,omitempty"`
}

// NonEmpty reports whether at least one in-scope target is defined.
func (s Scope) NonEmpty() bool {
	for _, t := range s.Targets {
		if strings.TrimSpace(t) != "" {
			return true
		}
	}
	return false
}

// Engagement is the top-level unit of authorized work.
type Engagement struct {
	ID            string         `json:"id"`
	Name          string         `json:"name"`
	Scope         Scope          `json:"scope"`
	PageHosts     []string       `json:"page_hosts,omitempty"` // page-dependency hosts: the scan's browser may load from them when a page asks; NOT targets, Scope.Contains never reads them (pagehosts.go)
	Authorization *Authorization `json:"authorization,omitempty"`
	Disciplines   []string       `json:"disciplines,omitempty"` // selected discipline letters/ids
	Mode          string         `json:"mode,omitempty"`        // passive|active|approval|attended
	Status        Status         `json:"status"`
	ScanIDs       []string       `json:"scan_ids,omitempty"` // the discipline runs that belong here
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
	Origin        string         `json:"origin,omitempty"` // how the authorization was attested: "operator" (dashboard session) or "machine" (API token); audit only, grants nothing
}

// Authorized reports whether the engagement may run intrusive work: it needs a
// valid authorization AND a non-empty scope. This is the single predicate the
// runtime should consult before allowing anything beyond read-only assessment.
func (e *Engagement) Authorized() bool {
	return e != nil && e.Authorization.Valid() && e.Scope.NonEmpty()
}

// Operational reports whether the engagement may be relied on AT EXECUTION TIME:
// it is Active (not Draft, Completed or Aborted) and Authorized. Authorized alone
// is not enough for the runtime — a completed or aborted engagement must stop
// authorizing new work even though its record keeps its authorization.
func (e *Engagement) Operational() bool {
	return e != nil && e.Status == StatusActive && e.Authorized()
}

var (
	// ErrNoScope is returned when activating an engagement with no in-scope target.
	ErrNoScope = errors.New("engagement: scope has no in-scope target")
	// ErrNotAuthorized is returned when activating an engagement that lacks a
	// valid authorization.
	ErrNotAuthorized = errors.New("engagement: not authorized (missing authorizer or attestation)")
)

// Activate moves a Draft engagement to Active, but only when it is Authorized.
// It is the gate that keeps unauthorized or scope-less work from running: an
// engagement that is not authorized stays Draft and the caller gets a specific
// error naming what is missing.
func (e *Engagement) Activate() error {
	if !e.Scope.NonEmpty() {
		return ErrNoScope
	}
	if !e.Authorization.Valid() {
		return ErrNotAuthorized
	}
	e.Status = StatusActive
	e.UpdatedAt = time.Now()
	return nil
}

// AddScan records that a discipline run (scan) belongs to this engagement,
// de-duplicating. It does not require Active status (a scan may be registered as
// it starts), but callers should only start intrusive scans on an Authorized
// engagement.
func (e *Engagement) AddScan(scanID string) {
	scanID = strings.TrimSpace(scanID)
	if scanID == "" {
		return
	}
	for _, s := range e.ScanIDs {
		if s == scanID {
			return
		}
	}
	e.ScanIDs = append(e.ScanIDs, scanID)
	e.UpdatedAt = time.Now()
}
