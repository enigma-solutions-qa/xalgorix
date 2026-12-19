// Package enforce binds ONE scan to the authorization state the typed capability
// gate consults at execution time: the engagement that authorized it (and its
// scope), the operator approval queue, and the audit trail.
//
// It is the join between three dormant cores — internal/engagement (scope +
// authorization), internal/approval (the fail-closed approval queue) and the
// capability gate's seams (capability.Authority, ApprovalGranted, RequestApproval,
// Audit) — so that "active, approval and attended modes are hard-enforced" is a
// property of the execution path, not of the UI.
//
// Everything here fails CLOSED. A scan with no engagement, an engagement that is
// not active, one without a valid authorization or scope, a target outside the
// scope, an unreadable approval queue: each is a refusal, with a reason that says
// which. The only thing it never gates is a purely passive, read-only capability
// (capability.Decide never asks it), so passive recon stays open with no
// engagement at all.
package enforce

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/xalgord/xalgorix/v4/internal/approval"
	"github.com/xalgord/xalgorix/v4/internal/capability"
	"github.com/xalgord/xalgorix/v4/internal/engagement"
)

// Enforcement is one scan's authorization context. The zero value is the
// fail-closed default: no engagement, no approvals, no audit sink.
type Enforcement struct {
	// ScanID is the scan (instance) this enforcement belongs to; it labels audit
	// records.
	ScanID string
	// Engagement is the authorized engagement the scan runs under. nil means the
	// scan was launched without one: every capability that needs authorization is
	// refused. It is loaded once when the scan starts and never re-read, so nothing
	// the scan does to files afterwards can widen it.
	Engagement *engagement.Engagement
	// Approvals is the operator approval queue. nil means no approval can ever be
	// granted, so approval-held capabilities stay refused.
	Approvals *approval.Queue
	// Audit receives one Record per capability call. nil drops them (tests).
	Audit Sink
	// Passive, when non-nil, reports whether the scan is CURRENTLY floored at
	// passive. The agent's activity policy is applied after its capabilities are
	// registered, so a static flag would miss a passive intensity set later; this
	// is read at call time. A passive scan refuses every capability that needs
	// authorization, engagement or not.
	Passive func() bool
	// PassiveRecon, when non-nil, reports whether that floor is in force because
	// the scan's reconnaissance is passive-only ("Recon phase: Passive only")
	// and not because the scan is passive. The floor is the same either way: this
	// only words a refusal, so that a scan whose testing is active is not told to
	// relaunch in another mode.
	PassiveRecon func() bool
	// LocalGuard reports whether target is the operator's own machine or the
	// dashboard's listener. Such a target is never in scope, whatever the scope
	// says — a scope entry cannot turn the scanner on itself. nil skips the check
	// (the agent always supplies it).
	LocalGuard func(target string) bool
	// HumanPresent, when non-nil, reports whether an operator is present to
	// attend the scan (an attended specialist scan not started by an API token).
	// The typed gate takes this from the capability EngagementCtx; the shell gate
	// reads it here to hold radio tools to the same attendance. nil means no one
	// is present.
	HumanPresent func() bool
}

// Record is one line of the capability execution audit log.
type Record struct {
	capability.AuditRecord
	ScanID       string `json:"scan_id,omitempty"`
	EngagementID string `json:"engagement_id,omitempty"`
}

// Sink receives audit records.
type Sink interface {
	Record(Record)
}

var (
	_ capability.Authority = (*Enforcement)(nil)
)

// operational returns the engagement only if it may authorize work right now.
func (e *Enforcement) operational() *engagement.Engagement {
	if e == nil || !e.Engagement.Operational() {
		return nil
	}
	return e.Engagement
}

// Authorize implements capability.Authority. The gate calls it before any
// capability that is not purely passive, with the target exactly as requested
// ("" for a capability that has no target input).
func (e *Enforcement) Authorize(c *capability.Capability, target string) (bool, string) {
	if e != nil && e.Passive != nil && e.Passive() {
		if e.passiveIsRecon() {
			return false, capability.PassiveReconRefusal(c)
		}
		return false, capability.PassiveRefusal(c)
	}
	return e.authorizeTarget(describe(c), target)
}

// PassiveReconLead opens every refusal made because the scan's reconnaissance is
// passive-only, as "passive-only scan: " opens one made because the scan is.
const PassiveReconLead = "passive reconnaissance: "

func (e *Enforcement) passiveIsRecon() bool {
	return e != nil && e.PassiveRecon != nil && e.PassiveRecon()
}

// passiveWords returns how a refusal under the passive floor names the floor,
// and what it says about getting past it.
func (e *Enforcement) passiveWords() (lead, lift string) {
	if e.passiveIsRecon() {
		return PassiveReconLead, "nothing is sent to a target while the scan's reconnaissance is passive-only"
	}
	return "passive-only scan: ", "launch the scan in an active, approval or attended mode, with an authorization, to reach a target"
}

// authorizeTarget is the authorization every action on a target goes through,
// whether it is a typed capability (Authorize) or a shell command (JudgeShell):
// the operator's own machine, then an authorized, active engagement with a
// non-empty scope, then the target's membership of that scope. what names the
// action in the refusal text.
func (e *Enforcement) authorizeTarget(what, target string) (bool, string) {
	target = strings.TrimSpace(target)
	if target != "" && e != nil && e.LocalGuard != nil && e.LocalGuard(target) {
		return false, "target " + target + " is the operator's own machine or the dashboard's listener, which is never a scan target"
	}

	if e == nil || e.Engagement == nil {
		return false, "no authorized engagement covers this scan, so " + what + " is refused: it acts on the target, which needs a recorded authorization. " +
			"Launch the scan with an authorization (authorized_by + attestation) and its in-scope targets to run active, approval or attended capabilities; passive capabilities are unaffected"
	}
	eng := e.Engagement
	switch {
	case eng.Status != engagement.StatusActive:
		return false, "engagement " + eng.ID + " is " + string(eng.Status) + ", not active, so it authorizes nothing: " + what + " is refused"
	case !eng.Authorization.Valid():
		return false, "engagement " + eng.ID + " has no valid authorization (an authorizer and an attestation are required): " + what + " is refused"
	case !eng.Scope.NonEmpty():
		return false, "engagement " + eng.ID + " has no in-scope target: " + what + " is refused"
	}

	if target == "" {
		return true, "" // nothing to scope-check (hardware, cloud-credential, no-target capability)
	}
	if v := eng.Scope.Contains(target); !v.In {
		return false, "target " + target + " is outside the authorized scope of engagement " + eng.ID + ": " + v.Reason + ". " + what + " is refused"
	}
	return true, ""
}

func describe(c *capability.Capability) string {
	return c.ToolName + " (" + c.Effect.String() + ", " + c.Mode.String() + ")"
}

// ApprovalGranted reports whether an operator approved exactly this capability on
// exactly this target in this scan's engagement. It is true only for an Approved
// queue entry of an operational engagement; everything else is false.
func (e *Enforcement) ApprovalGranted(capID, target string) bool {
	eng := e.operational()
	if eng == nil || e.Approvals == nil {
		return false
	}
	return e.Approvals.IsApproved(eng.ID, capID, target)
}

// RequestApproval queues an operator approval request for a held capability and
// returns the note appended to the refusal. It never grants anything.
func (e *Enforcement) RequestApproval(c *capability.Capability, target, reason string) string {
	eng := e.operational()
	if eng == nil {
		return ""
	}
	if e.Approvals == nil {
		return "no approval queue is available, so this cannot be approved in this scan"
	}
	req, err := e.Approvals.Enqueue(approval.Request{
		EngagementID: eng.ID,
		CapabilityID: c.ID,
		ToolName:     c.ToolName,
		Target:       target,
		Effect:       c.Effect.String(),
		Reason:       reason,
	})
	if err != nil {
		return "the approval request could not be recorded (" + err.Error() + "), so it cannot be approved"
	}
	return "approval request " + req.ID + " is waiting for an operator: approve it in the dashboard, then repeat the same call"
}

// Apply returns ec with the enforcement seams wired. Authority is this
// Enforcement, RequireAuthority is set (fail closed), and the scan is floored at
// passive when the operator chose a passive mode or the engagement itself is
// passive. It overwrites ApprovalGranted/RequestApproval/Audit: the live path has
// no other source for them. A nil receiver wires the same deny-all behaviour.
func (e *Enforcement) Apply(ec capability.EngagementCtx, passiveOnly bool) capability.EngagementCtx {
	if e == nil {
		e = &Enforcement{}
	}
	ec.Authority = e
	ec.RequireAuthority = true
	ec.PassiveOnly = passiveOnly || (e.Engagement != nil && strings.EqualFold(strings.TrimSpace(e.Engagement.Mode), "passive"))
	ec.ApprovalGranted = e.ApprovalGranted
	ec.RequestApproval = e.RequestApproval
	ec.Audit = e.record
	return ec
}

func (e *Enforcement) record(r capability.AuditRecord) {
	if e == nil || e.Audit == nil {
		return
	}
	rec := Record{AuditRecord: r, ScanID: e.ScanID}
	if e.Engagement != nil {
		rec.EngagementID = e.Engagement.ID
	}
	e.Audit.Record(rec)
}

// FileSink appends audit records as JSON lines to one file. It is append-only
// and every record is a single write, so concurrent scans interleave whole lines.
type FileSink struct {
	path string
}

var auditMu sync.Mutex

// AuditPath is where the audit log lives under a data root.
func AuditPath(dataDir string) string {
	if dataDir == "" {
		return filepath.Join("audit", "capability-audit.jsonl")
	}
	return filepath.Join(dataDir, "audit", "capability-audit.jsonl")
}

// NewFileSink returns a sink appending to path.
func NewFileSink(path string) *FileSink { return &FileSink{path: path} }

// Path is the file the sink appends to.
func (f *FileSink) Path() string { return f.path }

// Record appends one line. A write failure is logged, never fatal to the scan —
// the refusal or execution it describes has already happened.
func (f *FileSink) Record(r Record) {
	b, err := json.Marshal(r)
	if err != nil {
		log.Printf("[audit] cannot encode capability audit record: %v", err)
		return
	}
	b = append(b, '\n')
	auditMu.Lock()
	defer auditMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(f.path), 0o700); err != nil {
		log.Printf("[audit] cannot create %s: %v", filepath.Dir(f.path), err)
		return
	}
	fh, err := os.OpenFile(f.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		log.Printf("[audit] cannot open %s: %v", f.path, err)
		return
	}
	defer fh.Close()
	if _, err := fh.Write(b); err != nil {
		log.Printf("[audit] cannot write %s: %v", f.path, err)
	}
}

// MemorySink keeps records in memory (tests, and a UI feed).
type MemorySink struct {
	mu   sync.Mutex
	recs []Record
}

// Record implements Sink.
func (m *MemorySink) Record(r Record) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recs = append(m.recs, r)
}

// Records returns a copy of what was recorded.
func (m *MemorySink) Records() []Record {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Record(nil), m.recs...)
}

// Tee fans a record out to several sinks (nil sinks are skipped).
type Tee []Sink

// Record implements Sink.
func (t Tee) Record(r Record) {
	for _, s := range t {
		if s != nil {
			s.Record(r)
		}
	}
}
