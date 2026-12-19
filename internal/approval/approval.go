// Package approval is the runtime approval queue for intrusive capabilities in a
// running engagement. The capability gate already refuses an approval-required
// action unless EngagementCtx.ApprovalGranted(capID, target) returns true; today
// that hook is either nil (fail-closed refuse) or a fixed bool decided at launch.
// This queue lets an operator approve or deny a specific (engagement, capability,
// target) request OUT OF BAND while the engagement runs, and exposes the
// IsApproved predicate the hook consults.
//
// It fails closed: a request that is absent, pending, denied or expired is NOT
// approved. Approval is scoped to one capability on one target in one
// engagement, so approving one action never widens to another.
package approval

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// State is an approval request's lifecycle.
type State string

const (
	StatePending  State = "pending"
	StateApproved State = "approved"
	StateDenied   State = "denied"
	StateExpired  State = "expired"
)

// Request is one operator decision point: a capability wants to act on a target
// in an engagement and needs explicit human approval first.
type Request struct {
	ID           string    `json:"id"`
	EngagementID string    `json:"engagement_id"`
	CapabilityID string    `json:"capability_id"`
	ToolName     string    `json:"tool_name,omitempty"`
	Target       string    `json:"target"`
	Effect       string    `json:"effect,omitempty"` // the capability's effect class, for the operator
	Reason       string    `json:"reason,omitempty"` // why approval is required
	State        State     `json:"state"`
	RequestedAt  time.Time `json:"requested_at"`
	DecidedAt    time.Time `json:"decided_at,omitempty"`
	DecidedBy    string    `json:"decided_by,omitempty"`
	Note         string    `json:"note,omitempty"`

	// The fields below describe a held call that is not a typed capability: a
	// request tool, the scan's browser or a shell command (internal/enforce,
	// effect.go). They are for the operator who decides; the key that an approval
	// is matched on stays (EngagementID, CapabilityID, Target), and for such a
	// call Target is the approval's whole reach, written out ("http_request POST
	// lab.example:443").

	// Kind says which door asked: "request", "browser" or "shell". Empty is a
	// typed capability.
	Kind string `json:"kind,omitempty"`
	// Method is the HTTP method, the browser action or the program.
	Method string `json:"method,omitempty"`
	// Destination is the host (and port) the approval covers. Empty means the
	// call names none of its own (an action on the page the browser has open).
	Destination string `json:"destination,omitempty"`
	// Detail is the call that asked, with secrets masked: the first one only,
	// because one approval covers every later call with the same reach.
	Detail string `json:"detail,omitempty"`
}

func key(engagementID, capID, target string) string {
	return engagementID + "\x00" + capID + "\x00" + target
}

func (r *Request) key() string { return key(r.EngagementID, r.CapabilityID, r.Target) }

// Queue is a thread-safe approval store persisted to one JSON file.
type Queue struct {
	mu   sync.Mutex
	path string
	reqs map[string]*Request // keyed by Request.ID
	ttl  time.Duration       // pending requests older than this are treated as expired (0 = no expiry)
}

// Open loads (or starts) a queue at path. A missing file yields an empty queue.
// ttl bounds how long a pending request stays actionable; 0 disables expiry.
func Open(path string, ttl time.Duration) (*Queue, error) {
	q := &Queue{path: path, reqs: map[string]*Request{}, ttl: ttl}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return q, nil
		}
		return nil, err
	}
	var list []*Request
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("approval: parse %s: %w", path, err)
	}
	for _, r := range list {
		q.reqs[r.ID] = r
	}
	return q, nil
}

// DefaultPath is where the queue lives under a data root.
func DefaultPath(dataDir string) string {
	if dataDir == "" {
		return "approvals.json"
	}
	return filepath.Join(dataDir, "approvals.json")
}

// Enqueue records a new pending request and returns it. If an identical request
// (same engagement, capability, target) is already pending, that existing one is
// returned instead of creating a duplicate — so a model retrying the same action
// does not spam the operator.
func (q *Queue) Enqueue(r Request) (*Request, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.expireLocked()
	for _, ex := range q.reqs {
		if ex.State == StatePending && ex.key() == key(r.EngagementID, r.CapabilityID, r.Target) {
			return ex, nil
		}
	}
	r.State = StatePending
	r.RequestedAt = time.Now()
	if strings.TrimSpace(r.ID) == "" {
		r.ID = fmt.Sprintf("appr-%d", time.Now().UnixNano())
	}
	cp := r
	q.reqs[r.ID] = &cp
	return &cp, q.saveLocked()
}

// Decide approves or denies a request by id. It is a no-op error if the request
// is missing or already decided (you cannot flip a decision silently).
func (q *Queue) Decide(id string, approve bool, by, note string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.expireLocked()
	r, ok := q.reqs[id]
	if !ok {
		return fmt.Errorf("approval: request %q not found", id)
	}
	if r.State != StatePending {
		return fmt.Errorf("approval: request %q already %s", id, r.State)
	}
	if approve {
		r.State = StateApproved
	} else {
		r.State = StateDenied
	}
	r.DecidedAt = time.Now()
	r.DecidedBy = by
	r.Note = note
	return q.saveLocked()
}

// IsApproved is the predicate the capability hook consults. It is true ONLY when
// a matching request for this engagement+capability+target is in the Approved
// state (and not expired). Everything else — pending, denied, expired, absent —
// is false. This is the fail-closed runtime gate.
func (q *Queue) IsApproved(engagementID, capID, target string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.expireLocked()
	want := key(engagementID, capID, target)
	for _, r := range q.reqs {
		if r.State == StateApproved && r.key() == want {
			return true
		}
	}
	return false
}

// Decided returns the request an operator decided, in the given state
// (StateApproved or StateDenied), for exactly this engagement, capability and
// target: the most recent one when several exist. It never makes anything run
// (IsApproved stays the predicate a gate consults). A caller uses it to name
// the decision in a refusal or an audit record, and to tell "an operator said
// no" from "nobody has answered yet".
func (q *Queue) Decided(engagementID, capID, target string, state State) (*Request, bool) {
	if state != StateApproved && state != StateDenied {
		return nil, false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.expireLocked()
	want := key(engagementID, capID, target)
	var found *Request
	for _, r := range q.reqs {
		if r.State == state && r.key() == want && (found == nil || r.DecidedAt.After(found.DecidedAt)) {
			found = r
		}
	}
	if found == nil {
		return nil, false
	}
	cp := *found
	return &cp, true
}

// Pending returns the pending requests for an engagement, oldest first. An empty
// engagementID returns pending requests across all engagements.
func (q *Queue) Pending(engagementID string) []*Request {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.expireLocked()
	var out []*Request
	for _, r := range q.reqs {
		if r.State != StatePending {
			continue
		}
		if engagementID != "" && r.EngagementID != engagementID {
			continue
		}
		cp := *r
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RequestedAt.Before(out[j].RequestedAt) })
	return out
}

// ExpirePending expires every request of one engagement that is still pending,
// and returns how many it expired. It is for a scan that has ended: nobody is
// left to repeat the calls it had waiting, so an operator should not be asked
// about them any more, and an answer given later must not count. note says why
// (it is stored on each request). Decided requests are not touched: an approval
// or a denial stays what the operator made it. An empty engagementID expires
// nothing; it never means "all".
func (q *Queue) ExpirePending(engagementID, note string) (int, error) {
	if strings.TrimSpace(engagementID) == "" {
		return 0, nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.expireLocked()
	n := 0
	for _, r := range q.reqs {
		if r.State != StatePending || r.EngagementID != engagementID {
			continue
		}
		r.State = StateExpired
		r.DecidedAt = time.Now()
		if r.Note == "" {
			r.Note = note
		}
		n++
	}
	if n == 0 {
		return 0, nil
	}
	return n, q.saveLocked()
}

// Get returns a copy of a request by id.
func (q *Queue) Get(id string) (*Request, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	r, ok := q.reqs[id]
	if !ok {
		return nil, false
	}
	cp := *r
	return &cp, true
}

// expireLocked flips stale pending requests to Expired. Caller holds the lock.
func (q *Queue) expireLocked() {
	if q.ttl <= 0 {
		return
	}
	cutoff := time.Now().Add(-q.ttl)
	changed := false
	for _, r := range q.reqs {
		if r.State == StatePending && r.RequestedAt.Before(cutoff) {
			r.State = StateExpired
			r.DecidedAt = time.Now()
			changed = true
		}
	}
	if changed {
		_ = q.saveLocked()
	}
}

func (q *Queue) saveLocked() error {
	if q.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(q.path), 0o755); err != nil {
		return err
	}
	list := make([]*Request, 0, len(q.reqs))
	for _, r := range q.reqs {
		list = append(list, r)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].RequestedAt.Before(list[j].RequestedAt) })
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := q.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, q.path)
}
