package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// ActionCandidate is a proposed next action surfaced in post-scan chat. It is a
// typed descriptor, never a shell string: the capability (identified by
// CapabilityID) owns the real argv on the execution side, and ArgvPreview is a
// human-readable, placeholder-bearing preview only. Rendering a candidate never
// runs anything — execution happens only when the operator confirms it in the
// attended execution form, which routes through the capability/approval gate
// (see handleCandidateExecute). Candidates are derived server-side from the
// scan's findings, not from chat text, so injected chat content cannot inject a
// candidate.
type ActionCandidate struct {
	Label        string   `json:"label"`
	CapabilityID string   `json:"capability_id"`
	ArgvPreview  []string `json:"argv_preview"`
	Effect       string   `json:"effect"` // read | state-change | exploit
	Mode         string   `json:"mode"`   // active | approval | attended (required execution gate)
	Prereqs      []string `json:"prereqs,omitempty"`
	Target       string   `json:"target"`
}

// capabilityEntry is one row of the server-owned capability catalog. The catalog
// is the single authority for which capabilities exist and what argv each one
// runs: the model and the client can only ever reference an entry by ID, never
// supply argv. deriveArgv builds a preview from the finding's target plus
// angle-bracket placeholders (<iface>, <bssid>, …) whose real values the
// operator fills in the attended form at execute time — not here.
type capabilityEntry struct {
	label      string
	effect     string
	mode       string
	prereqs    []string
	matches    func(v VulnSummary) bool
	deriveArgv func(target string) []string
}

// capabilityCatalogOrder fixes the emission order so the candidate list is
// deterministic (Go map iteration is not).
var capabilityCatalogOrder = []string{
	"web.verify_endpoint",
	"web.sqli_confirm",
	"wifi.wps_pin_bruteforce",
}

// capabilityCatalog is intentionally small and server-owned. Extend it by
// adding a row here; nothing outside this file may introduce a capability or
// its argv. Effect/mode pairs drive how the attended gate treats the action
// (read/active is the lightest; exploit/attended is the heaviest).
var capabilityCatalog = map[string]capabilityEntry{
	"web.verify_endpoint": {
		label:      "Re-verify endpoint (read-only)",
		effect:     "read",
		mode:       "active",
		matches:    func(v VulnSummary) bool { return findingLooksWeb(v) },
		deriveArgv: func(t string) []string { return []string{"curl", "-sS", "-i", t} },
	},
	"web.sqli_confirm": {
		label:      "Confirm SQL injection",
		effect:     "exploit",
		mode:       "approval",
		matches:    func(v VulnSummary) bool { return findingTagged(v, "sqli") || findingCWE(v, "CWE-89") },
		deriveArgv: func(t string) []string { return []string{"sqlmap", "-u", t, "--batch", "--technique=B"} },
	},
	"wifi.wps_pin_bruteforce": {
		label:   "WPS PIN brute-force",
		effect:  "exploit",
		mode:    "attended",
		prereqs: []string{"monitor-mode-capable wireless adapter", "operator physically present"},
		matches: func(v VulnSummary) bool { return findingLooksWPS(v) },
		deriveArgv: func(t string) []string {
			return []string{"reaver", "-i", "<iface>", "-b", "<bssid>", "-c", "<channel>", "-K", "1"}
		},
	},
}

func findingText(v VulnSummary) string {
	return strings.ToLower(strings.Join([]string{v.Title, v.Description, v.Impact, strings.Join(v.Tags, " ")}, " "))
}

func findingTagged(v VulnSummary, tag string) bool {
	tag = strings.ToLower(tag)
	for _, t := range v.Tags {
		if strings.ToLower(strings.TrimSpace(t)) == tag {
			return true
		}
	}
	return false
}

func findingCWE(v VulnSummary, cwe string) bool {
	return strings.EqualFold(strings.TrimSpace(v.CWE), cwe)
}

func findingLooksWeb(v VulnSummary) bool {
	t := strings.ToLower(v.Target + " " + v.Endpoint)
	return strings.Contains(t, "http://") || strings.Contains(t, "https://")
}

func findingLooksWPS(v VulnSummary) bool {
	txt := findingText(v)
	return strings.Contains(txt, "wps") ||
		strings.Contains(txt, "wi-fi protected setup") ||
		strings.Contains(txt, "wifi protected setup") ||
		strings.Contains(txt, "reaver") ||
		strings.Contains(txt, "pixie")
}

// authorizedScopeTokens builds the engagement allowlist from a scan's authorized
// targets. It returns two sets: normalized hosts (for host/subdomain matching of
// URL-shaped targets) and raw lowercased tokens (for non-host identifiers such
// as wireless SSIDs, where a whole line like "HOTEL PINOCCHIO" is one token).
func authorizedScopeTokens(targets, parent string) (hosts map[string]bool, raw map[string]bool) {
	hosts = map[string]bool{}
	raw = map[string]bool{}

	addHost := func(v string) {
		if h := hostForExclusionMatch(v); h != "" {
			hosts[h] = true
		}
	}
	// Whole-line tokens preserve internal spaces (multi-word SSIDs); split only
	// on list separators, not whitespace.
	for _, line := range strings.FieldsFunc(targets, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r'
	}) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		raw[strings.ToLower(line)] = true
		addHost(line)
		// Only a URL/host-shaped line (scheme or a dot) is split on whitespace to
		// extract sub-target hosts, e.g. several URLs on one line. A free-text
		// identifier such as a multi-word SSID ("HOTEL PINOCCHIO") is NOT split,
		// so a single word of it ("HOTEL") never lands in scope.
		if strings.Contains(line, "://") || strings.Contains(line, ".") {
			for _, f := range strings.Fields(line) {
				addHost(f)
			}
		}
	}
	if p := strings.TrimSpace(parent); p != "" {
		raw[strings.ToLower(p)] = true
		addHost(p)
	}
	return hosts, raw
}

// targetInScope reports whether a candidate target falls inside the engagement
// allowlist. It fails closed: an empty target, or one that matches neither a raw
// token nor an authorized host/subdomain, is out of scope.
func targetInScope(target string, hosts, raw map[string]bool) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return false
	}
	if raw[strings.ToLower(target)] {
		return true
	}
	h := hostForExclusionMatch(target)
	if h == "" {
		return false
	}
	if hosts[h] {
		return true
	}
	for a := range hosts {
		if strings.HasSuffix(h, "."+a) {
			return true
		}
	}
	return false
}

// candidateTargetAllowed is the per-candidate scope check used by the prepare and
// execute handlers. Enforcing it at the server (not just the UI) is spec point 5:
// an out-of-scope target is never offered and never prepared/executed.
func candidateTargetAllowed(inst *ScanInstance, target string) bool {
	inst.mu.RLock()
	targets := inst.Targets
	parent := inst.ParentTarget
	inst.mu.RUnlock()
	hosts, raw := authorizedScopeTokens(targets, parent)
	return targetInScope(target, hosts, raw)
}

// deriveCandidates turns a finished scan's findings into scope-filtered action
// candidates. The model is not in the loop: the catalog decides which
// capabilities apply to each finding and owns their argv.
func deriveCandidates(inst *ScanInstance) []ActionCandidate {
	inst.mu.RLock()
	targets := inst.Targets
	parent := inst.ParentTarget
	vulns := append([]VulnSummary(nil), inst.Vulns...)
	inst.mu.RUnlock()

	hosts, raw := authorizedScopeTokens(targets, parent)

	const maxCandidates = 12
	out := make([]ActionCandidate, 0, maxCandidates)
	seen := map[string]bool{}

	for _, v := range vulns {
		target := strings.TrimSpace(v.Target)
		if target == "" {
			target = strings.TrimSpace(v.Endpoint)
		}
		if target == "" || !targetInScope(target, hosts, raw) {
			continue
		}
		for _, id := range capabilityCatalogOrder {
			entry := capabilityCatalog[id]
			if entry.matches == nil || !entry.matches(v) {
				continue
			}
			key := id + "\x00" + strings.ToLower(target)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, ActionCandidate{
				Label:        entry.label,
				CapabilityID: id,
				ArgvPreview:  entry.deriveArgv(target),
				Effect:       entry.effect,
				Mode:         entry.mode,
				Prereqs:      entry.prereqs,
				Target:       target,
			})
			if len(out) >= maxCandidates {
				return out
			}
		}
	}
	return out
}

// chatCandidates resolves the chat instance and returns its scope-filtered
// candidates, but only for a post-scan (non-running) instance — a running scan
// is steered, not proposed to. Returns nil when there is nothing to offer.
func (s *Server) chatCandidates(instanceID string) []ActionCandidate {
	var inst *ScanInstance
	if instanceID != "" {
		s.instancesMu.RLock()
		inst = s.instances[instanceID]
		s.instancesMu.RUnlock()
	}
	if inst == nil {
		inst = s.latestChatInstance()
	}
	if inst == nil {
		return nil
	}
	inst.mu.RLock()
	status := inst.Status
	inst.mu.RUnlock()
	switch status {
	case "finished", "stopped", "paused":
		return deriveCandidates(inst)
	default:
		return nil
	}
}

// --- execution gate ---------------------------------------------------------

// errCapabilityGateUnavailable is returned by the default gate: this build has
// no typed-capability execution gate wired (that lives on the
// capability-interface branch). handleCandidateExecute surfaces it as HTTP 501
// so the attended form degrades honestly instead of pretending to run anything.
var errCapabilityGateUnavailable = errors.New("capability execution gate is not available on this build")

// CapabilityExecRequest is the approved, in-scope execution request handed to
// the gate. It carries no argv: the gate re-derives argv from the catalog by
// CapabilityID and merges the operator's attended-form Params.
type CapabilityExecRequest struct {
	InstanceID   string
	CapabilityID string
	Target       string
	Params       map[string]string
	ApprovedBy   string
}

// CapabilityExecResult is the gate's receipt — where the evidence landed and a
// one-line summary for the event feed.
type CapabilityExecResult struct {
	EvidencePath string `json:"evidence_path,omitempty"`
	Summary      string `json:"summary,omitempty"`
}

// CapabilityGate executes an approved, in-scope capability through the typed
// capability layer, writing evidence and an approval record. The real
// implementation drops in at srv.capabilityGate; until then
// unavailableCapabilityGate denies every call.
type CapabilityGate interface {
	Execute(req CapabilityExecRequest) (CapabilityExecResult, error)
}

type unavailableCapabilityGate struct{}

func (unavailableCapabilityGate) Execute(CapabilityExecRequest) (CapabilityExecResult, error) {
	return CapabilityExecResult{}, errCapabilityGateUnavailable
}

func (s *Server) gate() CapabilityGate {
	if s.capabilityGate != nil {
		return s.capabilityGate
	}
	return unavailableCapabilityGate{}
}

// --- handlers ---------------------------------------------------------------

// handleCandidatePrepare validates a candidate and returns the descriptor that
// pre-fills the attended execution form. It never executes. Spec steps 2 + 5:
// unknown capability → 400, out-of-scope target → 403.
func (s *Server) handleCandidatePrepare(w http.ResponseWriter, r *http.Request, inst *ScanInstance) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		CapabilityID string `json:"capability_id"`
		Target       string `json:"target"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request")
		return
	}
	entry, ok := capabilityCatalog[strings.TrimSpace(req.CapabilityID)]
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "unknown capability")
		return
	}
	target := strings.TrimSpace(req.Target)
	if !candidateTargetAllowed(inst, target) {
		writeJSONError(w, http.StatusForbidden, "target is outside the authorized engagement scope")
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"capability_id":     req.CapabilityID,
		"label":             entry.label,
		"target":            target,
		"argv_preview":      entry.deriveArgv(target),
		"effect":            entry.effect,
		"mode":              entry.mode,
		"prereqs":           entry.prereqs,
		"approval_required": true,
	})
}

// handleCandidateExecute is the single execution seam. It re-checks scope (403)
// and requires an explicit operator approval (400) before calling the gate, so
// those guarantees hold at the HTTP boundary even once the real gate is wired.
// On this build the gate is unavailable, so a valid, approved, in-scope request
// still returns 501 — nothing runs.
func (s *Server) handleCandidateExecute(w http.ResponseWriter, r *http.Request, inst *ScanInstance) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		CapabilityID string            `json:"capability_id"`
		Target       string            `json:"target"`
		Approved     bool              `json:"approved"`
		Params       map[string]string `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if _, ok := capabilityCatalog[strings.TrimSpace(req.CapabilityID)]; !ok {
		writeJSONError(w, http.StatusBadRequest, "unknown capability")
		return
	}
	target := strings.TrimSpace(req.Target)
	if !candidateTargetAllowed(inst, target) {
		writeJSONError(w, http.StatusForbidden, "target is outside the authorized engagement scope")
		return
	}
	if !req.Approved {
		writeJSONError(w, http.StatusBadRequest, "operator approval is required before execution")
		return
	}

	inst.mu.RLock()
	instID := inst.ID
	inst.mu.RUnlock()

	res, err := s.gate().Execute(CapabilityExecRequest{
		InstanceID:   instID,
		CapabilityID: strings.TrimSpace(req.CapabilityID),
		Target:       target,
		Params:       req.Params,
	})
	if errors.Is(err, errCapabilityGateUnavailable) {
		w.WriteHeader(http.StatusNotImplemented)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": "capability execution gate is not available on this build",
			"code":  "capability_gate_unavailable",
		})
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"executed": true,
		"result":   res,
	})
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
