package web

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/approval"
	"github.com/xalgord/xalgorix/v4/internal/capability"
	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/enforce"
	"github.com/xalgord/xalgorix/v4/internal/engagement"
	"github.com/xalgord/xalgorix/v4/internal/scopeguard"
)

// Hermetic by construction: every target is a non-resolvable ".invalid" name, DNS
// is stubbed, and the only executor used is a fake. Nothing here sends a packet
// to a real host.

func stubNoDNS(t *testing.T) {
	t.Helper()
	prev := scopeguard.SetLookupHost(func(string) ([]string, error) { return nil, errors.New("no such host") })
	t.Cleanup(func() { scopeguard.SetLookupHost(prev) })
}

func postScan(t *testing.T, s *Server, body string, machine bool) (int, map[string]string, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/scan", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if machine {
		req = req.WithContext(context.WithValue(req.Context(), machineCallerKey{}, true))
	}
	rr := httptest.NewRecorder()
	s.handleScan(rr, req)
	var resp map[string]string
	_ = json.Unmarshal(rr.Body.Bytes(), &resp)
	return rr.Code, resp, rr.Body.String()
}

func TestPlanScanEngagementValidation(t *testing.T) {
	auth := func(by, att string) *ScanAuthorization { return &ScanAuthorization{AuthorizedBy: by, Attestation: att} }
	base := ScanRequest{Targets: []string{"lab.invalid"}, ScanMode: "single"}

	if p, err := planScanEngagement(base, nil); p != nil || err != nil {
		t.Fatalf("no authorization must plan nothing and not error: %v %v", p, err)
	}

	bad := map[string]ScanRequest{
		"blank authorizer":     {Targets: base.Targets, Authorization: auth("  ", "RoE-1")},
		"blank attestation":    {Targets: base.Targets, Authorization: auth("ops", "\t\n")},
		"both blank":           {Targets: base.Targets, Authorization: auth("", "")},
		"authorizer too long":  {Targets: base.Targets, Authorization: auth(strings.Repeat("a", maxAuthorizedByLen+1), "RoE-1")},
		"attestation too long": {Targets: base.Targets, Authorization: auth("ops", strings.Repeat("a", maxAttestationLen+1))},
		"saved scan":           {Targets: base.Targets, SaveOnly: true, Authorization: auth("ops", "RoE-1")},
		"no target to scope":   {Targets: []string{"", "  "}, Authorization: auth("ops", "RoE-1")},
	}
	for name, req := range bad {
		if p, err := planScanEngagement(req, nil); err == nil || p != nil {
			t.Errorf("%s: want an error and no plan, got plan=%v err=%v", name, p, err)
		}
	}

	req := base
	req.Name = "  Quarterly lab test "
	req.SpecialistMode = " ACTIVE "
	req.Specialists = []string{"B"}
	req.Authorization = auth(" ops\nlead ", "RoE-42\x00 /JIRA-1")
	p, err := planScanEngagement(req, nil)
	if err != nil || p == nil {
		t.Fatalf("valid authorization: %v %v", p, err)
	}
	if p.authorizedBy != "ops lead" || p.attestation != "RoE-42 /JIRA-1" || p.name != "Quarterly lab test" ||
		p.mode != "active" || p.origin != "operator" || !reflect.DeepEqual(p.disciplines, []string{"B"}) {
		t.Fatalf("plan = %+v", p)
	}
	req.MachineOrigin = true
	if p, _ := planScanEngagement(req, nil); p.origin != "machine" {
		t.Fatalf("a machine-token launch must be recorded as machine origin, got %q", p.origin)
	}
}

func TestScopeFromScanRequest(t *testing.T) {
	cases := []struct {
		name        string
		req         ScanRequest
		cfg         *config.Config
		wantTargets []string
		wantExclude []string
	}{
		{"single scan is exactly that host", ScanRequest{Targets: []string{"https://app.example.com/x"}, ScanMode: "single"}, nil,
			[]string{"https://app.example.com/x"}, nil},
		{"single scan on a bare domain stays that host only", ScanRequest{Targets: []string{"example.com"}, ScanMode: "single"}, nil,
			[]string{"example.com"}, nil},
		{"non-single bare registrable domain is domain-level (as the agent reads it)", ScanRequest{Targets: []string{"example.com"}}, nil,
			[]string{"example.com", "domain:example.com"}, nil},
		{"a pinned port stays pinned", ScanRequest{Targets: []string{"example.com:8443"}}, nil,
			[]string{"example.com:8443"}, nil},
		{"an explicit subdomain stays that host", ScanRequest{Targets: []string{"app.example.com"}}, nil,
			[]string{"app.example.com"}, nil},
		{"an address stays that address", ScanRequest{Targets: []string{"203.0.113.7"}, ScanMode: "wildcard"}, nil,
			[]string{"203.0.113.7"}, nil},
		{"wildcard covers its authorized root", ScanRequest{Targets: []string{"*.example.com"}, ScanMode: "wildcard"}, nil,
			[]string{"*.example.com", "domain:example.com"}, nil},
		{"wildcard on a subdomain covers the registrable root it enumerates", ScanRequest{Targets: []string{"app.example.com"}, ScanMode: "wildcard"}, nil,
			[]string{"app.example.com", "domain:example.com"}, nil},
		{"duplicates and blanks collapse", ScanRequest{Targets: []string{"", " example.com ", "EXAMPLE.com"}}, nil,
			[]string{"example.com", "domain:example.com"}, nil},
		{"wildcard exclusions: server default first, per-scan next, explicit targets never excluded",
			ScanRequest{Targets: []string{"app.example.com"}, ScanMode: "wildcard", ExcludeSubdomains: []string{"staging", "dev-*", "app"}},
			&config.Config{WildcardExclude: []string{"internal"}},
			[]string{"app.example.com", "domain:example.com"}, []string{"internal", "staging", "dev-*"}},
		{"exclusions only apply to wildcard scans", ScanRequest{Targets: []string{"example.com"}, ScanMode: "single", ExcludeSubdomains: []string{"staging"}}, nil,
			[]string{"example.com"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := scopeFromScanRequest(tc.req, tc.cfg)
			if !reflect.DeepEqual(got.Targets, tc.wantTargets) || !reflect.DeepEqual(got.Exclude, tc.wantExclude) {
				t.Fatalf("scope = targets %q exclude %q, want targets %q exclude %q", got.Targets, got.Exclude, tc.wantTargets, tc.wantExclude)
			}
		})
	}

	// The derived scope means what it says once the engagement matcher reads it.
	sc := scopeFromScanRequest(ScanRequest{Targets: []string{"*.example.com"}, ScanMode: "wildcard", ExcludeSubdomains: []string{"staging"}}, nil)
	for target, want := range map[string]bool{
		"example.com": true, "api.example.com": true, "a.b.example.com": true,
		"api.staging.example.com": false, "evilexample.com": false, "example.org": false,
	} {
		if got := sc.Contains(target).In; got != want {
			t.Errorf("wildcard scope contains(%s) = %v, want %v", target, got, want)
		}
	}
	single := scopeFromScanRequest(ScanRequest{Targets: []string{"https://app.example.com"}, ScanMode: "single"}, nil)
	if single.Contains("api.example.com").In || !single.Contains("app.example.com:8443").In {
		t.Error("a single-target scope is that host only (any port)")
	}
}

func TestEngagementIDForScan(t *testing.T) {
	slug := randomSlug()
	if got := engagementIDForScan(slug); got != "eng-"+slug {
		t.Fatalf("random slug id = %q", got)
	}
	// Caller-chosen dispatch ids that the store's file-name sanitizer would
	// collapse onto each other must still get distinct engagements.
	ids := map[string]string{}
	for _, d := range []string{"Dispatch_ID_ABCDEFGHIJ", "dispatch-id-abcdefghij", strings.Repeat("x", 90) + "a", strings.Repeat("x", 90) + "b"} {
		id := engagementIDForScan(d)
		if other, dup := ids[id]; dup {
			t.Fatalf("%q and %q share engagement id %q", d, other, id)
		}
		ids[id] = d
		if len(id) > 60 || strings.ToLower(id) != id {
			t.Fatalf("engagement id %q is not a stable file name", id)
		}
	}
}

func TestHandleScanRecordsAuthorizationAsEngagement(t *testing.T) {
	stubNoDNS(t)
	s := newTestServer(t, nil)
	bestEffortDataDir(t, s)

	body := `{"targets":["http://lab.invalid"],"scan_mode":"single","specialists":["B"],"specialist_mode":"active",
		"authorization":{"authorized_by":"Dana Ops","attestation":"RoE-2026-17 / CHG-4412"}}`
	code, resp, raw := postScan(t, s, body, false)
	if code != http.StatusOK || resp["instance_id"] == "" {
		t.Fatalf("launch: %d %s", code, raw)
	}
	id := resp["instance_id"]

	eng, err := s.engagementStore().Get(engagementIDForScan(id))
	if err != nil {
		t.Fatalf("the launch must persist an engagement: %v", err)
	}
	if !eng.Operational() || eng.Status != engagement.StatusActive {
		t.Fatalf("engagement is not operational: %+v", eng)
	}
	if eng.Authorization.AuthorizedBy != "Dana Ops" || eng.Authorization.Attestation != "RoE-2026-17 / CHG-4412" || eng.Authorization.GrantedAt.IsZero() {
		t.Fatalf("authorization = %+v", eng.Authorization)
	}
	if !reflect.DeepEqual(eng.Scope.Targets, []string{"http://lab.invalid"}) || !reflect.DeepEqual(eng.ScanIDs, []string{id}) ||
		eng.Mode != "active" || eng.Origin != "operator" || !reflect.DeepEqual(eng.Disciplines, []string{"B"}) {
		t.Fatalf("engagement = %+v", eng)
	}

	// The scan session resolves exactly this engagement by instance id.
	enf := s.scanEnforcement(id)
	if enf.Engagement == nil || enf.Engagement.ID != eng.ID || !enf.Engagement.Operational() || enf.ScanID != id {
		t.Fatalf("scanEnforcement did not resolve the scan's engagement: %+v", enf)
	}
}

func TestHandleScanMachineOriginIsRecordedNotElevated(t *testing.T) {
	stubNoDNS(t)
	s := newTestServer(t, nil)
	bestEffortDataDir(t, s)
	body := `{"targets":["http://lab.invalid"],"scan_mode":"single","authorization":{"authorized_by":"ci-bot","attestation":"PIPELINE-9"}}`
	code, resp, raw := postScan(t, s, body, true)
	if code != http.StatusOK {
		t.Fatalf("launch: %d %s", code, raw)
	}
	eng, err := s.engagementStore().Get(engagementIDForScan(resp["instance_id"]))
	if err != nil || eng.Origin != "machine" {
		t.Fatalf("a machine launch must be recorded as such: %+v %v", eng, err)
	}
}

func TestHandleScanRejectsUnusableAuthorization(t *testing.T) {
	stubNoDNS(t)
	s := newTestServer(t, nil)
	bestEffortDataDir(t, s)
	for name, body := range map[string]string{
		"missing attestation": `{"targets":["http://lab.invalid"],"authorization":{"authorized_by":"ops"}}`,
		"empty object":        `{"targets":["http://lab.invalid"],"authorization":{}}`,
		"saved scan":          `{"targets":["http://lab.invalid"],"save_only":true,"authorization":{"authorized_by":"ops","attestation":"RoE-1"}}`,
	} {
		code, _, raw := postScan(t, s, body, false)
		if code != http.StatusBadRequest || !strings.Contains(strings.ToLower(raw), "authoriz") {
			t.Errorf("%s: status %d body %q, want a 400 that names the authorization", name, code, raw)
		}
	}
	if entries, _ := os.ReadDir(filepath.Join(s.dataDir, "engagements")); len(entries) != 0 {
		t.Fatalf("a rejected launch must not leave engagements behind: %v", entries)
	}
}

// A launch with NO authorization still runs (passive capabilities need none), but
// it is not authorized: no engagement exists for it.
func TestHandleScanWithoutAuthorizationHasNoEngagement(t *testing.T) {
	stubNoDNS(t)
	s := newTestServer(t, nil)
	bestEffortDataDir(t, s)
	code, resp, raw := postScan(t, s, `{"targets":["http://lab.invalid"],"scan_mode":"single","specialists":["B"],"specialist_mode":"active"}`, false)
	if code != http.StatusOK {
		t.Fatalf("launch: %d %s", code, raw)
	}
	enf := s.scanEnforcement(resp["instance_id"])
	if enf.Engagement != nil {
		t.Fatalf("a scan launched without authorization must have no engagement: %+v", enf.Engagement)
	}
}

// A reused caller-chosen dispatch id must not inherit an earlier launch's
// authorization.
func TestCommitScanEngagementRetiresAStaleEngagement(t *testing.T) {
	s := newTestServer(t, nil)
	plan := &scanEngagementPlan{authorizedBy: "ops", attestation: "RoE-1", name: "old",
		scope: engagement.Scope{Targets: []string{"lab.invalid"}}, origin: "operator"}
	if err := s.commitScanEngagement(plan, "reused-dispatch-id-0001"); err != nil {
		t.Fatal(err)
	}
	if enf := s.scanEnforcement("reused-dispatch-id-0001"); enf.Engagement == nil || !enf.Engagement.Operational() {
		t.Fatal("control: the first launch is authorized")
	}

	// Same id, new launch, no authorization.
	if err := s.commitScanEngagement(nil, "reused-dispatch-id-0001"); err != nil {
		t.Fatal(err)
	}
	enf := s.scanEnforcement("reused-dispatch-id-0001")
	if enf.Engagement != nil && enf.Engagement.Operational() {
		t.Fatalf("a reused id must not inherit the old authorization: %+v", enf.Engagement)
	}
	// ...and one with a fresh authorization replaces it.
	plan2 := &scanEngagementPlan{authorizedBy: "ops2", attestation: "RoE-2", name: "new",
		scope: engagement.Scope{Targets: []string{"other.invalid"}}, origin: "operator"}
	if err := s.commitScanEngagement(plan2, "reused-dispatch-id-0001"); err != nil {
		t.Fatal(err)
	}
	enf = s.scanEnforcement("reused-dispatch-id-0001")
	if enf.Engagement == nil || !enf.Engagement.Operational() || enf.Engagement.Authorization.AuthorizedBy != "ops2" || enf.Engagement.Scope.Targets[0] != "other.invalid" {
		t.Fatalf("the new authorization must replace the old one: %+v", enf.Engagement)
	}
}

func TestScanEnforcementResolution(t *testing.T) {
	s := newTestServer(t, nil)
	store := s.engagementStore()

	if enf := s.scanEnforcement(""); enf.Engagement != nil || enf.Audit == nil || enf.Approvals == nil {
		t.Fatalf("blank instance: %+v", enf)
	}
	if enf := s.scanEnforcement("nope"); enf.Engagement != nil {
		t.Fatal("an unknown scan has no engagement")
	}

	// A record under the scan's id that does not list the scan authorizes nothing.
	e := &engagement.Engagement{ID: engagementIDForScan("scan-a"), Name: "n", Scope: engagement.Scope{Targets: []string{"lab.invalid"}},
		Authorization: &engagement.Authorization{AuthorizedBy: "ops", Attestation: "RoE-1"}, ScanIDs: []string{"someone-else"}}
	if err := e.Activate(); err != nil {
		t.Fatal(err)
	}
	if err := store.Create(e); err != nil {
		t.Fatal(err)
	}
	if enf := s.scanEnforcement("scan-a"); enf.Engagement != nil {
		t.Fatal("a record that does not list the scan must be ignored")
	}

	// Once it lists the scan it applies — until it is completed, when it explains
	// why it no longer authorizes.
	e.AddScan("scan-a")
	_ = store.Save(e)
	if enf := s.scanEnforcement("scan-a"); enf.Engagement == nil || !enf.Engagement.Operational() {
		t.Fatalf("listed engagement: %+v", enf.Engagement)
	}
	e.Status = engagement.StatusCompleted
	_ = store.Save(e)
	enf := s.scanEnforcement("scan-a")
	ok, why := enf.Authorize(mustCapability(t, "network.port_scan"), "lab.invalid")
	if ok || !strings.Contains(why, "is completed, not active") {
		t.Fatalf("a completed engagement must refuse and say why: ok=%v %q", ok, why)
	}

	if want := filepath.Join(s.dataDir, "audit", "capability-audit.jsonl"); enforce.AuditPath(s.dataDir) != want {
		t.Fatalf("audit path = %q, want %q", enforce.AuditPath(s.dataDir), want)
	}
}

func mustCapability(t *testing.T, id string) *capability.Capability {
	t.Helper()
	c, ok := capability.ByID(id)
	if !ok {
		t.Fatalf("capability %s missing", id)
	}
	return c
}

type countingExec struct{ n int }

func (c *countingExec) run(string, []string) (capability.ExecResult, error) {
	c.n++
	return capability.ExecResult{Output: "Total: 0 (CRITICAL: 0, HIGH: 0)"}, nil
}

// The whole chain, launch to audit file: an active scan against an
// out-of-scope target is refused at execution with a reason and an audit entry;
// the in-scope target runs; a passive capability on the same scan runs; and a
// scan launched with no authorization is refused for the same in-scope target.
func TestLaunchToGateEndToEnd(t *testing.T) {
	stubNoDNS(t)
	s := newTestServer(t, nil)
	bestEffortDataDir(t, s)

	_, authorized, raw := postScan(t, s, `{"targets":["lab.invalid"],"scan_mode":"single","specialists":["B"],"specialist_mode":"active",
		"authorization":{"authorized_by":"ops","attestation":"RoE-1"}}`, false)
	if authorized["instance_id"] == "" {
		t.Fatalf("launch failed: %s", raw)
	}
	_, anonymous, raw := postScan(t, s, `{"targets":["lab.invalid"],"scan_mode":"single","specialists":["B"],"specialist_mode":"active"}`, false)
	if anonymous["instance_id"] == "" {
		t.Fatalf("launch failed: %s", raw)
	}

	run := func(instanceID, capID string, args map[string]string, ex *countingExec) capability.RunResult {
		enf := s.scanEnforcement(instanceID)
		enf.LocalGuard = func(string) bool { return false }
		ec := enf.Apply(capability.EngagementCtx{ContextID: "ctx-" + instanceID}, false)
		return capability.Run(mustCapability(t, capID), args, ec, ex.run)
	}

	ex := &countingExec{}
	if rr := run(authorized["instance_id"], "network.port_scan", map[string]string{"host": "lab.invalid"}, ex); rr.Status != capability.StatusClean || ex.n != 1 {
		t.Fatalf("authorized + in scope: %v calls=%d (%s)", rr.Status, ex.n, rr.Decision.Reason)
	}
	rr := run(authorized["instance_id"], "network.port_scan", map[string]string{"host": "other.invalid"}, ex)
	if rr.Status != capability.StatusRefused || !strings.Contains(rr.Decision.Reason, "outside the authorized scope") || ex.n != 1 {
		t.Fatalf("authorized + OUT of scope must be refused: %v calls=%d %q", rr.Status, ex.n, rr.Decision.Reason)
	}
	rr = run(anonymous["instance_id"], "network.port_scan", map[string]string{"host": "lab.invalid"}, ex)
	if rr.Status != capability.StatusRefused || !strings.Contains(rr.Decision.Reason, "no authorized engagement") || ex.n != 1 {
		t.Fatalf("unauthorized scan, same target: %v calls=%d %q", rr.Status, ex.n, rr.Decision.Reason)
	}
	if rr := run(anonymous["instance_id"], "container.image_scan", map[string]string{"image": "alpine:3.19"}, ex); rr.Status != capability.StatusClean || ex.n != 2 {
		t.Fatalf("passive capability on the unauthorized scan must still run: %v calls=%d", rr.Status, ex.n)
	}

	// The audit file has one line per call, refusals included.
	f, err := os.Open(enforce.AuditPath(s.dataDir))
	if err != nil {
		t.Fatalf("no audit log: %v", err)
	}
	defer f.Close()
	var recs []enforce.Record
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r enforce.Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("audit line is not JSON: %v", err)
		}
		recs = append(recs, r)
	}
	if len(recs) != 4 {
		t.Fatalf("audit lines = %d, want 4: %+v", len(recs), recs)
	}
	if r := recs[1]; r.Status != "refused" || r.Target != "other.invalid" || r.EngagementID != engagementIDForScan(authorized["instance_id"]) || r.ScanID != authorized["instance_id"] {
		t.Fatalf("out-of-scope refusal audit: %+v", r)
	}
	if r := recs[2]; r.Status != "refused" || r.EngagementID != "" || r.ScanID != anonymous["instance_id"] {
		t.Fatalf("unauthorized refusal audit: %+v", r)
	}
	if r := recs[3]; r.Status != "clean" || !r.Executed || r.Capability != "container.image_scan" {
		t.Fatalf("passive execution audit: %+v", r)
	}
}

func TestApprovalsAPI(t *testing.T) {
	s := newTestServer(t, nil)
	q := s.approvalQueue()
	if q == nil {
		t.Fatal("approval queue did not open")
	}
	req, err := q.Enqueue(approval.Request{EngagementID: "eng-1", CapabilityID: "web.sqli_probe", ToolName: "web_sqli_probe", Target: "http://lab.invalid/", Effect: "mutating", Reason: "mutating action requires explicit approval"})
	if err != nil {
		t.Fatal(err)
	}

	do := func(h http.HandlerFunc, method, path, body string, machine bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if machine {
			r = r.WithContext(context.WithValue(r.Context(), machineCallerKey{}, true))
		}
		w := httptest.NewRecorder()
		h(w, r)
		return w
	}

	// List.
	w := do(s.handleApprovals, http.MethodGet, "/api/approvals", "", false)
	var list struct {
		Pending []approval.Request `json:"pending"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &list) != nil || len(list.Pending) != 1 || list.Pending[0].ID != req.ID || list.Pending[0].Target != "http://lab.invalid/" {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	if w := do(s.handleApprovals, http.MethodGet, "/api/approvals?engagement=eng-other", "", false); !strings.Contains(w.Body.String(), `"pending":null`) && !strings.Contains(w.Body.String(), `"pending":[]`) {
		t.Fatalf("filter by engagement: %s", w.Body.String())
	}
	if w := do(s.handleApprovals, http.MethodPost, "/api/approvals", "", false); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST list: %d", w.Code)
	}

	// A machine token can neither list nor decide.
	if w := do(s.handleApprovals, http.MethodGet, "/api/approvals", "", true); w.Code != http.StatusForbidden {
		t.Fatalf("machine list: %d", w.Code)
	}
	decideBody := `{"id":"` + req.ID + `","approve":true,"note":"lab only"}`
	if w := do(s.handleApprovalDecide, http.MethodPost, "/api/approvals/decide", decideBody, true); w.Code != http.StatusForbidden {
		t.Fatalf("machine decide: %d", w.Code)
	}
	if q.IsApproved("eng-1", "web.sqli_probe", "http://lab.invalid/") {
		t.Fatal("a machine caller approved something")
	}
	if machineTokenPathAllowed("/api/approvals") || machineTokenPathAllowed("/api/approvals/decide") {
		t.Fatal("the approval routes must be on the machine-token denylist")
	}

	// Malformed requests.
	for name, body := range map[string]string{"not json": `{`, "no id": `{"approve":true}`, "no verdict": `{"id":"` + req.ID + `"}`} {
		if w := do(s.handleApprovalDecide, http.MethodPost, "/api/approvals/decide", body, false); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if w := do(s.handleApprovalDecide, http.MethodPost, "/api/approvals/decide", `{"id":"appr-nope","approve":true}`, false); w.Code != http.StatusNotFound {
		t.Errorf("unknown id: %d", w.Code)
	}
	if w := do(s.handleApprovalDecide, http.MethodGet, "/api/approvals/decide", "", false); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET decide: %d", w.Code)
	}

	// An operator approves; the gate's predicate now says yes, for exactly that call.
	w = do(s.handleApprovalDecide, http.MethodPost, "/api/approvals/decide", decideBody, false)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"approved"`) {
		t.Fatalf("decide: %d %s", w.Code, w.Body.String())
	}
	if !q.IsApproved("eng-1", "web.sqli_probe", "http://lab.invalid/") || q.IsApproved("eng-1", "web.sqli_probe", "http://other.invalid/") {
		t.Fatal("approval must hold for exactly that engagement/capability/target")
	}
	// A decision cannot be flipped.
	if w := do(s.handleApprovalDecide, http.MethodPost, "/api/approvals/decide", `{"id":"`+req.ID+`","approve":false}`, false); w.Code != http.StatusConflict {
		t.Fatalf("flipping a decision: %d", w.Code)
	}
	if !q.IsApproved("eng-1", "web.sqli_probe", "http://lab.invalid/") {
		t.Fatal("the decision was flipped")
	}
}

// The authorization state is system state: the data-dir delete endpoint must be
// unable to wipe it, and the routes must be on the dashboard route list.
func TestAuthorizationStateIsProtectedAndRoutesRegistered(t *testing.T) {
	for _, name := range []string{"engagements", "approvals.json", "audit", "Engagements", "AUDIT"} {
		if !reservedTopLevelEntry(name) {
			t.Errorf("%q must be a reserved top-level data-dir entry", name)
		}
	}
	have := map[string]bool{}
	for _, r := range dashboardRoutes {
		have[r] = true
	}
	for _, r := range []string{"/api/approvals", "/api/approvals/decide"} {
		if !have[r] {
			t.Errorf("%s is missing from dashboardRoutes", r)
		}
	}
}

// pendingScanRun registers a scan run for id that has not been admitted yet,
// with an engagement of its own and one approval request waiting in the queue.
func pendingScanRun(t *testing.T, s *Server, id, dir string) (*multiScanRun, *approval.Request) {
	t.Helper()
	writeScanRecord(t, s.dataDir, filepath.Join("lab.invalid", "2026-12-19", dir), ScanRecord{
		ID: dir, InstanceID: id, Target: "http://lab.invalid",
		StartedAt: "2026-12-19T10:00:00Z", Status: "paused", StopReason: "user_paused",
	})
	s.rebuildInstancesFromDisk()
	paused := s.instances[id]
	req, ok, reason := s.scanRequestForPausedInstance(id, paused)
	if !ok {
		t.Fatalf("resume request refused: %s", reason)
	}
	req.resumeReplaces = paused
	run, err := s.registerMultiScan(req, id)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	plan := &scanEngagementPlan{authorizedBy: "ops", attestation: "RoE-1", name: "lab",
		scope: engagement.Scope{Targets: []string{"lab.invalid"}}, origin: "operator"}
	if err := s.commitScanEngagement(plan, id); err != nil {
		t.Fatal(err)
	}
	pending, err := s.approvalQueue().Enqueue(approval.Request{
		EngagementID: engagementIDForScan(id), CapabilityID: enforce.RequestHTTPID, ToolName: "http_request",
		Target: "http_request POST lab.invalid:80", Kind: enforce.HoldRequest, Method: "POST", Destination: "lab.invalid:80",
	})
	if err != nil {
		t.Fatal(err)
	}
	return run, pending
}

// Follow-up 6 of the integrated hand-over: a pending approval request used to
// outlive its scan (for the 24 h the queue keeps one actionable). When a scan
// ends, what it left pending is expired: it leaves the operator's list, and an
// answer given afterwards is refused. Another scan's requests and the
// operator's own decisions are not touched.
func TestScanEndExpiresItsPendingApprovals(t *testing.T) {
	stubNoDNS(t)
	s := newTestServer(t, nil)
	const id = "550e8400e29b41d4a716446655440301"
	run, pending := pendingScanRun(t, s, id, "lab.invalid_ended")
	q := s.approvalQueue()

	// An approval the operator gave this scan, and a request of another scan.
	approved, err := q.Enqueue(approval.Request{EngagementID: engagementIDForScan(id), CapabilityID: enforce.RequestHTTPID, Target: "send_request POST lab.invalid:80"})
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Decide(approved.ID, true, "dashboard-operator", ""); err != nil {
		t.Fatal(err)
	}
	other, err := q.Enqueue(approval.Request{EngagementID: engagementIDForScan("another-scan"), CapabilityID: enforce.RequestHTTPID, Target: "http_request POST lab.invalid:80"})
	if err != nil {
		t.Fatal(err)
	}

	// The scan is stopped and its run exits.
	if rr := postInstanceAction(t, s, id, "stop", false); rr.Code != http.StatusOK {
		t.Fatalf("stop: code=%d body=%s", rr.Code, rr.Body.String())
	}
	cfg := *s.cfg
	s.runRegisteredMultiScan(run, &cfg)

	got, _ := q.Get(pending.ID)
	if got.State != approval.StateExpired || !strings.Contains(got.Note, "the scan ended (stopped)") {
		t.Fatalf("the ended scan's pending request = %+v, want it expired with the reason", got)
	}
	if r, _ := q.Get(approved.ID); r.State != approval.StateApproved {
		t.Fatalf("an approval the operator gave was changed: %+v", r)
	}
	if r, _ := q.Get(other.ID); r.State != approval.StatePending {
		t.Fatalf("another scan's request was expired: %+v", r)
	}

	// The operator's list no longer shows it, and it can no longer be answered.
	rr := httptest.NewRecorder()
	s.handleApprovals(rr, httptest.NewRequest(http.MethodGet, "/api/approvals", nil))
	var listed struct {
		Pending []approval.Request `json:"pending"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Pending) != 1 || listed.Pending[0].ID != other.ID {
		t.Fatalf("GET /api/approvals after the scan ended = %+v, want only the other scan's request", listed.Pending)
	}
	body := strings.NewReader(`{"id":"` + pending.ID + `","approve":true}`)
	rr = httptest.NewRecorder()
	s.handleApprovalDecide(rr, httptest.NewRequest(http.MethodPost, "/api/approvals/decide", body))
	if rr.Code != http.StatusConflict {
		t.Fatalf("approving an expired request: code=%d body=%s, want 409", rr.Code, rr.Body.String())
	}
	if q.IsApproved(engagementIDForScan(id), enforce.RequestHTTPID, "http_request POST lab.invalid:80") {
		t.Fatal("a late answer released a call of a scan that has ended")
	}
}

// A scan the server interrupts or pauses has not ended: it keeps its place in
// the queue, resumes under the same engagement and repeats the held call, so its
// request stays for the operator to answer meanwhile.
func TestInterruptedScanKeepsItsPendingApprovals(t *testing.T) {
	stubNoDNS(t)
	s := newTestServer(t, nil)
	const id = "550e8400e29b41d4a716446655440302"
	run, pending := pendingScanRun(t, s, id, "lab.invalid_interrupted")

	// The server is shutting down: the run exits with its resume state kept.
	run.instance.mu.Lock()
	run.instance.Status, run.instance.StopReason = "stopped", "server_shutdown"
	run.instance.mu.Unlock()
	cfg := *s.cfg
	s.runRegisteredMultiScan(run, &cfg)

	if !shouldPreserveQueueStateOnExit("stopped", "server_shutdown", false) || !shouldPreserveQueueStateOnExit("paused", "user_paused", false) {
		t.Fatal("control: an interrupted or paused scan is expected to keep its queue state")
	}
	q := s.approvalQueue()
	if got, _ := q.Get(pending.ID); got.State != approval.StatePending {
		t.Fatalf("an interrupted scan's pending request = %+v, want it still pending", got)
	}
	if err := q.Decide(pending.ID, true, "dashboard-operator", ""); err != nil {
		t.Fatalf("the operator could not answer an interrupted scan's request: %v", err)
	}
	// Ended for good afterwards, nothing pending is left and the approval stands.
	if n := s.expireScanApprovals(id, "stopped"); n != 0 {
		t.Fatalf("expireScanApprovals touched %d decided request(s)", n)
	}
	if !q.IsApproved(engagementIDForScan(id), enforce.RequestHTTPID, "http_request POST lab.invalid:80") {
		t.Fatal("the approval was lost")
	}
	// A scan with no id expires nothing.
	if n := s.expireScanApprovals(" ", "finished"); n != 0 {
		t.Fatalf("a blank scan id expired %d request(s)", n)
	}
}
