package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/enforce"
	"github.com/xalgord/xalgorix/v4/internal/engagement"
)

// Page-dependency hosts at launch: the optional authorization.page_hosts of
// POST /api/scan. Hermetic like the rest of this package's launch tests: every
// name is a non-resolvable ".invalid" name, DNS is stubbed, nothing is sent.

func pageAuth(hosts ...string) *ScanAuthorization {
	return &ScanAuthorization{AuthorizedBy: "ops", Attestation: "RoE-1", PageHosts: hosts}
}

func TestPlanScanEngagementValidatesPageHosts(t *testing.T) {
	single := func(hosts ...string) ScanRequest {
		return ScanRequest{Targets: []string{"https://lab.invalid/app"}, ScanMode: "single", Authorization: pageAuth(hosts...)}
	}

	// The list is stored in its normal form: lower case, no trailing dot, no
	// blanks or duplicates, order kept.
	p, err := planScanEngagement(single(" CDN.Deps.Invalid. ", "cdn.deps.invalid", "", "sso.idp.invalid:8443"), nil)
	if err != nil || p == nil {
		t.Fatalf("a valid list: %v %v", p, err)
	}
	if !reflect.DeepEqual(p.pageHosts, []string{"cdn.deps.invalid", "sso.idp.invalid:8443"}) {
		t.Fatalf("planned page hosts = %q", p.pageHosts)
	}
	if !reflect.DeepEqual(p.scope.Targets, []string{"https://lab.invalid/app"}) || len(p.scope.Exclude) != 0 {
		t.Fatalf("page hosts changed the scope: %+v", p.scope)
	}
	// No list, and a list of blanks, is no list.
	for _, req := range []ScanRequest{single(), single("", "  ")} {
		if p, err := planScanEngagement(req, nil); err != nil || p == nil || p.pageHosts != nil {
			t.Fatalf("no page hosts: %+v %v", p, err)
		}
	}

	var tooMany []string
	for i := 0; i <= engagement.MaxPageHosts; i++ {
		tooMany = append(tooMany, fmt.Sprintf("dep%d.deps.invalid", i))
	}
	bad := []struct {
		name string
		req  ScanRequest
		want string
	}{
		{"a wildcard", single("*.deps.invalid"), "wildcards are not accepted"},
		{"a domain", single("domain:deps.invalid"), "names a whole domain"},
		{"a URL", single("https://cdn.deps.invalid/lib.js"), "is a URL"},
		{"a path", single("cdn.deps.invalid/lib.js"), "without a path"},
		{"an address", single("203.0.113.7"), "is an address"},
		{"an address written as a number", single("2130706433"), "is an address"},
		{"a bad port", single("cdn.deps.invalid:99999"), "invalid port"},
		{"too many", single(tooMany...), "at most 20 are accepted"},
		{"one bad entry among good ones", single("cdn.deps.invalid", "*.deps.invalid"), "wildcards are not accepted"},
		// A page-dependency host is one that must not be attacked: it cannot also
		// be a target.
		{"the scan's own target", single("lab.invalid"), "is already a target"},
		{"the target's www form", single("www.lab.invalid"), "is already a target"},
		{"a port of the target", single("lab.invalid:8443"), "is already a target"},
		{"a host under a domain-level target",
			ScanRequest{Targets: []string{"corp.invalid"}, Authorization: pageAuth("cdn.corp.invalid")}, "is already a target"},
		{"a host under a wildcard target",
			ScanRequest{Targets: []string{"*.corp.invalid"}, ScanMode: "wildcard", Authorization: pageAuth("cdn.corp.invalid")}, "is already a target"},
		// An exclusion always wins, so such an entry could never be used.
		{"a host the scan excludes",
			ScanRequest{Targets: []string{"*.corp.invalid"}, ScanMode: "wildcard", ExcludeSubdomains: []string{"tracker"},
				Authorization: pageAuth("tracker.deps.invalid")}, "is excluded from the scope (tracker)"},
	}
	for _, tc := range bad {
		p, err := planScanEngagement(tc.req, nil)
		if err == nil || p != nil {
			t.Errorf("%s: want an error and no plan, got plan=%+v", tc.name, p)
			continue
		}
		if !strings.HasPrefix(err.Error(), "authorization page_hosts: ") || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q, want %q after \"authorization page_hosts: \"", tc.name, err, tc.want)
		}
	}

	// A single-target scan's sibling host is not a target, so it may be listed.
	if p, err := planScanEngagement(single("static.lab.invalid"), nil); err != nil || len(p.pageHosts) != 1 {
		t.Fatalf("a sibling of a single target: %+v %v", p, err)
	}
	// Without an authorization there is no engagement and nowhere to put a list.
	if p, err := planScanEngagement(ScanRequest{Targets: []string{"lab.invalid"}}, nil); p != nil || err != nil {
		t.Fatalf("no authorization: %v %v", p, err)
	}
}

func TestHandleScanStoresPageHostsOnTheEngagementAndOnlyTheBrowserEgressHonoursThem(t *testing.T) {
	stubNoDNS(t)
	s := newTestServer(t, nil)
	bestEffortDataDir(t, s)

	body := `{"targets":["http://lab.invalid"],"scan_mode":"single","specialists":["B"],"specialist_mode":"active",
		"authorization":{"authorized_by":"Dana Ops","attestation":"RoE-2026-17","page_hosts":["CDN.Deps.invalid","sso.idp.invalid:8443","cdn.deps.invalid."]}}`
	code, resp, raw := postScan(t, s, body, false)
	if code != http.StatusOK || resp["instance_id"] == "" {
		t.Fatalf("launch: %d %s", code, raw)
	}
	id := resp["instance_id"]

	eng, err := s.engagementStore().Get(engagementIDForScan(id))
	if err != nil {
		t.Fatalf("the launch must persist an engagement: %v", err)
	}
	if !reflect.DeepEqual(eng.PageHosts, []string{"cdn.deps.invalid", "sso.idp.invalid:8443"}) {
		t.Fatalf("stored page hosts = %q", eng.PageHosts)
	}
	if !reflect.DeepEqual(eng.Scope.Targets, []string{"http://lab.invalid"}) || len(eng.Scope.Exclude) != 0 || !eng.Operational() {
		t.Fatalf("engagement = %+v", eng)
	}
	// On disk: next to the scope, never inside it.
	onDisk, err := os.ReadFile(filepath.Join(s.dataDir, "engagements", eng.ID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(onDisk, &doc); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc["page_hosts"]), "cdn.deps.invalid") || strings.Contains(string(doc["scope"]), "deps.invalid") {
		t.Fatalf("stored engagement: page_hosts=%s scope=%s", doc["page_hosts"], doc["scope"])
	}

	// What the scan's session resolves: the browser egress lets a listed host
	// through as a page dependency, and nothing else treats it as a target.
	enf := s.scanEnforcement(id)
	if enf.Engagement == nil || !reflect.DeepEqual(enf.Engagement.PageHosts, eng.PageHosts) {
		t.Fatalf("scanEnforcement did not resolve the list: %+v", enf.Engagement)
	}
	egress := func(dest string) enforce.PageVerdict {
		return enf.JudgePageDestination(enforce.RequestCall{Tool: "browser", Kind: enforce.RequestBrowserID, Destinations: []string{dest}})
	}
	if v := egress("cdn.deps.invalid:443"); !v.Allowed || !v.PageDependency || v.Mode != enforce.PageDependencyMode {
		t.Fatalf("a listed host at the browser egress: %+v", v)
	}
	if v := egress("sso.idp.invalid:8443"); !v.Allowed || !v.PageDependency {
		t.Fatalf("a listed host on its pinned port: %+v", v)
	}
	if v := egress("lab.invalid:80"); !v.Allowed || v.PageDependency {
		t.Fatalf("the target at the browser egress: %+v", v)
	}
	for _, dest := range []string{"sso.idp.invalid:443", "other.deps.invalid:443", "deps.invalid:443"} {
		if v := egress(dest); v.Allowed {
			t.Errorf("%s at the browser egress: %+v", dest, v)
		}
	}
	for _, u := range []string{"https://cdn.deps.invalid/lib.js", "http://cdn.deps.invalid/", "https://sso.idp.invalid:8443/login"} {
		v := enf.JudgeRequest(enforce.RequestCall{Tool: "http_request", Kind: enforce.RequestHTTPID, Destinations: []string{u}})
		if v.Allowed || !strings.Contains(v.Reason, "outside the authorized scope") {
			t.Errorf("http_request %s: %+v", u, v)
		}
		v = enf.JudgeRequest(enforce.RequestCall{Tool: "browser_action", Kind: enforce.RequestBrowserID, Destinations: []string{u}})
		if v.Allowed {
			t.Errorf("browser_action goto %s: %+v", u, v)
		}
	}
	if ok, why := enf.Authorize(mustCapability(t, "network.port_scan"), "cdn.deps.invalid"); ok || !strings.Contains(why, "outside the authorized scope") {
		t.Fatalf("a typed capability on a listed host: ok=%v %q", ok, why)
	}
	if ok, why := enf.Authorize(mustCapability(t, "network.port_scan"), "lab.invalid"); !ok {
		t.Fatalf("a typed capability on the target: %q", why)
	}
}

func TestHandleScanRejectsABadPageHostList(t *testing.T) {
	stubNoDNS(t)
	s := newTestServer(t, nil)
	bestEffortDataDir(t, s)

	var many []string
	for i := 0; i <= engagement.MaxPageHosts; i++ {
		many = append(many, fmt.Sprintf(`"dep%d.deps.invalid"`, i))
	}
	launch := func(pageHosts string) string {
		return `{"targets":["http://lab.invalid"],"scan_mode":"single","specialists":["B"],"specialist_mode":"active",
			"authorization":{"authorized_by":"ops","attestation":"RoE-1","page_hosts":` + pageHosts + `}}`
	}
	for name, tc := range map[string]struct{ list, want string }{
		"a wildcard":          {`["*.deps.invalid"]`, "wildcards are not accepted"},
		"a URL":               {`["https://cdn.deps.invalid/"]`, "is a URL"},
		"an address":          {`["192.0.2.10"]`, "is an address"},
		"the target itself":   {`["lab.invalid"]`, "is already a target"},
		"too many":            {`[` + strings.Join(many, ",") + `]`, "at most 20 are accepted"},
		"good and bad mixed":  {`["cdn.deps.invalid","cdn.deps.invalid/x"]`, "without a path"},
		"an entry with space": {`["cdn.deps.invalid evil.invalid"]`, "is not a host name"},
	} {
		code, _, raw := postScan(t, s, launch(tc.list), false)
		if code != http.StatusBadRequest || !strings.Contains(raw, "authorization page_hosts: ") || !strings.Contains(raw, tc.want) {
			t.Errorf("%s: status %d body %q, want a 400 that says %q", name, code, raw, tc.want)
		}
	}
	// A list that is not a list of strings is a malformed request.
	if code, _, raw := postScan(t, s, launch(`"cdn.deps.invalid"`), false); code != http.StatusBadRequest {
		t.Errorf("page_hosts as a string: status %d body %q", code, raw)
	}
	if entries, _ := os.ReadDir(filepath.Join(s.dataDir, "engagements")); len(entries) != 0 {
		t.Fatalf("a rejected launch must not leave engagements behind: %v", entries)
	}
}
