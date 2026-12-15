package specialist

import (
	"strings"
	"testing"
)

func TestBuiltinLoadsAllEighteen(t *testing.T) {
	c, err := Builtin()
	if err != nil {
		t.Fatalf("Builtin() error: %v", err)
	}
	if got := len(c.Profiles); got != 19 {
		t.Fatalf("got %d profiles, want 19", got)
	}
	for _, r := range "ABCDEFGHIJKLMNOPQRS" {
		id := string(r)
		p, ok := c.Lookup(id)
		if !ok {
			t.Errorf("missing profile %q", id)
			continue
		}
		if strings.TrimSpace(p.Name) == "" || strings.TrimSpace(p.Role) == "" {
			t.Errorf("profile %q missing name/role", id)
		}
		if strings.TrimSpace(p.MandatoryRestrictions) == "" {
			t.Errorf("profile %q has no mandatory_restrictions", id)
		}
	}
}

func TestLookupByIDAndSlug(t *testing.T) {
	c, _ := Builtin()
	cases := []struct{ key, wantID string }{
		{"Q", "Q"},
		{"q", "Q"},
		{"blockchain-smart-contract-security", "R"},
		{"web-application-security", "A"},
		{"N", "N"},
		{"ai-llm-security", "O"},
	}
	for _, tc := range cases {
		p, ok := c.Lookup(tc.key)
		if !ok {
			t.Errorf("Lookup(%q) not found", tc.key)
			continue
		}
		if p.ID != tc.wantID {
			t.Errorf("Lookup(%q) = %q, want %q", tc.key, p.ID, tc.wantID)
		}
	}
	if _, ok := c.Lookup("ZZ"); ok {
		t.Error("Lookup(ZZ) should not be found")
	}
	if _, ok := c.Lookup(""); ok {
		t.Error("Lookup(empty) should not be found")
	}
}

func TestResolveOrdersAndDedups(t *testing.T) {
	c, _ := Builtin()
	profiles, unknown := c.Resolve([]string{"Q", "A", "A", "web-application-security", "bogus"})
	if len(unknown) != 1 || unknown[0] != "bogus" {
		t.Errorf("unknown = %v, want [bogus]", unknown)
	}
	// A and Q, de-duped, A before Q.
	if len(profiles) != 2 || profiles[0].ID != "A" || profiles[1].ID != "Q" {
		got := make([]string, len(profiles))
		for i, p := range profiles {
			got[i] = p.ID
		}
		t.Errorf("Resolve order = %v, want [A Q]", got)
	}
}

func TestClassify(t *testing.T) {
	c, _ := Builtin()
	cases := []struct {
		req  string
		want []string
	}{
		{"Review this Solidity contract for reentrancy", []string{"R"}},
		{"Test the security of the RAG implementation and prompt injection", []string{"O"}},
		{"Do comprehensive recon on http://localhost:3010/dashboard", []string{"A"}},
		{"Analyse this PDF document for embedded JavaScript", []string{"H"}},
		{"crack these password hashes with hashcat", []string{"G"}},
		{"assess the kubernetes cluster and the s3 bucket exposure", []string{"E"}},
		{"map the modbus and bacnet industrial protocol surface", []string{"Q"}},
		{"", nil},
		{"please help me with something vague", nil},
	}
	for _, tc := range cases {
		got := c.Classify(tc.req)
		if !equal(got, tc.want) {
			t.Errorf("Classify(%q) = %v, want %v", tc.req, got, tc.want)
		}
	}
}

func TestClassifyMultiSpecialist(t *testing.T) {
	c, _ := Builtin()
	got := c.Classify("Full assessment of the demo store: web application security, the database, and its LLM/RAG features")
	// Expect A (web), O (llm/rag), P (database) — sorted A–S order.
	want := []string{"A", "O", "P"}
	if !equal(got, want) {
		t.Errorf("Classify multi = %v, want %v", got, want)
	}
}

func TestPromptSectionEmptyWhenNoProfiles(t *testing.T) {
	c, _ := Builtin()
	if s := c.PromptSection(nil, ""); s != "" {
		t.Errorf("PromptSection(nil) = %q, want empty", s)
	}
}

func TestPromptSectionSingle(t *testing.T) {
	c, _ := Builtin()
	p, _ := c.Lookup("R")
	s := c.PromptSection([]*Profile{p}, "")
	for _, want := range []string{
		"## ACTIVE SPECIALIST PROFILE(S)",
		"### R — Blockchain and Smart Contract Security",
		"MANDATORY restrictions",
		"Execution mode:",
		"Relevant tool families",
		"slither",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("single prompt section missing %q\n---\n%s", want, s)
		}
	}
	// R (blockchain) default mode is passive → the passive guidance must appear.
	if !strings.Contains(s, "PASSIVE ONLY") {
		t.Errorf("R (passive) section should describe passive mode:\n%s", s)
	}
}

func TestPromptSectionMultiAndModeOverride(t *testing.T) {
	c, _ := Builtin()
	profiles, _ := c.Resolve([]string{"A", "N"})
	s := c.PromptSection(profiles, "passive")
	if !strings.Contains(s, "MULTI-SPECIALIST") {
		t.Errorf("multi section should mention MULTI-SPECIALIST:\n%s", s)
	}
	if !strings.Contains(s, "### A —") || !strings.Contains(s, "### N —") {
		t.Errorf("multi section should include both A and N:\n%s", s)
	}
	// Mode override: even A (default active) must show passive guidance.
	if strings.Contains(s, "ACTIVE TESTING ALLOWED") {
		t.Errorf("mode override to passive should suppress active guidance:\n%s", s)
	}
	if !strings.Contains(s, "PASSIVE ONLY") {
		t.Errorf("mode override should apply passive to all profiles:\n%s", s)
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestPolicyKeyedOnDisciplineNotLetter pins the DESIGN_SPEC §6a decisions: policy
// is keyed on discipline + capability names, Wi-Fi and Bluetooth are separate
// disciplines with disjoint tool lists, and red team is an engagement.
func TestPolicyKeyedOnDisciplineNotLetter(t *testing.T) {
	cat, err := Builtin()
	if err != nil {
		t.Fatalf("builtin catalog: %v", err)
	}
	pol := cat.EngagementPolicy
	for _, e := range []string{"recon", "scan", "assess", "analyze", "exploit", "post_exploit", "emulate"} {
		if _, ok := pol.Engagements[e]; !ok {
			t.Errorf("engagement %q missing", e)
		}
	}
	wifi, okW := pol.Disciplines["wifi"]
	bt, okB := pol.Disciplines["bluetooth"]
	if !okW || !okB {
		t.Fatal("wifi and bluetooth must be separate disciplines")
	}
	if !wifi.Attended || !bt.Attended || len(wifi.Tools) == 0 || len(bt.Tools) == 0 {
		t.Fatal("wifi and bluetooth must each be attended and list their own tools")
	}
	for _, w := range wifi.Tools {
		if contains(bt.Tools, w) {
			t.Errorf("tool %q is listed under both wifi and bluetooth", w)
		}
	}
	s, _ := cat.Lookup("S")
	if len(s.Disciplines) != 0 || s.Engagement != "emulate" || !pol.Engagements["emulate"].Attended {
		t.Errorf("red team must be the attended engagement 'emulate', not a discipline")
	}
	b, _ := cat.Lookup("B")
	for _, ref := range b.Capabilities {
		d, name, ok := SplitCapabilityID(ref.ID)
		if !ok || d != "network" {
			t.Errorf("capability id %q is not keyed on the discipline name", ref.ID)
		}
		if _, ok := pol.Disciplines[d].Capabilities[name]; !ok {
			t.Errorf("no policy rule for %s", ref.ID)
		}
	}
}

// TestExploitationIsAttendedEverywhereItIsReachable pins DESIGN_SPEC §9: every
// discipline that can reach an intrusive tool declares exploitation: attended.
func TestExploitationIsAttendedEverywhereItIsReachable(t *testing.T) {
	cat, err := Builtin()
	if err != nil {
		t.Fatalf("builtin catalog: %v", err)
	}
	pol := cat.EngagementPolicy
	for _, d := range []string{"credentials", "exploitation", "dfir_re", "web", "api", "network", "data_services", "wifi", "bluetooth"} {
		if got := pol.Disciplines[d].Exploitation; got != "attended" {
			t.Errorf("discipline %q: exploitation = %q, want attended", d, got)
		}
	}
	for name, d := range pol.Disciplines {
		if (contains(d.Engagements, "exploit") || contains(d.Engagements, "post_exploit")) && d.Exploitation == "" {
			t.Errorf("discipline %q lists an exploit engagement without an exploitation rule", name)
		}
	}
	for _, e := range []string{"exploit", "post_exploit", "emulate"} {
		if !pol.Engagements[e].Attended {
			t.Errorf("engagement %q must be attended", e)
		}
	}
}
