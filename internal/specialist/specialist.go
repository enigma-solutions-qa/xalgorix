// Package specialist provides the universal-operator specialist-profile layer:
// the 19 operator-selectable penetration-testing disciplines (A–S) that sit ON
// TOP OF the existing skills/agent/orchestrator machinery.
//
// A specialist profile is a COARSE discipline the operator can select (manually,
// automatically via Classify, or several at once for a multi-specialist
// engagement). Selecting one resolves to a system-prompt preamble (role,
// objectives, mandatory restrictions, execution mode) plus the preferred skill
// categories and relevant tool families — it does NOT create a separate agent,
// a parallel chatbot, or a parallel tool-execution path. The autonomous agent is
// still the universal chatbot; the agent still self-selects fine-grained skills
// via list_skills/search_skills/read_skill; scope and execution mode are still
// enforced in the Go guard, not by this prompt text.
//
// The catalog ships embedded (profiles.yaml, go:embed) so the built-in profiles
// travel with the binary. Operator-edited/custom profiles layer on top from the
// /data volume (future slice) without touching the embedded defaults.
package specialist

import (
	_ "embed"
	"fmt"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

//go:embed profiles.yaml
var profilesYAML []byte

// ExecutionMode is a discipline's default execution posture. The backend guard
// enforces the effective mode for a run; this is the profile's declared default.
type ExecutionMode string

const (
	ModePassive  ExecutionMode = "passive"
	ModeActive   ExecutionMode = "active"
	ModeApproval ExecutionMode = "approval"
	ModeAttended ExecutionMode = "attended"
)

// Profile is one specialist discipline (A–S).
type Profile struct {
	ID   string `yaml:"id"`
	Name string `yaml:"name"`
	Slug string `yaml:"slug"`
	// Disciplines are the letter-free discipline names this profile covers
	// (DESIGN_SPEC §6a). One profile may cover two (A = web + api); the
	// red-team profile covers none and sets Engagement instead.
	Disciplines []string `yaml:"disciplines"`
	// Engagement, when set, marks a profile that is an engagement type rather
	// than a discipline (red team = "emulate").
	Engagement              string   `yaml:"engagement,omitempty"`
	Status                  string   `yaml:"status"` // maturity tier: strong | working | thin
	DefaultMode             string   `yaml:"default_mode"`
	Role                    string   `yaml:"role"`
	Objectives              []string `yaml:"objectives"`
	ExistingSkillCategories []string `yaml:"existing_skill_categories"`
	KeyExistingSkills       []string `yaml:"key_existing_skills"`
	RelevantTools           []string `yaml:"relevant_tools"`
	ExecutionModes          []string `yaml:"execution_modes"`
	MandatoryRestrictions   string   `yaml:"mandatory_restrictions"`
	LocalTestTarget         string   `yaml:"local_test_target"`
	// TargetHint is the example shown in the launcher's empty target field. It is
	// display-only (never a default value, never in the prompt). A keeps the web
	// example and C/D use an adapter picker, so those three leave it empty.
	TargetHint      string   `yaml:"target_hint,omitempty"`
	Gaps            string   `yaml:"gaps"`
	NewSkillsNeeded []string `yaml:"new_skills_needed"`
	// Capabilities is the typed tool-reach layer for this discipline (schema v2).
	// Each ref names an implemented capability (internal/capability) the agent may
	// call in place of the free-form shell. Optional: a profile with no
	// capabilities still works as a prompt/skill-selection wrapper.
	Capabilities []CapRef `yaml:"capabilities"`
}

// CapRef is a profile's declaration of one capability it surfaces. The effect
// and mode here are the catalog's assertion for the operator's awareness; the
// authoritative values live on the implemented capability. Prereqs lists the
// prerequisite kinds (hardware|credential|runtime|device|target) that gate it.
type CapRef struct {
	ID      string   `yaml:"id"`   // "network.port_scan"
	Tool    string   `yaml:"tool"` // model-facing name, "net_port_scan"
	Effect  string   `yaml:"effect"`
	Mode    string   `yaml:"mode"`
	Prereqs []string `yaml:"prereqs,omitempty"`
}

// EngagementPolicy is the catalog-level live-vs-lab rule (operator decision
// 2026-12-14: kept beside the profile catalog). ReadOnlyHosts are LIVE
// authorities (host or host:port) that must never receive a mutating/intrusive
// capability; LabSubstitutes maps such an authority to its disposable lab
// equivalent so the gate can redirect rather than refuse.
type EngagementPolicy struct {
	ReadOnlyHosts  []string          `yaml:"read_only_hosts"`
	LabSubstitutes map[string]string `yaml:"lab_substitutes"`
	// Engagements is the closed set of engagement types; Disciplines carries the
	// per-discipline rules. Both are keyed on names, never on a catalog letter.
	Engagements map[string]EngagementRule   `yaml:"engagements"`
	Disciplines map[string]DisciplinePolicy `yaml:"disciplines"`
}

// EngagementRule describes one engagement type.
type EngagementRule struct {
	Summary  string `yaml:"summary"`
	Attended bool   `yaml:"attended,omitempty"`
}

// DisciplinePolicy is the per-discipline rule set.
type DisciplinePolicy struct {
	Engagements []string `yaml:"engagements"`
	Attended    bool     `yaml:"attended,omitempty"`
	// Exploitation is the rule for intrusive work in this discipline:
	// "attended" (operator present AND approval) or "approval" (approval only).
	// Required for every discipline that lists the exploit or post_exploit
	// engagement; the gate treats a missing value as "attended".
	Exploitation string                    `yaml:"exploitation,omitempty"`
	Tools        []string                  `yaml:"tools,omitempty"`
	Capabilities map[string]CapabilityRule `yaml:"capabilities,omitempty"`
}

// CapabilityRule is the policy for one capability, keyed by its bare name under
// its discipline.
type CapabilityRule struct {
	Engagement string `yaml:"engagement"`
}

// SplitCapabilityID splits "<discipline>.<capability>" into its two parts.
func SplitCapabilityID(id string) (discipline, name string, ok bool) {
	discipline, name, ok = strings.Cut(strings.TrimSpace(id), ".")
	return discipline, name, ok && discipline != "" && name != ""
}

// Catalog is the full specialist-profile library.
type Catalog struct {
	Version          string           `yaml:"version"`
	Updated          string           `yaml:"updated"`
	Schema           string           `yaml:"schema"`
	BaseImageHas     []string         `yaml:"base_image_has"`
	EngagementPolicy EngagementPolicy `yaml:"engagement_policy"`
	Profiles         []Profile        `yaml:"profiles"`

	byID   map[string]*Profile
	bySlug map[string]*Profile
}

var (
	builtinOnce sync.Once
	builtin     *Catalog
	builtinErr  error
)

// Builtin returns the embedded built-in catalog, parsed once. It fails loudly at
// first use if the embedded YAML is malformed or does not contain exactly the 18
// disciplines A–S, so a broken catalog never ships silently.
func Builtin() (*Catalog, error) {
	builtinOnce.Do(func() {
		builtin, builtinErr = parse(profilesYAML)
		if builtinErr == nil {
			builtinErr = builtin.validate()
		}
	})
	return builtin, builtinErr
}

// parse decodes catalog YAML and builds the lookup indexes.
func parse(data []byte) (*Catalog, error) {
	var c Catalog
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("specialist: parse catalog: %w", err)
	}
	c.byID = make(map[string]*Profile, len(c.Profiles))
	c.bySlug = make(map[string]*Profile, len(c.Profiles))
	for i := range c.Profiles {
		p := &c.Profiles[i]
		c.byID[strings.ToUpper(strings.TrimSpace(p.ID))] = p
		c.bySlug[strings.ToLower(strings.TrimSpace(p.Slug))] = p
	}
	return &c, nil
}

// validate enforces the invariant that the catalog covers exactly A–S once each.
func (c *Catalog) validate() error {
	if c == nil {
		return fmt.Errorf("specialist: nil catalog")
	}
	want := "ABCDEFGHIJKLMNOPQRS"
	if len(c.Profiles) != len(want) {
		return fmt.Errorf("specialist: catalog has %d profiles, want %d (A–S)", len(c.Profiles), len(want))
	}
	for _, r := range want {
		id := string(r)
		p, ok := c.byID[id]
		if !ok {
			return fmt.Errorf("specialist: missing profile %q", id)
		}
		if strings.TrimSpace(p.Name) == "" || strings.TrimSpace(p.Role) == "" {
			return fmt.Errorf("specialist: profile %q missing name or role", id)
		}
	}
	return c.validatePolicy()
}

// Lookup resolves a profile by its ID (A–S, case-insensitive) or its slug.
func (c *Catalog) Lookup(key string) (*Profile, bool) {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil, false
	}
	if p, ok := c.byID[strings.ToUpper(key)]; ok {
		return p, true
	}
	if p, ok := c.bySlug[strings.ToLower(key)]; ok {
		return p, true
	}
	return nil, false
}

// Resolve maps a set of operator-supplied keys (ids or slugs) to profiles, in
// canonical A–S order, de-duplicated. Unknown keys are returned separately so the
// caller can surface them rather than silently ignoring a typo.
func (c *Catalog) Resolve(keys []string) (profiles []*Profile, unknown []string) {
	seen := make(map[string]bool)
	for _, k := range keys {
		p, ok := c.Lookup(k)
		if !ok {
			unknown = append(unknown, k)
			continue
		}
		if seen[p.ID] {
			continue
		}
		seen[p.ID] = true
		profiles = append(profiles, p)
	}
	sort.SliceStable(profiles, func(i, j int) bool { return profiles[i].ID < profiles[j].ID })
	return profiles, unknown
}

// classifyRule maps keyword triggers to a profile id. Order does not matter; the
// final result is sorted into A–S order. The rules are deliberately specific so a
// plain web request does not match half the disciplines.
type classifyRule struct {
	id       string
	keywords []string
}

var classifyRules = []classifyRule{
	{"A", []string{"web app", "web application", "website", "http://", "https://", "xss", "sql injection", "sqli", "ssrf", "csrf", "idor", "graphql", "openapi", "cookie", "session", "crawl", "directory brute", "endpoint"}},
	{"B", []string{"network scan", "port scan", "nmap", "masscan", "host discovery", "service enumeration", "smb", "snmp", "voip", "sip", "firewall", "network recon"}},
	{"C", []string{"wi-fi", "wifi", "wireless", "wpa", "wpa2", "wpa3", "wps", "aircrack", "kismet", "deauth", "handshake", "pmkid", "access point", "802.11"}},
	{"D", []string{"bluetooth", "ble", "bluetooth low energy", "bluetooth classic", "gatt", "bluez", "ubertooth", "btle", "pairing attack"}},
	{"E", []string{"cloud", "kubernetes", "k8s", "container", "docker image", "aws", "azure", "gcp", "s3 bucket", "terraform", "iam role", "eks", "serverless"}},
	{"F", []string{"mobile", "android", "ios", "apk", "ipa", "frida", "objection", "thick client"}},
	{"G", []string{"password", "hash crack", "hashcat", "john the ripper", "hydra", "brute force", "credential spray", "password policy"}},
	{"H", []string{"pdf", "document security", "malicious document", "exiftool", "embedded javascript in"}},
	{"I", []string{"active directory", "ldap", "kerberos", "entra", "azure ad", "ad cs", "bloodhound", "jwt", "oauth", "saml", "oidc", "iam user", "identity provider"}},
	{"J", []string{"sast", "sca", "sbom", "secret scan", "dependency", "semgrep", "gitleaks", "trufflehog", "source code review", "supply chain", "known vulnerable component"}},
	{"K", []string{"forensic", "dfir", "incident response", "disk image", "memory image", "volatility", "timeline analysis", "file carving", "malware triage"}},
	{"L", []string{"reverse engineer", "disassemble", "decompile", "ghidra", "radare2", "firmware analysis", "binary analysis"}},
	{"M", []string{"social engineering", "phishing", "spear phishing", "pretext", "spf", "dkim", "dmarc", "gophish", "awareness campaign"}},
	{"N", []string{"exploit development", "memory corruption", "buffer overflow", "heap overflow", "rop", "ropgadget", "pwntools", "fuzzing", "crash triage", "proof of concept exploit"}},
	{"O", []string{"llm", "prompt injection", "jailbreak", "rag", "vector database", "agent security", "mcp", "ai model", "guardrail", "system prompt leak", "excessive agency"}},
	{"P", []string{"database", "mysql", "postgres", "postgresql", "mssql", "mongodb", "redis", "oracle db", "elasticsearch", "winrm", "rdp"}},
	{"Q", []string{"ics", "ot security", "scada", "plc", "modbus", "bacnet", "can bus", "industrial protocol", "embedded device"}},
	{"R", []string{"blockchain", "smart contract", "solidity", "reentrancy", "slither", "echidna", "foundry", "evm bytecode", "defi"}},
	{"S", []string{"red team", "adversary emulation", "att&ck", "atomic red team", "caldera", "sliver", "c2 infrastructure", "detection validation"}},
}

// Classify is a DETERMINISTIC pre-classifier over the operator's request. It is a
// seed, not the final word: the autonomous agent can still refine selection. It
// returns matching discipline ids in A–S order. When nothing matches it returns
// nil, and the caller decides the default (typically A for a web-ish target, or
// prompting the operator). It never guesses a discipline the request does not
// mention — honesty over coverage.
func (c *Catalog) Classify(request string) []string {
	r := strings.ToLower(request)
	if strings.TrimSpace(r) == "" {
		return nil
	}
	var ids []string
	seen := make(map[string]bool)
	for _, rule := range classifyRules {
		for _, kw := range rule.keywords {
			if containsToken(r, kw) {
				if !seen[rule.id] {
					seen[rule.id] = true
					ids = append(ids, rule.id)
				}
				break
			}
		}
	}
	sort.Strings(ids)
	return ids
}

// containsToken reports whether kw appears in hay at word boundaries, so a short
// keyword never matches inside an unrelated word (e.g. "entra" must not match
// inside "reentrancy", "rag" not inside "storage", "sca" not inside "scan").
// Both are already lowercased by the caller. A boundary is the start/end of the
// string or any non-alphanumeric rune; this works for multi-word keywords too,
// since only the keyword's outer edges are checked.
func containsToken(hay, kw string) bool {
	if kw == "" {
		return false
	}
	// Only an ALPHANUMERIC edge of the keyword needs a boundary: a keyword that
	// starts or ends in punctuation (e.g. "http://") already abuts cleanly.
	needLeft := alnumByte(kw[0])
	needRight := alnumByte(kw[len(kw)-1])
	from := 0
	for {
		i := strings.Index(hay[from:], kw)
		if i < 0 {
			return false
		}
		start := from + i
		end := start + len(kw)
		leftOK := !needLeft || !alnumAt(hay, start-1)
		rightOK := !needRight || !alnumAt(hay, end)
		if leftOK && rightOK {
			return true
		}
		from = start + 1
		if from >= len(hay) {
			return false
		}
	}
}

// alnumAt reports whether the byte at index i is an ASCII letter or digit; out of
// range counts as a boundary (not alphanumeric).
func alnumAt(s string, i int) bool {
	if i < 0 || i >= len(s) {
		return false
	}
	return alnumByte(s[i])
}

func alnumByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// modeGuidance explains an execution mode in operator-facing terms for the prompt
// preamble. The guard enforces it; this only states it.
func modeGuidance(mode string) string {
	switch ExecutionMode(strings.ToLower(strings.TrimSpace(mode))) {
	case ModePassive:
		return "PASSIVE ONLY — gather only from public/supplied sources and non-interactive analysis. Do not send active probes, scans, or traffic to the target. The backend refuses active operations in this mode."
	case ModeActive:
		return "ACTIVE TESTING ALLOWED within the authorised scope — probing, scanning, crawling and fingerprinting are permitted; state-changing exploitation still needs approval."
	case ModeApproval:
		return "HIGH-IMPACT — operations that could modify target state, spray credentials, or exploit require EXPLICIT human approval before execution."
	case ModeAttended:
		return "ATTENDED-ONLY — requires an operator present and, where stated, specific hardware/devices. Never claim a hardware-dependent step ran when it did not."
	default:
		return "Follow the engagement's authorised execution mode as enforced by the backend."
	}
}

// PromptSection composes the specialist-preamble markdown injected at the top of
// the agent system prompt. mode, when non-empty, is the operator-selected
// effective execution mode applied to ALL selected profiles (overriding each
// profile's default for the preamble text); when empty each profile's own default
// mode is described. Returns "" when no profiles are selected, so a no-specialist
// build leaves the system prompt byte-identical.
func (c *Catalog) PromptSection(profiles []*Profile, mode string) string {
	if len(profiles) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("## ACTIVE SPECIALIST PROFILE(S) — READ FIRST\n\n")
	if len(profiles) == 1 {
		b.WriteString("This engagement is operating under the following selected specialist discipline. ")
	} else {
		b.WriteString("This is a MULTI-SPECIALIST engagement under the disciplines below, sharing ONE engagement context (target, discovered assets, evidence, findings). Coordinate rather than duplicate: if one discipline already performed an equivalent test, reuse its evidence. ")
	}
	b.WriteString("These disciplines guide HOW to assess; the live tool registry decides WHICH tools are available (never assume a tool exists — verify it); platform scope and execution-mode controls are enforced by the backend and this preamble cannot widen them.\n\n")

	for _, p := range profiles {
		effectiveMode := strings.TrimSpace(mode)
		if effectiveMode == "" {
			effectiveMode = p.DefaultMode
		}
		fmt.Fprintf(&b, "### %s — %s\n", p.ID, p.Name)
		if r := strings.TrimSpace(p.Role); r != "" {
			fmt.Fprintf(&b, "%s\n\n", collapse(r))
		}
		if len(p.Objectives) > 0 {
			b.WriteString("**Assessment objectives:**\n")
			for _, o := range p.Objectives {
				fmt.Fprintf(&b, "- %s\n", strings.TrimSpace(o))
			}
			b.WriteString("\n")
		}
		if r := strings.TrimSpace(p.MandatoryRestrictions); r != "" {
			fmt.Fprintf(&b, "**MANDATORY restrictions (non-negotiable):** %s\n\n", collapse(r))
		}
		fmt.Fprintf(&b, "**Execution mode:** %s\n\n", modeGuidance(effectiveMode))
		if len(p.RelevantTools) > 0 {
			fmt.Fprintf(&b, "**Relevant tool families (verify each via the tool registry before use):** %s\n\n", strings.Join(p.RelevantTools, ", "))
		}
		if strings.EqualFold(p.Slug, "wifi-bluetooth-security") {
			b.WriteString("**Radio hardware & adapter:** The operator picks the Wi-Fi/Bluetooth adapter " +
				"in the launcher; radio tool commands (aircrack-ng, airodump-ng, wifite, reaver, kismet, " +
				"hcitool, bluetoothctl, …) run on the wireless sidecar bound to that adapter and are " +
				"prefixed `[WIRELESS] Ran on sidecar adapter <iface>` in their output. The env var " +
				"$XALGORIX_WIRELESS_IFACE holds the chosen interface. If a radio command instead returns " +
				"`[WIRELESS] No wireless sidecar…` or `…Could not reach the wireless sidecar`, the tool DID " +
				"NOT run: report that the hardware-dependent check could not be performed — never state or " +
				"imply a wireless result that no radio produced.\n\n")
		}
		if len(p.ExistingSkillCategories) > 0 {
			fmt.Fprintf(&b, "**Prefer these skill categories** (via search_skills/read_skill when a live observation calls for one): %s\n\n", strings.Join(p.ExistingSkillCategories, ", "))
		}
		if t := strings.TrimSpace(p.LocalTestTarget); t != "" && !strings.EqualFold(t, "none") {
			fmt.Fprintf(&b, "**Default local test target:** %s\n\n", t)
		}
	}
	b.WriteString("Stay within the selected discipline(s) and the authorised scope. If the operator's goal clearly needs a discipline not selected here, say so and ask rather than silently expanding scope.\n")
	return b.String()
}

// collapse turns a multi-line YAML folded string into a single tidy line.
func collapse(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// validatePolicy enforces that policy is keyed on discipline + capability names,
// never on a catalog letter: every profile names known disciplines (or an
// engagement), every discipline's engagements are known, and every capability a
// profile surfaces is "<discipline>.<capability>" with a rule under that
// discipline.
func (c *Catalog) validatePolicy() error {
	pol := c.EngagementPolicy
	if len(pol.Disciplines) == 0 || len(pol.Engagements) == 0 {
		return fmt.Errorf("specialist: engagement_policy needs engagements and disciplines")
	}
	for name, d := range pol.Disciplines {
		if len(name) < 2 {
			return fmt.Errorf("specialist: engagement_policy discipline %q looks like a catalog letter; key on the discipline name", name)
		}
		if len(d.Engagements) == 0 {
			return fmt.Errorf("specialist: discipline %q lists no engagements", name)
		}
		for _, e := range d.Engagements {
			if _, ok := pol.Engagements[e]; !ok {
				return fmt.Errorf("specialist: discipline %q: unknown engagement %q", name, e)
			}
		}
		switch d.Exploitation {
		case "attended", "approval":
		case "":
			if contains(d.Engagements, "exploit") || contains(d.Engagements, "post_exploit") {
				return fmt.Errorf("specialist: discipline %q can reach intrusive tooling but declares no exploitation rule (attended|approval)", name)
			}
		default:
			return fmt.Errorf("specialist: discipline %q: exploitation must be attended or approval, got %q", name, d.Exploitation)
		}
		for capName, r := range d.Capabilities {
			if !contains(d.Engagements, r.Engagement) {
				return fmt.Errorf("specialist: %s.%s: engagement %q not allowed for the discipline", name, capName, r.Engagement)
			}
		}
	}
	for i := range c.Profiles {
		p := &c.Profiles[i]
		if len(p.Disciplines) == 0 {
			if _, ok := pol.Engagements[p.Engagement]; !ok {
				return fmt.Errorf("specialist: profile %q names no discipline and no known engagement", p.ID)
			}
		}
		for _, d := range p.Disciplines {
			if _, ok := pol.Disciplines[d]; !ok {
				return fmt.Errorf("specialist: profile %q: unknown discipline %q", p.ID, d)
			}
		}
		for _, ref := range p.Capabilities {
			d, name, ok := SplitCapabilityID(ref.ID)
			if !ok || !contains(p.Disciplines, d) {
				return fmt.Errorf("specialist: capability %q must be <discipline>.<capability> for one of profile %q's disciplines", ref.ID, p.ID)
			}
			if _, ok := pol.Disciplines[d].Capabilities[name]; !ok {
				return fmt.Errorf("specialist: capability %q has no rule under engagement_policy.disciplines.%s.capabilities", ref.ID, d)
			}
		}
	}
	return nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// ExploitationRules returns discipline -> exploitation rule for the capability
// gate (capability.EngagementPolicy.WithExploitation).
func (p EngagementPolicy) ExploitationRules() map[string]string {
	out := make(map[string]string, len(p.Disciplines))
	for name, d := range p.Disciplines {
		if d.Exploitation != "" {
			out[name] = d.Exploitation
		}
	}
	return out
}
