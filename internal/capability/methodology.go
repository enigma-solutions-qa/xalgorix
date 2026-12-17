package capability

import "sort"

// capabilityPhase links a capability to the methodology phase it advances
// (internal/methodology phase IDs). This is the missing half of "methodology per
// discipline": the per-discipline phase definitions already exist, and the typed
// capability contract already exists, but nothing connected the two — so phase
// coverage could only be asserted by the agent, never derived from which
// capabilities actually ran.
//
// It is DATA, not a contract change: capabilities are not edited, and a
// capability absent from this map simply advances no phase here (its coverage is
// reported unknown, never assumed). The map is seeded for discipline B
// (Network), whose phases map one-to-one onto its capabilities and can be
// verified against internal/methodology; other disciplines extend it. Seeding a
// phase for a capability we cannot map unambiguously would be a fabricated
// coverage claim, so those are deliberately left out until mapped.
//
// Network (B) methodology phase IDs (phaseBlock base 100 => 101..109):
//
//	101 Host & Service Discovery
//	102 Port Scanning & Service Fingerprinting
//	103 DNS & Domain Enumeration
//	104 TLS & Certificate Assessment
//	105 Protocol & Exposed-Service Analysis
//	106 Network Vulnerability Assessment
//	107 Traffic & Firewall-Exposure Analysis
//	108 Finding Verification
//	109 Final Report
var capabilityPhase = map[string]int{
	"network.host_discovery":       101,
	"network.port_scan":            102,
	"network.masscan":              102,
	"network.dns_enum":             103,
	"network.tls_assess":           104,
	"network.vuln_scan":            106,
	"network.vuln_scan_aggressive": 106,
	"network.nuclei_scan":          106,
	"network.capture":              107,
}

// PhaseFor returns the methodology phase a capability advances and whether it is
// mapped. Unmapped (false) means "coverage for this capability is not known
// here" — callers must not treat it as covering phase 0.
func PhaseFor(capID string) (int, bool) {
	p, ok := capabilityPhase[capID]
	return p, ok
}

// PhasesCovered returns the distinct, sorted methodology phase IDs advanced by
// the given capability IDs. The caller must pass ONLY capabilities that ran to a
// real outcome (StatusFound / StatusClean) — never a blocked, refused,
// not-assessable or errored run — so a test that did not actually execute can
// never be counted as covering its phase. Unmapped capability IDs are ignored.
func PhasesCovered(executedCapIDs []string) []int {
	seen := map[int]bool{}
	for _, id := range executedCapIDs {
		if p, ok := capabilityPhase[id]; ok {
			seen[p] = true
		}
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// MappedCapabilityIDs returns the capability IDs that have a phase mapping,
// sorted — useful for tests and for reporting which capabilities contribute to
// automatic coverage.
func MappedCapabilityIDs() []string {
	ids := make([]string, 0, len(capabilityPhase))
	for id := range capabilityPhase {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
