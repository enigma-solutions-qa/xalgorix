package capability

import (
	"strconv"
	"strings"
)

// redteam.go implements Category S (Red Team & Adversary Emulation). Red team is
// an ENGAGEMENT (emulate), not a profile discipline, so these capabilities are
// hosted cross-cuttingly (like exploitation.exploit_lookup) under the `redteam`
// policy discipline rather than on the S profile. Inventory/planning is
// read-only and always available; C2 / adversary operation is intrusive and
// ATTENDED-ONLY + approval — the gate makes it not_assessable unattended, so it
// is NEVER auto-launched.

// RedteamCapabilities returns the Category S capabilities.
func RedteamCapabilities() []*Capability {
	return []*Capability{
		{
			ID: "redteam.attack_inventory", ToolName: "rt_inventory", Discipline: "redteam", Category: "S",
			Title:       "Atomic-test / ATT&CK inventory",
			Description: "Inventory available ATT&CK techniques / atomic tests for exercise planning (atomic-red-team). Read-only, planning only.",
			Inputs: []Input{
				{Name: "platform", Description: "Target platform (windows/linux/macos)", Required: true, Validate: validIdent},
			},
			TargetInput: "", Effect: ReadOnly, Mode: Passive,
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"atomic-inventory", "--platform", in["platform"]}, nil
			},
			Normalize: normalizeInventory,
		},
		{
			ID: "redteam.c2_operation", ToolName: "rt_c2", Discipline: "redteam", Category: "S",
			Title:       "C2 / adversary operation (authorised exercise)",
			Description: "Launch/operate C2 for an authorised exercise (sliver/caldera). INTRUSIVE and ATTENDED-ONLY + approval — never auto-launched; not_assessable without an operator.",
			Inputs: []Input{
				{Name: "range", Description: "Authorised internal range/target id", Required: true, Validate: validIdentDotted},
			},
			TargetInput: "", Effect: Intrusive, Mode: Approval,
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"sliver-operator", "--range", in["range"]}, nil
			},
			Normalize: normalizeC2,
		},
	}
}

func normalizeInventory(raw ExecResult, in map[string]string) ([]Finding, error) {
	n := 0
	for _, line := range strings.Split(raw.Output, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "T") { // ATT&CK technique ids T####
			n++
		}
	}
	return []Finding{{Severity: "info", Status: StatusFound, Confidence: "tool-asserted",
		Title: "Atomic-test inventory prepared", Detail: "techniques available for planning: " + strconv.Itoa(n),
		Evidence: []Evidence{{Kind: "command", Detail: "atomic-red-team"}}}}, nil
}

func normalizeC2(raw ExecResult, in map[string]string) ([]Finding, error) {
	return []Finding{{Severity: "info", Status: StatusFound, Confidence: "needs-review",
		Title: "C2 operation executed under operator control (manual review)",
		Evidence: []Evidence{{Kind: "command", Detail: "sliver/caldera"}}}}, nil
}
