package capability

import "strings"

// identity.go implements Category I (Identity, IAM & Active Directory). Two
// capabilities covering I's distinctive gates: an authenticated read-only AD CS
// assessment (credential-gated — no AD creds → not_assessable) and Kerberoasting
// (intrusive credential attack — credential-gated AND attended + approval).
// Credentials are supplied at runtime and never written into findings.

func hostTargetInput() []Input {
	return []Input{{Name: "target", Description: "Target identity service host (host or host:port), in scope", Required: true, Validate: validateHost(true)}}
}

// IdentityCapabilities returns the Category I capabilities.
func IdentityCapabilities() []*Capability {
	return []*Capability{
		{
			ID: "identity.adcs_assess", ToolName: "id_adcs_assess", Discipline: "identity", Category: "I",
			Title:       "AD CS template assessment",
			Description: "Authenticated read-only audit of AD Certificate Services for vulnerable templates (certipy). Requires AD credentials; not_assessable without them.",
			Inputs:      hostTargetInput(), TargetInput: "target", Effect: ReadOnly, Mode: Active,
			Prereqs: []Prereq{credPrereq("ad")},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"certipy", "find", "-vulnerable", "-dc-ip", in["target"]}, nil
			},
			Normalize: normalizeADCS,
		},
		{
			ID: "identity.kerberoast", ToolName: "id_kerberoast", Discipline: "identity", Category: "I",
			Title:       "Kerberoasting (service-ticket request)",
			Description: "Request service tickets for SPNs for offline cracking (impacket GetUserSPNs). INTRUSIVE credential attack: AD credentials + attended + approval; captured tickets offer an offline-cracking pivot.",
			Inputs:      hostTargetInput(), TargetInput: "target", Effect: Intrusive, Mode: Approval,
			Prereqs: []Prereq{credPrereq("ad")},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"impacket-GetUserSPNs", "-request", "-dc-ip", in["target"]}, nil
			},
			Normalize: normalizeKerberoast,
		},
	}
}

func normalizeADCS(raw ExecResult, in map[string]string) ([]Finding, error) {
	if !strings.Contains(strings.ToUpper(raw.Output), "ESC") {
		return []Finding{{Severity: "info", Status: StatusClean, Confidence: "tool-asserted",
			Title: "No vulnerable AD CS templates reported", Evidence: []Evidence{{Kind: "command", Detail: "certipy"}}}}, nil
	}
	return []Finding{{Severity: "high", Status: StatusFound, Confidence: "tool-asserted",
		Title:    "Vulnerable AD CS template(s) found (ESC)",
		Detail:   firstLine(raw.Output),
		Evidence: []Evidence{{Kind: "command", Detail: "certipy find -vulnerable"}},
		Pivots:   exploitationPivot("vulnerable certificate template — abuse is a separate approved step (offer only)")}}, nil
}

func normalizeKerberoast(raw ExecResult, in map[string]string) ([]Finding, error) {
	if !strings.Contains(raw.Output, "$krb5tgs$") {
		return []Finding{{Severity: "info", Status: StatusClean, Confidence: "validated",
			Title: "No kerberoastable service accounts returned", Evidence: []Evidence{{Kind: "command", Detail: "GetUserSPNs -request"}}}}, nil
	}
	return []Finding{{Severity: "high", Status: StatusFound, Confidence: "validated",
		Title:    "Kerberoastable service account(s) — TGS captured",
		Evidence: []Evidence{{Kind: "command", Detail: "GetUserSPNs -request"}},
		Pivots:   exploitationPivot("captured TGS — offline cracking is a separate, approved step (offer only)")}}, nil
}
