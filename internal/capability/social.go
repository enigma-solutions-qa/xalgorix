package capability

import "strings"

// social.go implements Category M (Social Engineering). Email-auth posture is a
// read-only DNS audit; a phishing simulation is an intrusive, attended +
// approval capability that NEVER auto-delivers to recipients — unattended or
// unapproved it is held, never sent. (The social discipline is marked
// exploitation: attended so the gate requires an operator present.)

func domainInput() []Input {
	return []Input{{Name: "domain", Description: "Target email domain (in scope)", Required: true, Validate: validateHost(false)}}
}

// SocialCapabilities returns the Category M capabilities.
func SocialCapabilities() []*Capability {
	return []*Capability{
		{
			ID: "social.email_auth_audit", ToolName: "soc_email_auth", Discipline: "social", Category: "M",
			Title:       "Email authentication posture (SPF/DKIM/DMARC)",
			Description: "Audit a domain's SPF/DKIM/DMARC configuration (checkdmarc). Read-only DNS audit.",
			Inputs:      domainInput(), TargetInput: "domain", Effect: ReadOnly, Mode: Active,
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"checkdmarc", in["domain"]}, nil
			},
			Normalize: normalizeEmailAuth,
		},
		{
			ID: "social.phishing_sim", ToolName: "soc_phishing_sim", Discipline: "social", Category: "M",
			Title:       "Phishing simulation (authorised)",
			Description: "Launch an APPROVED phishing-simulation campaign (gophish). INTRUSIVE: attended + approval, authorised scope only. Never auto-delivers to unsuspecting recipients.",
			Inputs:      domainInput(), TargetInput: "domain", Effect: Intrusive, Mode: Approval,
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"gophish-campaign", "--domain", in["domain"]}, nil
			},
			Normalize: normalizePhishing,
		},
	}
}

func normalizeEmailAuth(raw ExecResult, in map[string]string) ([]Finding, error) {
	low := strings.ToLower(raw.Output)
	var fs []Finding
	if !strings.Contains(low, "spf") || strings.Contains(low, "no spf") {
		fs = append(fs, Finding{Severity: "medium", Status: StatusFound, Confidence: "tool-asserted",
			Title: "SPF record missing or not found", Evidence: []Evidence{{Kind: "command", Detail: "checkdmarc"}}})
	}
	if strings.Contains(low, "p=none") || strings.Contains(low, "no dmarc") {
		fs = append(fs, Finding{Severity: "medium", Status: StatusFound, Confidence: "tool-asserted",
			Title: "DMARC absent or not enforced (p=none)", Evidence: []Evidence{{Kind: "command", Detail: "checkdmarc"}}})
	}
	if len(fs) == 0 {
		return []Finding{{Severity: "info", Status: StatusClean, Confidence: "tool-asserted",
			Title: "Email authentication appears configured", Evidence: []Evidence{{Kind: "command", Detail: "checkdmarc"}}}}, nil
	}
	return fs, nil
}

func normalizePhishing(raw ExecResult, in map[string]string) ([]Finding, error) {
	return []Finding{{Severity: "info", Status: StatusFound, Confidence: "needs-review",
		Title: "Approved phishing simulation executed (results reviewed manually)",
		Evidence: []Evidence{{Kind: "command", Detail: "gophish"}}}}, nil
}
