package capability

import (
	"regexp"
	"strconv"
	"strings"
)

// credentials.go implements Category G's primary discipline `credentials`
// (Password Security). hash_audit is an offline, read-only audit of a SUPPLIED
// hash file; auth_test is a controlled, rate-constrained online authentication
// test — intrusive, scope-gated, attended + approval (credentials exploitation
// is attended), so no uncontrolled spraying/lockout runs unattended. Recovered
// passwords are NEVER written into findings — only counts/usernames, value
// redacted. (G also borrows the cross-cutting exploitation.exploit_lookup.)

var usernameRe = regexp.MustCompile(`^[A-Za-z0-9._@-]+$`)

func validUsername(v string) (string, error) {
	if hasMeta(v) || !usernameRe.MatchString(v) {
		return "", &invalidInput{"username", v}
	}
	return v, nil
}

type invalidInput struct{ what, val string }

func (e *invalidInput) Error() string { return "not a valid " + e.what + ": " + e.val }

// CredentialsCapabilities returns the Category G (credentials) capabilities.
func CredentialsCapabilities() []*Capability {
	return []*Capability{
		{
			ID: "credentials.hash_audit", ToolName: "cred_hash_audit", Discipline: "credentials", Category: "G",
			Title:       "Offline password-hash audit",
			Description: "Audit a supplied password-hash file for weak/crackable hashes (john/hashcat). Offline, read-only; recovered values are never reported, only counts.",
			Inputs:      binPathInput("Path to the supplied hash file"), TargetInput: "", Effect: ReadOnly, Mode: Passive,
			Prereqs: []Prereq{{Kind: PrereqTarget, Detail: "a supplied hash file is required"}},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"john", "--show", in["path"]}, nil
			},
			Normalize: normalizeHashAudit,
		},
		{
			ID: "credentials.auth_test", ToolName: "cred_auth_test", Discipline: "credentials", Category: "G",
			Title:       "Controlled online authentication test",
			Description: "Rate-constrained online credential test against an authorised target+account (hydra, low parallelism, no lockout). INTRUSIVE: scope + attended + approval; a valid credential offers an authenticated-access pivot.",
			Inputs: []Input{
				{Name: "proto", Description: "Service protocol", Required: true, Validate: validProto},
				{Name: "target", Description: "Authorised target (host or host:port)", Required: true, Validate: validateHost(true)},
				{Name: "user", Description: "Explicit account to test (no spraying)", Required: true, Validate: validUsername},
			},
			TargetInput: "target", Effect: Intrusive, Mode: Approval,
			Adapter: func(in map[string]string) ([]string, error) {
				// rate-constrained: -t 4 (low parallelism), -f (stop on first hit),
				// single explicit account; never a spray/lockout run.
				return []string{"hydra", "-t", "4", "-f", "-l", in["user"], "-P", "wordlist.txt", in["target"], in["proto"]}, nil
			},
			Normalize: normalizeAuthTest,
		},
	}
}

var crackedRe = regexp.MustCompile(`(\d+)\s+password hash(?:es)? cracked`)

// normalizeHashAudit reports how many hashes were crackable — never the values.
func normalizeHashAudit(raw ExecResult, in map[string]string) ([]Finding, error) {
	if m := crackedRe.FindStringSubmatch(raw.Output); m != nil {
		if n, _ := strconv.Atoi(m[1]); n > 0 {
			return []Finding{{Severity: "high", Status: StatusFound, Confidence: "validated",
				Title:    strconv.Itoa(n) + " weak password hash(es) crackable (values redacted)",
				Evidence: []Evidence{{Kind: "command", Detail: "john --show"}},
				Pivots:   exploitationPivot("crackable credentials recovered — authenticated access is a separate approved step (offer only)")}}, nil
		}
	}
	return []Finding{{Severity: "info", Status: StatusClean, Confidence: "tool-asserted",
		Title: "No weak hashes cracked in the audit", Evidence: []Evidence{{Kind: "command", Detail: "john --show"}}}}, nil
}

// normalizeAuthTest reports a recovered credential by username only — the
// password value is never surfaced.
func normalizeAuthTest(raw ExecResult, in map[string]string) ([]Finding, error) {
	if strings.Contains(raw.Output, "login:") || strings.Contains(strings.ToLower(raw.Output), "valid password found") {
		return []Finding{{Severity: "high", Status: StatusFound, Confidence: "validated",
			Title:    "Valid credential for account " + in["user"] + " (password redacted)",
			Evidence: []Evidence{{Kind: "command", Detail: "hydra (rate-constrained)"}},
			Pivots:   exploitationPivot("valid credential recovered — authenticated access is a separate approved step (offer only)")}}, nil
	}
	return []Finding{{Severity: "info", Status: StatusClean, Confidence: "validated",
		Title: "No valid credential found for the tested account", Evidence: []Evidence{{Kind: "command", Detail: "hydra (rate-constrained)"}}}}, nil
}
