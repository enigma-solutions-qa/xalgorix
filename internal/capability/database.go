package capability

import (
	"fmt"
	"strings"
)

// database.go implements Category P (Database & Infrastructure Security). Two
// capabilities covering P's distinctive gates: an authenticated READ-ONLY
// posture assessment (credential-gated — no creds → not_assessable, no
// destructive queries) and a default-credential probe (intrusive — attended +
// approval, scope-gated). No production data is exfiltrated.

var dbProtos = map[string]bool{
	"smb": true, "mssql": true, "mysql": true, "postgres": true,
	"redis": true, "mongodb": true, "winrm": true, "ldap": true, "ssh": true, "ftp": true,
}

func validProto(v string) (string, error) {
	if !dbProtos[strings.ToLower(v)] {
		return "", fmt.Errorf("unsupported protocol %q", v)
	}
	return strings.ToLower(v), nil
}

func protoTargetInputs() []Input {
	return []Input{
		{Name: "proto", Description: "Service protocol (smb/mssql/mysql/postgres/redis/mongodb/winrm/ldap/ssh/ftp)", Required: true, Validate: validProto},
		{Name: "target", Description: "Target service host (host or host:port), in scope", Required: true, Validate: validateHost(true)},
	}
}

// DatabaseCapabilities returns the Category P capabilities.
func DatabaseCapabilities() []*Capability {
	return []*Capability{
		{
			ID: "data_services.db_auth_assess", ToolName: "db_auth_assess", Discipline: "data_services", Category: "P",
			Title:       "Authenticated service posture assessment",
			Description: "Authenticated READ-ONLY config/privilege assessment of a data service (netexec, no destructive queries). Requires credentials; not_assessable without them.",
			Inputs:      protoTargetInputs(), TargetInput: "target", Effect: ReadOnly, Mode: Active,
			Prereqs: []Prereq{credPrereq("db")},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"netexec", in["proto"], in["target"], "--no-progress"}, nil
			},
			Normalize: normalizeDBAuth,
		},
		{
			ID: "data_services.default_creds_probe", ToolName: "db_default_creds", Discipline: "data_services", Category: "P",
			Title:       "Default-credential probe",
			Description: "Test a known default-credential set against a service. INTRUSIVE credential test (may lock accounts): attended + approval, scope-gated; a successful login offers an authenticated-access pivot.",
			Inputs:      protoTargetInputs(), TargetInput: "target", Effect: Intrusive, Mode: Approval,
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"netexec", in["proto"], in["target"], "-u", "defaults.txt", "-p", "defaults.txt", "--no-bruteforce", "--no-progress"}, nil
			},
			Normalize: normalizeDefaultCreds,
		},
	}
}

func normalizeDBAuth(raw ExecResult, in map[string]string) ([]Finding, error) {
	if strings.Contains(raw.Output, "(Pwn3d!)") {
		return []Finding{{Severity: "high", Status: StatusFound, Confidence: "validated",
			Title:    "Administrative access with supplied credentials",
			Evidence: []Evidence{{Kind: "command", Detail: "netexec (authenticated)"}},
			Pivots:   exploitationPivot("admin access confirmed — post-exploitation is a separate approved step (offer only)")}}, nil
	}
	if strings.Contains(raw.Output, "[+]") {
		return []Finding{{Severity: "info", Status: StatusFound, Confidence: "validated",
			Title: "Authenticated (non-admin) — posture reviewed", Evidence: []Evidence{{Kind: "command", Detail: "netexec (authenticated)"}}}}, nil
	}
	return []Finding{{Severity: "info", Status: StatusClean, Confidence: "validated",
		Title: "No privileged access observed with supplied credentials", Evidence: []Evidence{{Kind: "command", Detail: "netexec (authenticated)"}}}}, nil
}

func normalizeDefaultCreds(raw ExecResult, in map[string]string) ([]Finding, error) {
	if strings.Contains(raw.Output, "[+]") {
		return []Finding{{Severity: "high", Status: StatusFound, Confidence: "validated",
			Title:    "Default credentials accepted",
			Evidence: []Evidence{{Kind: "command", Detail: "netexec (default creds)"}},
			Pivots:   exploitationPivot("default credentials work — authenticated access is a separate approved step (offer only)")}}, nil
	}
	return []Finding{{Severity: "info", Status: StatusClean, Confidence: "validated",
		Title: "No default credentials accepted", Evidence: []Evidence{{Kind: "command", Detail: "netexec (default creds)"}}}}, nil
}
