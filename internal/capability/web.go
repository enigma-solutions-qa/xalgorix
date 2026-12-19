package capability

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// web.go implements Category A (Web Application Security). Unlike the passive
// (H) and hardware-gated (D) disciplines, A's capabilities target a LIVE URL, so
// TargetInput is set and the full gate applies — in particular the live-vs-lab
// rule: a mutating probe aimed at a read-only-only live product (Demo Store
// :3010) is REDIRECTED to its disposable lab substitute (juice-shop :3100)
// rather than run against production. Recon capabilities are read-only/active;
// the SQLi/XSS probes are mutating and approval-gated, and a confirmed finding
// OFFERS a pivot to exploitation (never auto-fires it).

// validateURL accepts an http(s) URL and rejects shell-dangerous characters.
// argv is used (not a shell), so URL-legal characters like ? = * are allowed;
// quoting/metacharacters that enable argument or shell abuse are rejected.
var urlDangerous = " \t\n\r\"'`;|&$<>(){}[]\\"

func validateURL(v string) (string, error) {
	if strings.ContainsAny(v, urlDangerous) {
		return "", fmt.Errorf("illegal characters in url %q", v)
	}
	u, err := url.Parse(v)
	if err != nil {
		return "", fmt.Errorf("not a valid url %q: %w", v, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("url must be http(s) with a host: %q", v)
	}
	return v, nil
}

func urlInput() []Input {
	return []Input{{
		Name:        "url",
		Description: "Target application URL in scope (http/https)",
		Required:    true,
		Validate:    validateURL,
	}}
}

var nucleiSevRe = regexp.MustCompile(`\[(info|low|medium|high|critical)\]`)

// WebCapabilities returns the Category A capabilities.
func WebCapabilities() []*Capability {
	return []*Capability{
		{
			ID: "web.tech_fingerprint", ToolName: "web_tech_fingerprint", Discipline: "web", Category: "A",
			Title:       "Technology fingerprint",
			Description: "Fingerprint server, framework and library technologies (whatweb). Read-only.",
			Inputs:      urlInput(), TargetInput: "url", Effect: ReadOnly, Mode: Active,
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"whatweb", "--color=never", "--no-errors", in["url"]}, nil
			},
			Normalize: normalizeWhatweb,
		},
		{
			ID: "web.content_discovery", ToolName: "web_content_discovery", Discipline: "web", Category: "A",
			Title:       "Route & content discovery",
			Description: "Discover routes, directories and endpoints (feroxbuster). Read-only, active.",
			Inputs:      urlInput(), TargetInput: "url", Effect: ReadOnly, Mode: Active,
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"feroxbuster", "--silent", "--no-recursion", "-u", in["url"]}, nil
			},
			Normalize: normalizeFerox,
		},
		{
			ID: "web.nuclei_scan", ToolName: "web_nuclei_scan", Discipline: "web", Category: "A",
			Title:       "Templated vulnerability scan",
			Description: "Scan for known-vulnerability signatures with nuclei (safe templates). Read-only, active.",
			Inputs:      urlInput(), TargetInput: "url", Effect: ReadOnly, Mode: Active,
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"nuclei", "-u", in["url"], "-silent", "-no-color"}, nil
			},
			Normalize: normalizeNuclei,
		},
		{
			ID: "web.sqli_probe", ToolName: "web_sqli_probe", Discipline: "web", Category: "A",
			Title:       "SQL injection probe",
			Description: "Probe a parameter for SQL injection (sqlmap --batch). MUTATING: approval-gated; redirected to the lab substitute on a read-only-only live target.",
			Inputs:      urlInput(), TargetInput: "url", Effect: Mutating, Mode: Approval,
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"sqlmap", "-u", in["url"], "--batch", "--level", "1", "--risk", "1"}, nil
			},
			Normalize: normalizeSQLi,
		},
		{
			ID: "web.xss_probe", ToolName: "web_xss_probe", Discipline: "web", Category: "A",
			Title:       "Cross-site scripting probe",
			Description: "Probe for reflected/stored XSS (dalfox). MUTATING: approval-gated; redirected to the lab substitute on a read-only-only live target.",
			Inputs:      urlInput(), TargetInput: "url", Effect: Mutating, Mode: Approval,
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"dalfox", "url", in["url"], "--silence", "--no-color"}, nil
			},
			Normalize: normalizeXSS,
		},
	}
}

// normalizeWhatweb turns a whatweb one-liner into an info finding listing tech.
func normalizeWhatweb(raw ExecResult, in map[string]string) ([]Finding, error) {
	line := strings.TrimSpace(raw.Output)
	if line == "" {
		// whatweb prints one line for every target that answers, whatever the
		// HTTP status. It runs with --no-errors and exits 0 when the target does
		// not answer at all (connection refused, no route, DNS failure), so no
		// output means nothing was fingerprinted. That is not a clean result.
		target := in["url"]
		return []Finding{{
			Severity: "info", Status: StatusNotAssessable, Target: target,
			Title:    "Technology fingerprint: not assessable",
			Detail:   "the target gave no response to fingerprint (unreachable, refused the connection, or did not answer in time)",
			Evidence: []Evidence{{Kind: "command", Detail: "whatweb: no output"}},
		}}, nil
	}
	// whatweb prints "<url> [200 OK] Apache, Country[...], JQuery, PHP[7.4], ..."
	var tech string
	if i := strings.Index(line, "]"); i >= 0 && i+1 < len(line) {
		tech = strings.TrimSpace(line[i+1:])
	} else {
		tech = line
	}
	return []Finding{{
		Severity: "info", Status: StatusFound, Confidence: "tool-asserted",
		Title:    "Technology fingerprint",
		Detail:   tech,
		Evidence: []Evidence{{Kind: "command", Detail: "whatweb"}},
	}}, nil
}

// normalizeFerox parses feroxbuster --silent lines ("<status> ... <url>").
func normalizeFerox(raw ExecResult, in map[string]string) ([]Finding, error) {
	var fs []Finding
	for _, line := range strings.Split(raw.Output, "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) < 2 {
			continue
		}
		if len(f[0]) != 3 || f[0][0] < '1' || f[0][0] > '5' {
			continue
		}
		u := f[len(f)-1]
		if !strings.Contains(u, "://") {
			continue
		}
		sev := "info"
		if f[0] == "200" || f[0] == "403" {
			sev = "low" // an exposed/forbidden path is worth a look
		}
		fs = append(fs, Finding{
			Severity: sev, Status: StatusFound, Confidence: "tool-asserted",
			Title:    "Discovered path (" + f[0] + "): " + u,
			Evidence: []Evidence{{Kind: "command", Detail: "feroxbuster"}},
		})
	}
	return fs, nil
}

// normalizeNuclei parses nuclei -silent lines ("[id] [proto] [severity] url").
func normalizeNuclei(raw ExecResult, in map[string]string) ([]Finding, error) {
	var fs []Finding
	for _, line := range strings.Split(raw.Output, "\n") {
		l := strings.TrimSpace(line)
		if l == "" || !strings.HasPrefix(l, "[") {
			continue
		}
		sev := "info"
		if m := nucleiSevRe.FindStringSubmatch(l); m != nil {
			sev = m[1]
		}
		id := l
		if i := strings.Index(l, "]"); i > 0 {
			id = l[1:i]
		}
		fs = append(fs, Finding{
			Severity: sev, Status: StatusFound, Confidence: "tool-asserted",
			Title:    "nuclei: " + id,
			Detail:   l,
			Evidence: []Evidence{{Kind: "output-excerpt", Detail: l}},
		})
	}
	return fs, nil
}

// exploitationPivot is the OFFER a confirmed exploitable finding carries: search
// for a matching exploit/PoC. It is never auto-run.
func exploitationPivot(reason string) []Pivot {
	return []Pivot{{CapabilityID: "exploitation.exploit_lookup", Reason: reason}}
}

// normalizeSQLi flags a confirmed SQL injection and offers an exploitation pivot.
func normalizeSQLi(raw ExecResult, in map[string]string) ([]Finding, error) {
	low := strings.ToLower(raw.Output)
	if !strings.Contains(low, "is vulnerable") && !strings.Contains(low, "injectable") {
		return nil, nil
	}
	return []Finding{{
		Severity: "high", Status: StatusFound, Confidence: "validated",
		Title:    "SQL injection confirmed",
		Detail:   "sqlmap reported an injectable parameter",
		Evidence: []Evidence{{Kind: "command", Detail: "sqlmap --batch"}},
		Pivots:   exploitationPivot("confirmed SQLi — search for a matching exploitation technique/PoC (offer only)"),
	}}, nil
}

// normalizeXSS flags a confirmed XSS and offers an exploitation pivot.
func normalizeXSS(raw ExecResult, in map[string]string) ([]Finding, error) {
	if !strings.Contains(raw.Output, "[POC]") && !strings.Contains(raw.Output, "[VULN]") {
		return nil, nil
	}
	var poc string
	for _, line := range strings.Split(raw.Output, "\n") {
		if strings.Contains(line, "[POC]") || strings.Contains(line, "[VULN]") {
			poc = strings.TrimSpace(line)
			break
		}
	}
	return []Finding{{
		Severity: "high", Status: StatusFound, Confidence: "validated",
		Title:    "Cross-site scripting confirmed",
		Detail:   "dalfox reported a working XSS vector",
		Evidence: []Evidence{{Kind: "output-excerpt", Detail: poc}},
		Pivots:   exploitationPivot("confirmed XSS — search for a matching exploitation technique/PoC (offer only)"),
	}}, nil
}
