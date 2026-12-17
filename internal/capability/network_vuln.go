package capability

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// network_vuln.go adds the active vulnerability-assessment capabilities Category
// B was missing. B had recon and fingerprinting (net_port_scan runs nmap -sV,
// which only IDENTIFIES a service version — e.g. "OpenSSH 6.9" came back as info,
// not a vulnerability) but nothing that checks a live host for KNOWN
// vulnerabilities. Three capabilities close that gap, and each one selects its
// NSE script families by the target OS (the operator's "best tools depending on
// the OS"):
//
//   - net_vuln_scan            (read-only, active)    safe + non-intrusive nmap NSE
//                                                      vuln scripts + version→CVE
//                                                      (vulners); DoS and intrusive
//                                                      scripts excluded, so it is
//                                                      safe to run inside a scan.
//   - net_vuln_scan_aggressive (intrusive, approval)  the intrusive NSE vuln/exploit
//                                                      scripts that actively probe a
//                                                      flaw (MS17-010-class). DoS is
//                                                      ALWAYS excluded (B's no-DoS
//                                                      rule). Gated by the policy gate
//                                                      (approval, plus operator-present
//                                                      where the discipline requires
//                                                      it); never auto-fired.
//   - net_nuclei_scan          (read-only, active)    a second engine: nuclei CVE /
//                                                      network / misconfig templates,
//                                                      OS-tuned by tag.
//
// All three normalize into the same Finding shape and OFFER a Pivot into the
// existing exploitation.exploit_lookup capability, so a CVE flows on to the local
// exploit-candidate lookup without anything auto-firing. Rate governance is
// injected downstream by the executor (as for net_port_scan), so the adapters
// stay declarative. Scans are deliberately privilege-free (TCP connect, no -O /
// UDP scan, which abort without root): OS awareness comes from the NSE script
// families and curated ports, not from a privileged OS-detection pass. The
// trade-off — UDP-only services such as SNMP and nmap's own OS fingerprint are
// not probed — is documented on each capability.

// --- OS selection -----------------------------------------------------------

// validateOSClass normalizes the target-OS hint to the closed vocabulary. An
// empty value means "auto" (OS-agnostic safe set).
func validateOSClass(v string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "auto":
		return "auto", nil
	case "windows", "win":
		return "windows", nil
	case "linux", "unix":
		return "linux", nil
	case "macos", "mac", "osx", "darwin":
		return "macos", nil
	case "network", "router", "switch", "device", "iot":
		return "network", nil
	default:
		return "", fmt.Errorf("unknown os %q (want windows|linux|macos|network|auto)", v)
	}
}

// osOf reads the validated os input, defaulting to "auto" when absent.
func osOf(in map[string]string) string {
	if v, ok := in["os"]; ok && v != "" {
		return v
	}
	return "auto"
}

// --- nmap argv construction -------------------------------------------------

// nmapVulnArgv builds the nmap command for the vulnerability scan. The script
// selector is one argv element (categories + explicit names joined by commas);
// the model never contributes to it. aggressive swaps the safe selector for the
// intrusive vuln/exploit set, with the DoS category excluded in both cases.
func nmapVulnArgv(host, osc string, aggressive bool) []string {
	argv := []string{"nmap", "-Pn", "-sT", "-sV"}

	var boolexpr string
	if aggressive {
		boolexpr = "(vuln or exploit) and not dos"
	} else {
		boolexpr = "(vuln or safe) and not (intrusive or dos or exploit)"
	}
	// vulners maps the -sV service version to CVEs (best-effort: it queries the
	// Vulners API and degrades to nothing when the host has no egress).
	items := []string{boolexpr, "vulners"}

	var ports string
	switch osc {
	case "windows":
		items = append(items, "smb-os-discovery", "smb-security-mode", "smb2-security-mode", "smb2-capabilities", "rdp-ntlm-info")
		if aggressive {
			items = append(items, "smb-vuln-ms17-010", "smb-vuln-ms08-067", "smb-vuln-cve-2017-7494", "rdp-vuln-ms12-020")
		}
		ports = "135,139,445,3389,5985,1433,80,443"
	case "linux":
		items = append(items, "ssh2-enum-algos", "nfs-showmount", "rpcinfo")
		if aggressive {
			items = append(items, "ftp-vsftpd-backdoor", "distcc-cve2004-2687")
		}
	case "macos":
		items = append(items, "afp-serverinfo", "afp-showmount", "afp-path-vuln", "ssh2-enum-algos")
	case "network":
		items = append(items, "snmp-info", "snmp-sysdescr", "ssl-cert", "ssl-enum-ciphers", "http-headers")
		if aggressive {
			items = append(items, "snmp-brute", "http-default-accounts")
		}
		ports = "22,23,53,80,161,443,8080,8443"
	default: // auto — OS-agnostic safe set, no privileged OS detection
	}

	if ports != "" {
		argv = append(argv, "-p", ports)
	} else {
		argv = append(argv, "--top-ports", "1000")
	}
	argv = append(argv, "--script", strings.Join(items, ","), "--script-timeout", "180s", "-oN", "-", host)
	return argv
}

// nucleiArgv builds the nuclei command: JSONL output, no update check, OS-tuned
// template tags. Read-only detection templates only (severity-capped set).
func nucleiArgv(host, osc string) []string {
	tags := "cve,network,misconfiguration,default-login"
	switch osc {
	case "windows":
		tags = "cve,network,smb,rdp,default-login"
	case "network":
		tags = "cve,network,snmp,router,iot,default-login"
	}
	return []string{
		"nuclei", "-u", host, "-tags", tags,
		"-severity", "low,medium,high,critical",
		"-jsonl", "-silent", "-disable-update-check",
		"-timeout", "10", "-retries", "1",
	}
}

// --- severity mapping -------------------------------------------------------

func sevFromCVSS(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	case score > 0:
		return "low"
	default:
		return "info"
	}
}

func sevFromNuclei(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	default:
		return "info"
	}
}

// lookupPivot offers the local exploit lookup for a CVE. It is data on the
// finding — nothing here runs it.
func lookupPivot(cve string) Pivot {
	return Pivot{CapabilityID: "exploitation.exploit_lookup", Reason: "look up local exploit candidates for " + cve}
}

// --- nmap NSE normalizer ----------------------------------------------------

var (
	cveRe        = regexp.MustCompile(`CVE-\d{4}-\d{3,7}`)
	vulnersLine  = regexp.MustCompile(`(CVE-\d{4}-\d{3,7})\s+(\d+\.\d)`)
	nseScriptHdr = regexp.MustCompile(`^\|[_ ]?\s*([a-z0-9][a-z0-9_-]+):\s*$`)
)

// normalizeNmapVuln turns nmap NSE "-oN -" output into findings. Two kinds:
//   - vulners lines "CVE-YYYY-NNNN  7.5  https://…" → a version-inferred finding,
//     confidence needs-review (banner-derived, not confirmed on the live service),
//     severity from the CVSS score.
//   - any NSE script block reporting VULNERABLE → a tool-asserted finding at the
//     script granularity, carrying every CVE named in the block.
//
// Each finding offers an exploit_lookup pivot for its CVE(s). Nothing matched
// returns no findings (the runner records the scan as clean, not a fake pass).
func normalizeNmapVuln(raw ExecResult, in map[string]string) ([]Finding, error) {
	lines := strings.Split(raw.Output, "\n")
	seen := map[string]bool{}
	var fs []Finding

	// (a) vulners CVE + CVSS lines.
	for _, ln := range lines {
		m := vulnersLine.FindStringSubmatch(ln)
		if m == nil {
			continue
		}
		cve := m[1]
		if seen[cve] {
			continue
		}
		seen[cve] = true
		score, _ := strconv.ParseFloat(m[2], 64)
		fs = append(fs, Finding{
			Severity: sevFromCVSS(score), Status: StatusFound, Confidence: "needs-review",
			Title:    fmt.Sprintf("Potential %s (CVSS %.1f)", cve, score),
			Detail:   "version-inferred from the service banner (nmap vulners); confirm against the live service",
			Evidence: []Evidence{{Kind: "output-excerpt", Detail: strings.TrimSpace(ln)}},
			Pivots:   []Pivot{lookupPivot(cve)},
		})
	}

	// (b) NSE script blocks: a block starts at a "| <script-id>:" header and runs
	// over the following "|"-prefixed lines. A block containing VULNERABLE is a
	// finding carrying every CVE named anywhere in the block.
	curID := ""
	var block []string
	flush := func() {
		if curID == "" {
			return
		}
		text := strings.Join(block, "\n")
		if strings.Contains(text, "VULNERABLE") {
			key := "vuln:" + curID
			if !seen[key] {
				seen[key] = true
				cves := uniqueCVEs(cveRe.FindAllString(text, -1))
				detail := "nmap NSE reported this check VULNERABLE"
				var pivots []Pivot
				if len(cves) > 0 {
					detail += " (" + strings.Join(cves, ", ") + ")"
					for _, c := range cves {
						pivots = append(pivots, lookupPivot(c))
					}
				}
				sev := "high"
				if strings.Contains(strings.ToUpper(text), "CRITICAL") {
					sev = "critical"
				}
				fs = append(fs, Finding{
					Severity: sev, Status: StatusFound, Confidence: "tool-asserted",
					Title:    "Vulnerable: " + curID,
					Detail:   detail,
					Evidence: []Evidence{{Kind: "command", Detail: "nmap --script " + curID}},
					Pivots:   pivots,
				})
			}
		}
		curID, block = "", nil
	}
	for _, ln := range lines {
		if m := nseScriptHdr.FindStringSubmatch(ln); m != nil {
			flush()
			curID = m[1]
			block = nil
			continue
		}
		if curID != "" {
			if strings.HasPrefix(ln, "|") {
				block = append(block, ln)
				continue
			}
			flush()
		}
	}
	flush()

	// §14.13 fail-closed: a scan that did NOT complete must never read as "clean".
	// A finished `nmap -oN` run always prints an "Nmap done:" trailer; its absence
	// (a timeout-killed/truncated run, or an executor error) with no findings means
	// the host was not actually assessed — report not_assessable, never a fake pass.
	// Partial findings are still real, so this only applies when nothing matched.
	if len(fs) == 0 {
		if inc, reason := nmapIncomplete(raw); inc {
			return scanNotAssessable("Vulnerability scan not assessable (nmap did not complete)", reason, "nmap --script vuln"), nil
		}
	}

	return fs, nil
}

// nmapIncomplete reports whether an nmap NSE run failed to run to completion, so
// an empty result must be not_assessable rather than a false clean. The "Nmap
// done:" trailer is nmap's own completion marker and is the authoritative signal,
// independent of how a given executor surfaces a timeout kill (negative exit on a
// signal, or a context-deadline error).
func nmapIncomplete(raw ExecResult) (bool, string) {
	if raw.Err != nil {
		return true, "executor error: " + firstLine(raw.Err.Error())
	}
	if !strings.Contains(raw.Output, "Nmap done") {
		detail := "no 'Nmap done' completion marker in output (scan truncated or killed)"
		if raw.ExitCode != 0 {
			detail += fmt.Sprintf("; nmap exited %d", raw.ExitCode)
		}
		return true, detail
	}
	return false, ""
}

// scanNotAssessable builds the single not_assessable finding a scan normalizer
// returns when its tool did not complete (§14.13 fail-closed).
func scanNotAssessable(title, detail, cmd string) []Finding {
	return []Finding{{
		Severity: "info", Status: StatusNotAssessable, Confidence: "needs-review",
		Title: title, Detail: detail,
		Evidence: []Evidence{{Kind: "command", Detail: cmd}},
	}}
}

// uniqueCVEs de-duplicates CVE ids, preserving first-seen order.
func uniqueCVEs(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range in {
		if seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	return out
}

// --- nuclei normalizer ------------------------------------------------------

type nucleiClassification struct {
	CVEID []string `json:"cve-id"`
}

type nucleiInfo struct {
	Name           string               `json:"name"`
	Severity       string               `json:"severity"`
	Classification nucleiClassification `json:"classification"`
}

type nucleiLine struct {
	TemplateID string     `json:"template-id"`
	Info       nucleiInfo `json:"info"`
	MatchedAt  string     `json:"matched-at"`
	Host       string     `json:"host"`
}

// normalizeNetNuclei turns nuclei -jsonl output (one JSON object per line) into
// findings. Each match is a finding at the template's own severity; any CVE in
// the template classification becomes an exploit_lookup pivot.
func normalizeNetNuclei(raw ExecResult, in map[string]string) ([]Finding, error) {
	var fs []Finding
	for _, ln := range strings.Split(raw.Output, "\n") {
		ln = strings.TrimSpace(ln)
		if !strings.HasPrefix(ln, "{") {
			continue
		}
		var n nucleiLine
		if json.Unmarshal([]byte(ln), &n) != nil || n.TemplateID == "" {
			continue
		}
		where := n.MatchedAt
		if where == "" {
			where = n.Host
		}
		var pivots []Pivot
		for _, c := range n.Info.Classification.CVEID {
			if c = strings.TrimSpace(c); c != "" {
				pivots = append(pivots, lookupPivot(c))
			}
		}
		title := n.Info.Name
		if title == "" {
			title = n.TemplateID
		}
		fs = append(fs, Finding{
			Severity: sevFromNuclei(n.Info.Severity), Status: StatusFound, Confidence: "tool-asserted",
			Title:    "nuclei: " + title,
			Detail:   "template " + n.TemplateID + " matched at " + where,
			Evidence: []Evidence{{Kind: "artifact", Detail: "nuclei:" + n.TemplateID}},
			Pivots:   pivots,
		})
	}
	// §14.13 fail-closed: a healthy nuclei run exits 0 (with or without matches).
	// Any non-zero exit or executor error with no matches means the host was NOT
	// assessed — a timeout kill, OR a FATAL such as "no templates provided for
	// scan" when the template corpus is empty — and must be not_assessable, never
	// a false "clean". The stderr reason is surfaced so an empty-templates / no-
	// egress install gap is visible rather than hidden behind a green result.
	if len(fs) == 0 && (raw.Err != nil || raw.ExitCode != 0) {
		reason := firstLine(raw.Stderr)
		if reason == "" && raw.Err != nil {
			reason = firstLine(raw.Err.Error())
		}
		if reason == "" {
			reason = fmt.Sprintf("nuclei exited %d without completing", raw.ExitCode)
		}
		if len(reason) > 160 {
			reason = reason[:160] + "..."
		}
		return scanNotAssessable("Nuclei scan not assessable (did not complete)", reason, "nuclei"), nil
	}
	return fs, nil
}

// --- capability descriptors -------------------------------------------------

// networkVulnCapabilities returns the three vulnerability-assessment capabilities
// appended to Category B by NetworkCapabilities.
func networkVulnCapabilities() []*Capability {
	host := Input{Name: "host", Description: "Target host in scope", Required: true, Validate: validateHost(false)}
	osIn := Input{Name: "os", Description: "Target OS to tune checks: windows|linux|macos|network|auto (default auto)", Validate: validateOSClass}

	return []*Capability{
		{
			ID: "network.vuln_scan", ToolName: "net_vuln_scan", Discipline: "network", Category: "B",
			Title: "Vulnerability scan (safe)",
			Description: "Check a host for known vulnerabilities with non-intrusive nmap NSE vuln scripts " +
				"and version→CVE mapping (vulners), with NSE families chosen by target OS. Read-only: " +
				"DoS and intrusive scripts are excluded. UDP-only services (e.g. SNMP) and nmap OS " +
				"fingerprinting are not probed (privilege-free TCP scan).",
			Inputs:      []Input{host, osIn},
			TargetInput: "host", Effect: ReadOnly, Mode: Active,
			Adapter: func(in map[string]string) ([]string, error) {
				return nmapVulnArgv(in["host"], osOf(in), false), nil
			},
			Normalize: normalizeNmapVuln,
		},
		{
			ID: "network.vuln_scan_aggressive", ToolName: "net_vuln_scan_aggressive", Discipline: "network", Category: "B",
			Title: "Vulnerability scan (aggressive, intrusive)",
			Description: "Run the intrusive nmap NSE vuln/exploit scripts that actively probe a flaw " +
				"(e.g. smb-vuln-ms17-010), OS-targeted. The DoS category is always excluded. Intrusive: " +
				"the policy gate holds it for explicit approval (and an operator present where the " +
				"discipline requires it); it is never auto-fired.",
			Inputs:      []Input{host, osIn},
			TargetInput: "host", Effect: Intrusive, Mode: Approval,
			Adapter: func(in map[string]string) ([]string, error) {
				return nmapVulnArgv(in["host"], osOf(in), true), nil
			},
			Normalize: normalizeNmapVuln,
		},
		{
			ID: "network.nuclei_scan", ToolName: "net_nuclei_scan", Discipline: "network", Category: "B",
			Title: "Nuclei template scan",
			Description: "Scan a host with nuclei CVE / network / misconfiguration templates (a second " +
				"engine alongside the nmap vuln scan, with OS-tuned template tags). Read-only detection.",
			Inputs:      []Input{host, osIn},
			TargetInput: "host", Effect: ReadOnly, Mode: Active,
			Adapter: func(in map[string]string) ([]string, error) {
				return nucleiArgv(in["host"], osOf(in)), nil
			},
			Normalize: normalizeNetNuclei,
		},
	}
}
