package capability

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// network.go implements Category B (Network Security) — the pilot discipline for
// the capability model. Every B capability here is read-only/active with no
// prerequisites except the attended packet capture, which is the clean cutover
// the design doc calls for. Adapters emit greppable (-oG) nmap/masscan output so
// the normalizers parse deterministically; golden-output tests live in
// network_test.go.

// --- input validation -------------------------------------------------------

var (
	// a hostname or IPv4 literal (no port)
	hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	// the same with an optional :port
	hostPortRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?:[0-9]{1,5}$`)
	// shell metacharacters that must never appear even though argv is used
	shellMeta = ";|&$`<>(){}[]!*?\\\"' \t\n\r"
)

func hasMeta(s string) bool { return strings.ContainsAny(s, shellMeta) }

// validateHost accepts a bare hostname/IPv4 (allowPort adds an optional :port).
func validateHost(allowPort bool) func(string) (string, error) {
	return func(v string) (string, error) {
		if hasMeta(v) {
			return "", fmt.Errorf("illegal characters in host %q", v)
		}
		if hostRe.MatchString(v) {
			return v, nil
		}
		if allowPort && hostPortRe.MatchString(v) {
			return v, nil
		}
		return "", fmt.Errorf("not a valid host%s: %q", map[bool]string{true: " (optionally host:port)", false: ""}[allowPort], v)
	}
}

// validateDomain accepts a dotted DNS name.
func validateDomain(v string) (string, error) {
	if hasMeta(v) {
		return "", fmt.Errorf("illegal characters in domain %q", v)
	}
	if !strings.Contains(v, ".") || !hostRe.MatchString(v) {
		return "", fmt.Errorf("not a valid domain: %q", v)
	}
	return v, nil
}

// --- shared greppable-ports parsing -----------------------------------------

type portInfo struct {
	Port    int
	Proto   string
	State   string
	Service string
	Version string
}

// riskyService flags services whose mere exposure is worth a medium finding.
var riskyService = map[string]bool{
	"telnet": true, "ftp": true, "rsh": true, "rlogin": true,
	"vnc": true, "ms-wbt-server": true, "microsoft-ds": true,
	"netbios-ssn": true, "snmp": true, "rpcbind": true, "ldap": true,
}

// parseGreppablePorts extracts open ports from an nmap/masscan "-oG -" stream.
// The relevant line looks like:
//
//	Host: 10.0.0.1 ()	Ports: 22/open/tcp//ssh//OpenSSH 8.9//, 80/open/tcp//http///
func parseGreppablePorts(output string) []portInfo {
	var ports []portInfo
	for _, line := range strings.Split(output, "\n") {
		idx := strings.Index(line, "Ports: ")
		if idx < 0 {
			continue
		}
		list := line[idx+len("Ports: "):]
		for _, entry := range strings.Split(list, ",") {
			fields := strings.Split(strings.TrimSpace(entry), "/")
			if len(fields) < 3 {
				continue
			}
			if strings.ToLower(fields[1]) != "open" {
				continue
			}
			p, err := strconv.Atoi(fields[0])
			if err != nil {
				continue
			}
			pi := portInfo{Port: p, State: "open", Proto: fields[2]}
			if len(fields) > 4 {
				pi.Service = fields[4]
			}
			if len(fields) > 6 {
				pi.Version = fields[6]
			}
			ports = append(ports, pi)
		}
	}
	return ports
}

// parseGreppableUp extracts hosts reported "Status: Up".
func parseGreppableUp(output string) []string {
	var up []string
	for _, line := range strings.Split(output, "\n") {
		if !strings.Contains(line, "Status: Up") {
			continue
		}
		if i := strings.Index(line, "Host: "); i >= 0 {
			rest := line[i+len("Host: "):]
			host := strings.Fields(rest)
			if len(host) > 0 {
				up = append(up, host[0])
			}
		}
	}
	return up
}

// --- Category B capability catalog ------------------------------------------

// NetworkCapabilities returns the Category B capabilities. Masscan and the
// packet capture are included with full gate wiring; their normalizers are
// intentionally conservative pending golden samples.
func NetworkCapabilities() []*Capability {
	caps := []*Capability{
		{
			ID: "network.host_discovery", ToolName: "net_host_discovery", Discipline: "network", Category: "B",
			Title:       "Host discovery",
			Description: "Discover live hosts in scope with an ICMP/ARP ping sweep (nmap -sn). Read-only.",
			Inputs:      []Input{{Name: "host", Description: "Target host or CIDR in scope", Required: true, Validate: validateHost(false)}},
			TargetInput: "host", Effect: ReadOnly, Mode: Active,
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"nmap", "-sn", "-oG", "-", in["host"]}, nil
			},
			Normalize: func(raw ExecResult, in map[string]string) ([]Finding, error) {
				var fs []Finding
				for _, h := range parseGreppableUp(raw.Output) {
					fs = append(fs, Finding{
						Severity: "info", Title: "Live host: " + h, Status: StatusFound,
						Confidence: "tool-asserted",
						Evidence:   []Evidence{{Kind: "command", Detail: "nmap -sn"}},
					})
				}
				return fs, nil
			},
		},
		{
			ID: "network.port_scan", ToolName: "net_port_scan", Discipline: "network", Category: "B",
			Title:       "Port & service scan",
			Description: "Scan the top 100 TCP ports and fingerprint services (nmap -sV). Read-only.",
			Inputs:      []Input{{Name: "host", Description: "Target host in scope", Required: true, Validate: validateHost(false)}},
			TargetInput: "host", Effect: ReadOnly, Mode: Active,
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"nmap", "-Pn", "-sV", "--top-ports", "100", "-oG", "-", in["host"]}, nil
			},
			Normalize: func(raw ExecResult, in map[string]string) ([]Finding, error) {
				var fs []Finding
				for _, p := range parseGreppablePorts(raw.Output) {
					sev := "info"
					if riskyService[strings.ToLower(p.Service)] {
						sev = "medium"
					}
					title := fmt.Sprintf("Open %s/%d %s", p.Proto, p.Port, p.Service)
					fs = append(fs, Finding{
						Severity: sev, Title: strings.TrimSpace(title), Detail: p.Version,
						Status: StatusFound, Confidence: "tool-asserted",
						Evidence: []Evidence{{Kind: "command", Detail: "nmap -sV --top-ports 100"}},
					})
				}
				return fs, nil
			},
		},
		{
			ID: "network.tls_assess", ToolName: "net_tls_assess", Discipline: "network", Category: "B",
			Title:       "TLS/SSL assessment",
			Description: "Assess TLS configuration for weak protocols (sslscan). Read-only.",
			Inputs:      []Input{{Name: "host", Description: "Target host or host:port (defaults :443)", Required: true, Validate: validateHost(true)}},
			TargetInput: "host", Effect: ReadOnly, Mode: Active,
			Adapter: func(in map[string]string) ([]string, error) {
				hp := in["host"]
				if !strings.Contains(hp, ":") {
					hp += ":443"
				}
				return []string{"sslscan", "--no-colour", hp}, nil
			},
			Normalize: normalizeTLS,
		},
		{
			ID: "network.dns_enum", ToolName: "net_dns_enum", Discipline: "network", Category: "B",
			Title:       "DNS enumeration",
			Description: "Enumerate standard DNS records for a domain (dnsrecon -t std). Read-only.",
			Inputs:      []Input{{Name: "domain", Description: "Target DNS domain", Required: true, Validate: validateDomain}},
			TargetInput: "domain", Effect: ReadOnly, Mode: Active,
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"dnsrecon", "-d", in["domain"], "-t", "std"}, nil
			},
			Normalize: func(raw ExecResult, in map[string]string) ([]Finding, error) {
				n := strings.Count(raw.Output, "[*]")
				if n == 0 {
					return nil, nil
				}
				return []Finding{{
					Severity: "info", Status: StatusFound, Confidence: "tool-asserted",
					Title:  fmt.Sprintf("Enumerated %d DNS record line(s) for %s", n, in["domain"]),
					Detail: "standard record enumeration (A/AAAA/NS/MX/SOA/TXT)",
				}}, nil
			},
		},
		{
			ID: "network.masscan", ToolName: "net_masscan", Discipline: "network", Category: "B",
			Title:       "High-speed port sweep",
			Description: "Rate-limited high-speed TCP sweep of ports 1-1000 (masscan). Read-only; rate-capped.",
			Inputs:      []Input{{Name: "host", Description: "Target host or CIDR in scope", Required: true, Validate: validateHost(false)}},
			TargetInput: "host", Effect: ReadOnly, Mode: Active,
			Prereqs: []Prereq{{Kind: PrereqRuntime, Detail: "masscan requires raw-socket (root) capability"}},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"masscan", "-p", "1-1000", in["host"], "--rate", "1000", "-oG", "-"}, nil
			},
			Normalize: func(raw ExecResult, in map[string]string) ([]Finding, error) {
				var fs []Finding
				for _, p := range parseGreppablePorts(raw.Output) {
					fs = append(fs, Finding{
						Severity: "info", Status: StatusFound, Confidence: "tool-asserted",
						Title: fmt.Sprintf("Open %s/%d", p.Proto, p.Port),
					})
				}
				return fs, nil
			},
		},
		{
			ID: "network.capture", ToolName: "net_capture", Discipline: "network", Category: "B",
			Title:       "Packet capture",
			Description: "Capture up to 200 packets to/from a host for traffic analysis (tcpdump). Attended; read-only.",
			Inputs:      []Input{{Name: "host", Description: "Host to capture traffic for", Required: true, Validate: validateHost(false)}},
			TargetInput: "host", Effect: ReadOnly, Mode: Attended,
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"timeout", "60", "tcpdump", "-c", "200", "-nn", "host", in["host"]}, nil
			},
			Normalize: func(raw ExecResult, in map[string]string) ([]Finding, error) {
				lines := strings.Count(strings.TrimSpace(raw.Output), "\n")
				if lines == 0 {
					return nil, nil
				}
				return []Finding{{
					Severity: "info", Status: StatusFound, Confidence: "tool-asserted",
					Title: fmt.Sprintf("Captured ~%d packet line(s) for %s", lines, in["host"]),
				}}, nil
			},
		},
	}
	return append(caps, networkVulnCapabilities()...)
}

// normalizeTLS flags enabled weak TLS/SSL protocol versions from sslscan output.
func normalizeTLS(raw ExecResult, in map[string]string) ([]Finding, error) {
	weak := map[string]string{"SSLv2": "high", "SSLv3": "high", "TLSv1.0": "medium", "TLSv1.1": "medium"}
	var fs []Finding
	for _, line := range strings.Split(raw.Output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		proto := fields[0]
		enabled := strings.EqualFold(fields[1], "enabled")
		if sev, ok := weak[proto]; ok && enabled {
			fs = append(fs, Finding{
				Severity: sev, Status: StatusFound, Confidence: "tool-asserted",
				Title:    "Weak TLS protocol enabled: " + proto,
				Detail:   "deprecated protocol accepted by the server",
				Evidence: []Evidence{{Kind: "output-excerpt", Detail: strings.TrimSpace(line)}},
			})
		}
	}
	return fs, nil
}
