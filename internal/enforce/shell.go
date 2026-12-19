package enforce

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/capability"
	"github.com/xalgord/xalgorix/v4/internal/shellgate"
	"github.com/xalgord/xalgorix/v4/internal/wireless"
)

// The free-form shell (terminal_execute, batch_exec) and python_action reach a
// target without going through a typed capability, so a model that was refused
// net_port_scan could simply run nmap. JudgeShell holds such a command to the
// same authorization a typed capability gets, and AuditShell records it in the
// same audit trail:
//
//   - a command that cannot be shown to stay off the network, or whose
//     destinations cannot be read from its text, is refused (a scan with an
//     engagement included);
//   - a command that names a destination needs an authorized, active engagement
//     whose scope contains every destination, and may not name the operator's own
//     machine (the typed gate's checks, by the same code);
//   - local file processing and the fixed passive-recon lookups need no
//     engagement;
//   - a passive scan is held to the passive floor, with or without an
//     engagement: only those two kinds of command run, and Python never does
//     (it cannot be shown to stay off the network).
//
// JudgeShell decides where a command may reach, not what it may do there. A
// command that changes state on a target, or runs an exploitation tool, is held
// for an operator by the effect hold (effect.go, with the tool-to-effect table
// in shellgate/effects.go), which the agent consults for every command this gate
// releases. The Wi-Fi and Bluetooth radio tools, which the typed layer makes
// attended-only, are held to that attendance here.

// Audit identifiers of a shell command (capability.AuditRecord.Capability).
const (
	ShellExecID   = "shell.exec"
	ShellPythonID = "shell.python"
)

// ShellVerdict is the decision on one shell or Python command.
type ShellVerdict struct {
	// Allowed is whether the command may run.
	Allowed bool
	// Class is what the analysis found: local, passive, network, unrecognized or
	// opaque.
	Class string
	// Reason is the refusal shown to the model (empty when allowed).
	Reason string
	// Hosts are the destinations the command names.
	Hosts []string
	// Target is the destination the verdict turned on: the first one refused, or
	// the first one allowed.
	Target string
	// Audited says the verdict belongs in the audit trail: everything except a
	// command that is purely local.
	Audited bool
	// Effect is the effect class the hold read from the command ("read-only",
	// "mutating", "intrusive") and Approval the operator approval request that
	// released a held one, for the audit record. They are labels: JudgeShell
	// does not set or read them.
	Effect   string
	Approval string

	detail string
}

// JudgeShell decides one command. tool is the model-facing tool name
// ("terminal_execute", "python_action") and r is the analysis of its text.
func (e *Enforcement) JudgeShell(tool string, r shellgate.Result) ShellVerdict {
	if e == nil {
		e = &Enforcement{}
	}
	v := ShellVerdict{Class: r.Class(), Hosts: r.Hosts}

	switch {
	case len(r.Opaque) > 0:
		v.Audited = true
		v.Reason = tool + " is refused: " + strings.Join(r.Opaque, "; ") +
			". A shell command only runs when its program and destinations can be read from its text, in any mode and whatever its engagement says: " +
			"rewrite it as plain commands with literal targets, or use the typed capability for the discipline"
		return v
	case r.Local():
		v.Allowed = true
		return v
	case len(radioPrograms(r)) > 0 && (e.HumanPresent == nil || !e.HumanPresent()):
		// Wi-Fi and Bluetooth radio tools are attended-only as typed capabilities
		// (an operator must be present). The shell has no attendance of its own, so
		// a radio tool run through it is held to the same rule.
		v.Audited = true
		v.Reason = tool + " is refused: " + strings.Join(radioPrograms(r), ", ") +
			" is a radio tool, which only runs with an operator present (an attended specialist scan not started by an API token). " +
			"Use the typed Wi-Fi or Bluetooth capability under an attended specialist, with an authorization"
		return v
	case r.PassiveOnly():
		v.Allowed = true
		v.Audited = true
		v.detail = "passive lookup of " + strings.Join(r.PassiveHosts, ", ") + "; no engagement is needed"
		return v
	}

	// The command can reach a network, or cannot be shown not to.
	v.Audited = true
	reach := reachText(r)
	if e.Passive != nil && e.Passive() {
		// The passive floor. It needs no engagement and none lifts it.
		if len(r.Hosts) > 0 {
			v.Target = r.Hosts[0] // for the audit record: what the command was aimed at
		}
		lead, lift := e.passiveWords()
		if r.Python && len(r.Hosts) == 0 && len(r.NetPrograms) == 0 {
			// Python that names no destination: it is refused because it cannot
			// be shown to stay off the network, not because it was seen to leave.
			v.Reason = lead + tool + " is not run, because Python code cannot be shown to stay off the network. " +
				"Process files with the shell's text tools (grep, jq, sed, awk, sort, cut) or work from the output you already have; " +
				"the passive lookups (certificate transparency, web archives, passive DNS, search engines, passive subdomain tools) still run"
			return v
		}
		v.Reason = lead + tool + " would send traffic (" + reach + "), so it is not run. " +
			"Local file processing and the passive lookups (certificate transparency, web archives, passive DNS, search engines, passive subdomain tools) still run; " +
			lift
		return v
	}
	if eng := e.Engagement; eng != nil && strings.EqualFold(strings.TrimSpace(eng.Mode), "passive") {
		v.Reason = "engagement " + eng.ID + " is passive-only, so " + tool + " is refused: it would send traffic (" + reach + "). Local file processing and the passive lookups still run"
		return v
	}

	what := tool + " (shell command that " + reach + ")"
	var failures []string
	seen := map[string]bool{}
	for _, h := range r.Hosts {
		if ok, why := e.authorizeTarget(what, h); !ok {
			if !seen[why] {
				seen[why] = true
				failures = append(failures, why)
			}
			if v.Target == "" {
				v.Target = h
			}
		}
	}
	if len(r.Hosts) == 0 {
		// A program the gate cannot read, with no destination to scope-check: it
		// needs a valid engagement all the same.
		if ok, why := e.authorizeTarget(what, ""); !ok {
			failures = append(failures, why)
		}
	}
	if len(failures) > 0 {
		v.Reason = failures[0]
		if len(failures) > 1 {
			v.Reason += " (" + strconv.Itoa(len(failures)-1) + " more refusal(s) for other destinations in the same command)"
		}
		v.Reason += ". Local file processing and the passive lookups still run"
		return v
	}

	v.Allowed = true
	if len(r.Hosts) > 0 {
		v.Target = r.Hosts[0]
	}
	v.detail = "authorized by engagement " + e.Engagement.ID + ": " + reach
	return v
}

// radioPrograms are the Wi-Fi and Bluetooth radio tools a command runs (the
// wireless package's list, the one the terminal uses to route them to the
// sidecar and the broker uses to guard it).
func radioPrograms(r shellgate.Result) []string {
	var out []string
	for _, p := range r.Programs {
		if wireless.IsWirelessCommand(p) {
			out = append(out, p)
		}
	}
	return out
}

// reachText says in a few words what a command does, for refusals and the audit
// trail.
func reachText(r shellgate.Result) string {
	var parts []string
	if len(r.Hosts) > 0 {
		parts = append(parts, "reaches "+strings.Join(r.Hosts, ", "))
	}
	if len(r.NetPrograms) > 0 {
		parts = append(parts, "via "+strings.Join(r.NetPrograms, ", "))
	}
	text := strings.Join(parts, " ")
	if len(r.Unrecognized) > 0 {
		unread := "runs a program the gate cannot read (" + strings.Join(r.Unrecognized, ", ") + ")"
		if text == "" {
			return unread
		}
		return text + " and " + unread
	}
	if text == "" {
		return "may reach the network"
	}
	return text
}

// AuditShell writes the verdict to the audit trail, as one record in the same
// log, with the same fields, as a typed capability call. command is the text the
// model sent (secrets are masked and the text truncated). Local commands are not
// recorded.
func (e *Enforcement) AuditShell(tool, command, contextID string, v ShellVerdict) {
	if e == nil || !v.Audited {
		return
	}
	id := ShellExecID
	if tool == "python_action" {
		id = ShellPythonID
	}
	mode := "active"
	switch v.Class {
	case "passive":
		mode = "passive"
	case "opaque":
		mode = "unreadable"
	}
	effectLabel, mode := AuditEffect(v.Effect, mode, v.Allowed && mode == "active")
	rec := capability.AuditRecord{
		Time:       time.Now().UTC(),
		ContextID:  contextID,
		Capability: id,
		Tool:       tool,
		Discipline: "shell",
		Effect:     effectLabel,
		Mode:       mode,
		Target:     v.Target,
		Executed:   v.Allowed,
		Argv:       []string{RedactCommand(command)},
		ApprovalID: v.Approval,
	}
	if v.Allowed {
		rec.Action, rec.Status, rec.Reason = "allow", "allowed", v.detail
	} else {
		rec.Action, rec.Status, rec.Reason = "refuse", "refused", v.Reason
	}
	e.record(rec)
}

const maxAuditCommand = 2048

var commandRedactions = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`(?i)(authorization:\s*(?:bearer|basic|token|digest)?\s*)[^\s'"]+`), "${1}[redacted]"},
	{regexp.MustCompile(`(?i)((?:proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token):\s*)[^'"]+`), "${1}[redacted]"},
	{regexp.MustCompile(`(?i)((?:--user|--proxy-user)[= ]\s*)([^\s:'"]+):[^\s'"]+`), "${1}${2}:[redacted]"},
	{regexp.MustCompile(`(?i)((?:pass(?:word|wd)?|pwd|token|secret|api[_-]?key|apikey|access[_-]?key)[a-z_]*\s*[=:]\s*)[^\s&'"]+`), "${1}[redacted]"},
	{regexp.MustCompile(`(?i)(://[^/\s:@'"]+:)[^/\s@'"]+@`), "${1}[redacted]@"},
	{regexp.MustCompile(`(?i)(sshpass\s+-p\s*)[^\s'"]+`), "${1}[redacted]"},
}

var shortUserRe = regexp.MustCompile(`(-u\s+)([^\s:/'"]+):([^\s/'"]+)`)

// RedactCommand masks the secrets a command line commonly carries (bearer and
// basic credentials, cookies, user:password pairs, password= style values, URL
// credentials) and truncates it for the audit trail. It is best effort: the
// audit log is private to the operator (mode 0600) and this keeps routine
// credentials out of it, not every conceivable one.
func RedactCommand(cmd string) string {
	out := cmd
	for _, r := range commandRedactions {
		out = r.re.ReplaceAllString(out, r.repl)
	}
	out = shortUserRe.ReplaceAllStringFunc(out, func(m string) string {
		sub := shortUserRe.FindStringSubmatch(m)
		if len(sub) == 4 && len(sub[3]) <= 5 && allDigits(sub[3]) {
			return m // -u host:3000 is a target, not a credential
		}
		return sub[1] + sub[2] + ":[redacted]"
	})
	if len(out) > maxAuditCommand {
		out = out[:maxAuditCommand] + "…[truncated " + strconv.Itoa(len(out)-maxAuditCommand) + " bytes]"
	}
	return out
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
