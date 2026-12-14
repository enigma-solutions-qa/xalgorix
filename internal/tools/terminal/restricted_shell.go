package terminal

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Task 2B — source-enforced restricted agent shell.
//
// The typed capability layer (internal/capability) is the sanctioned path for a
// specialist to act on a target: every capability carries an Effect/Mode and is
// gated before it runs. terminal_execute / batch_exec remain as a raw fallback,
// and that fallback is the widest attack surface the agent has: an arbitrary
// shell running as the engine user.
//
// When XALGORIX_AGENT_SHELL=restricted is set, this gate narrows that fallback so
// it can only invoke allow-listed programs with arguments, and cannot use the
// shell features that turn one terminal_execute call into arbitrary code
// execution. It is a *source-enforced* complement to the runtime, image-level
// drop in Dockerfile.agentshell (Task 2A): 2A drops privilege, 2B removes the
// escape vectors regardless of privilege, and is always on when the env var is
// set — it does not depend on how the container was started.
//
// Unlike isBlockedCommand (a best-effort denylist of destructive patterns) this
// is an allow-list on the invoked program of every pipeline segment plus a small
// set of refused constructs. It is still not a substitute for OS isolation; it
// is the "capability gate is the only sanctioned path, and the raw shell is
// deliberately crippled" half of the control.

// restrictedShellEnabled reports whether XALGORIX_AGENT_SHELL=restricted is set.
func restrictedShellEnabled() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("XALGORIX_AGENT_SHELL")), "restricted")
}

// interpreters are programs that execute code supplied inline (as an argument)
// rather than acting on a target. Running one with an inline-code flag is
// indistinguishable from an arbitrary shell, so restricted mode refuses it. The
// value is the set of flags that introduce inline code for that interpreter.
var inlineCodeFlags = map[string]map[string]bool{
	"bash":   {"-c": true},
	"sh":     {"-c": true},
	"dash":   {"-c": true},
	"zsh":    {"-c": true},
	"ksh":    {"-c": true},
	"ash":    {"-c": true},
	"busybox": {"-c": true},
	"python": {"-c": true},
	"python2": {"-c": true},
	"python3": {"-c": true},
	"perl":   {"-e": true, "-E": true},
	"ruby":   {"-e": true},
	"node":   {"-e": true, "--eval": true, "-p": true, "--print": true},
	"nodejs": {"-e": true, "--eval": true, "-p": true, "--print": true},
	"php":    {"-r": true},
	"lua":    {"-e": true},
	"tclsh":  {"-c": true},
}

// alwaysRefusedPrograms are shell builtins / wrappers whose whole purpose in a
// terminal_execute string is to run further text as code. Refused outright in
// restricted mode.
var alwaysRefusedPrograms = map[string]bool{
	"eval": true, "source": true, ".": true, "exec": true,
}

// restrictedShellReason returns "" when command may run under restricted mode,
// or a refusal reason. It is a no-op (returns "") when restricted mode is off.
func restrictedShellReason(command string) string {
	if !restrictedShellEnabled() {
		return ""
	}
	// 1. Refuse the escape constructs no allow-list of program names can contain:
	//    command substitution and process substitution. These run the output of
	//    arbitrary code as a program name or argument, so a per-segment program
	//    allow-list cannot see what actually runs.
	if i := indexUnquoted(command, "$("); i >= 0 {
		return "command substitution $(...) is not allowed in restricted shell mode"
	}
	if strings.ContainsRune(command, '`') {
		return "backtick command substitution is not allowed in restricted shell mode"
	}
	if strings.Contains(command, "<(") || strings.Contains(command, ">(") {
		return "process substitution <(...) / >(...) is not allowed in restricted shell mode"
	}

	// 2. Every pipeline / list segment must invoke an allow-listed program. A
	//    segment that chains through sudo/env/timeout/xargs/… is reduced by
	//    parseInvokedCommand to the final program it actually runs.
	for _, segment := range shellSegments(command) {
		chain, word, args := parseInvokedCommand(segment)
		if len(chain) == 0 || word == "" {
			continue // control keyword, assignment, or pure redirection — nothing invoked
		}
		prog := chain[len(chain)-1]

		if alwaysRefusedPrograms[prog] {
			return fmt.Sprintf("%q runs arbitrary code and is not allowed in restricted shell mode", prog)
		}
		if flags, ok := inlineCodeFlags[prog]; ok && argvHasInlineCode(args, flags) {
			return fmt.Sprintf("running %q with inline code is not allowed in restricted shell mode; invoke a tool directly instead", prog)
		}
		if reason := restrictedProgramReason(prog, word); reason != "" {
			return reason
		}
	}
	return ""
}

// restrictedProgramReason decides whether a single invoked program is allowed.
// The allow-list is "a program resolvable on PATH that is not an interpreter
// run inline" — the restricted PATH (Task 2A's /opt/agent-path, or the engine's
// own PATH) is what actually enumerates the discovered tool registry, so an
// absolute or relative path to a dropped script (./x, /tmp/x) that is not on
// PATH is refused. Bare shells with no inline code (an interactive `bash`) are
// refused too, since restricted mode must not hand back a full shell.
func restrictedProgramReason(prog, word string) string {
	switch prog {
	case "bash", "sh", "dash", "zsh", "ksh", "ash", "busybox":
		return fmt.Sprintf("spawning a %q shell is not allowed in restricted shell mode", prog)
	}
	// A path (contains a slash) must resolve to an executable that is also on
	// PATH; otherwise it is a dropped file, not a registry tool.
	if strings.ContainsAny(word, "/") {
		base := prog
		if _, err := exec.LookPath(base); err != nil {
			return fmt.Sprintf("%q is not an allow-listed registry tool on PATH in restricted shell mode", word)
		}
		return ""
	}
	if !toolExists(prog) {
		return fmt.Sprintf("%q is not an allow-listed registry tool in restricted shell mode", prog)
	}
	return ""
}

// argvHasInlineCode reports whether any argument is one of the interpreter's
// inline-code flags (or a --flag=code form of one).
func argvHasInlineCode(args []string, flags map[string]bool) bool {
	for _, a := range args {
		a = strings.Trim(a, `"'`)
		if flags[a] {
			return true
		}
		if eq := strings.IndexByte(a, '='); eq > 0 && flags[a[:eq]] {
			return true
		}
	}
	return false
}

// indexUnquoted returns the index of sub in s ignoring matches inside single
// quotes, so a literal '$(' in a single-quoted argument is not treated as a
// substitution. Double quotes do NOT suppress $( in the shell, so they are not
// treated as protective here.
func indexUnquoted(s, sub string) int {
	inSingle := false
	for i := 0; i < len(s); i++ {
		if s[i] == '\'' {
			inSingle = !inSingle
			continue
		}
		if !inSingle && strings.HasPrefix(s[i:], sub) {
			return i
		}
	}
	return -1
}
