// Package wire connects the dependency-light capability package to the heavy
// runtime packages (the guarded terminal) that it must not import directly. It
// is the single place the capability layer meets the existing execution path.
package wire

import (
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/capability"
	"github.com/xalgord/xalgorix/v4/internal/tools/terminal"
)

// NewTerminalExecutor returns a capability.Executor that runs capability-owned
// argv through the existing guarded terminal path (PID/network namespace,
// process limits, scoped shell, auto-install) via ExecuteCommandForContext. The
// argv is shell-quoted here, but since every argument is authored by a
// capability Adapter and never by the model, quoting only preserves multiword
// values — it is not the safety boundary (the typed capability is).
func NewTerminalExecutor() capability.Executor {
	return func(contextID string, argv []string) (capability.ExecResult, error) {
		res, err := terminal.ExecuteCommandForContext(contextID, shellQuote(argv))
		return capability.ExecResult{Output: res.Output, Stderr: res.Error}, err
	}
}

// shellQuote single-quotes each argv element so multiword/again values survive
// the shell entry point intact.
func shellQuote(argv []string) string {
	parts := make([]string, len(argv))
	for i, a := range argv {
		parts[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(parts, " ")
}
