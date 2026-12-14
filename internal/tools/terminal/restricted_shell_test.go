package terminal

import (
	"os/exec"
	"testing"
)

// pickExistingTools returns a few programs that are on PATH in the test
// environment, so the "allowed" cases don't depend on a specific image.
func pickExistingTools(t *testing.T) (a, b string) {
	t.Helper()
	have := func(n string) bool { _, err := exec.LookPath(n); return err == nil }
	cands := []string{"cat", "ls", "grep", "head", "echo", "true", "sort", "wc"}
	var got []string
	for _, c := range cands {
		if have(c) {
			got = append(got, c)
		}
		if len(got) == 2 {
			return got[0], got[1]
		}
	}
	t.Skip("need at least two common coreutils on PATH for this test")
	return "", ""
}

func TestRestrictedShellOffIsNoop(t *testing.T) {
	// With the env var unset, even the escape constructs are allowed here (the
	// gate must not change default behaviour; other guards still apply).
	for _, cmd := range []string{"$(whoami)", "bash -c 'id'", "eval ls", "`id`"} {
		if reason := restrictedShellReason(cmd); reason != "" {
			t.Fatalf("restricted mode off: %q should be a no-op, got refusal %q", cmd, reason)
		}
	}
}

func TestRestrictedShellRefusesEscapes(t *testing.T) {
	t.Setenv("XALGORIX_AGENT_SHELL", "restricted")
	a, _ := pickExistingTools(t)
	cases := map[string]string{
		"command substitution":        a + " $(whoami)",
		"backticks":                   a + " `whoami`",
		"process substitution":        a + " <(ls)",
		"bash -c":                     "bash -c 'id'",
		"sh -c":                       "sh -c 'id'",
		"python inline":               "python3 -c 'import os'",
		"perl inline":                 "perl -e 'print 1'",
		"node inline":                 "node -e 'process.exit()'",
		"eval":                        "eval ls",
		"bare shell":                  "bash",
		"dropped relative script":     "./evil.sh",
		"dropped absolute path":       "/tmp/payload",
		"nonexistent tool":            "definitelynotarealtool123 --flag",
		"escape via chained segment":  a + " x && bash -c 'id'",
		"escape hidden after a pipe":  a + " x | python3 -c 'print(1)'",
	}
	for name, cmd := range cases {
		if reason := restrictedShellReason(cmd); reason == "" {
			t.Errorf("%s: %q should be refused in restricted mode, but was allowed", name, cmd)
		}
	}
}

func TestRestrictedShellAllowsRegistryTools(t *testing.T) {
	t.Setenv("XALGORIX_AGENT_SHELL", "restricted")
	a, b := pickExistingTools(t)
	cases := []string{
		a,
		a + " -l",
		a + " /etc/hostname | " + b,          // pipe between two allow-listed tools
		"timeout 30 " + a + " /etc/hostname",  // wrapper reduces to the real tool
		a + " x > /tmp/out.txt",               // redirection to a file is fine
		a + " 'literal $(not-substitution)'",  // $( inside single quotes is literal text
	}
	for _, cmd := range cases {
		if reason := restrictedShellReason(cmd); reason != "" {
			t.Errorf("%q should be allowed in restricted mode, got refusal: %s", cmd, reason)
		}
	}
}
