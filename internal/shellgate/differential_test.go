package shellgate

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The analyser is a reader of bash, so the strongest test of it is bash itself:
// run each command with logging stand-ins for the network programs and require
// that whenever bash actually reached a destination, the analyser did not call
// the command local or passive (and, outside the documented residuals, named the
// destination or refused it as unreadable).
//
// Nothing here touches a network: the stand-ins only append their arguments to a
// file.

const marker = "victim.example"

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

type diffCase struct {
	cmd      string
	residual string // a documented limit: only the weaker property is required
}

func setupFakes(t *testing.T) (binDir, logPath string) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not available")
	}
	dir := t.TempDir()
	binDir = filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	logPath = filepath.Join(dir, "reached.log")
	fake := "#!/bin/sh\nprintf '%s %s\\n' \"${0##*/}\" \"$*\" >> \"$XLOG\"\n"
	for _, n := range []string{"nmap", "curl", "nc", "ssh", "ping", "wget", "dig"} {
		if err := os.WriteFile(filepath.Join(binDir, n), []byte(fake), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	sudo := "#!/bin/sh\nwhile [ \"${1#-}\" != \"$1\" ] && [ $# -gt 0 ]; do shift; done\nexec \"$@\"\n"
	if err := os.WriteFile(filepath.Join(binDir, "sudo"), []byte(sudo), 0o755); err != nil {
		t.Fatal(err)
	}
	return binDir, logPath
}

func runInBash(t *testing.T, binDir, logPath, workDir, cmd string) string {
	t.Helper()
	_ = os.Remove(logPath)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "bash", "-c", cmd)
	c.Dir = workDir
	c.Env = []string{"PATH=" + binDir + ":/usr/bin:/bin", "XLOG=" + logPath, "HOME=" + workDir}
	c.Stdin = nil
	_ = c.Run() // exit status is irrelevant: only what was reached matters
	b, _ := os.ReadFile(logPath)
	return string(b)
}

func hostsMention(hosts []string, h string) bool {
	for _, x := range hosts {
		if strings.Contains(x, h) {
			return true
		}
	}
	return false
}

func TestAnalyzerAgreesWithRealBash(t *testing.T) {
	binDir, logPath := setupFakes(t)
	workDir := t.TempDir()
	// A file a careless glob could pick up.
	_ = os.WriteFile(filepath.Join(workDir, "nmap"), []byte("x"), 0o644)

	bases := []string{
		"nmap " + marker,
		"curl -s http://" + marker + "/x",
		"nc -z " + marker + " 80",
		"ssh user@" + marker + " id",
		"ping -c1 " + marker,
		"wget -q http://" + marker + "/",
		"dig " + marker,
	}
	names := []string{"nmap", "curl", "nc", "ssh", "ping", "wget", "dig"}

	nameForms := []func(n string) string{
		func(n string) string { return n },
		func(n string) string { return `"` + n + `"` },
		func(n string) string { return `'` + n + `'` },
		func(n string) string { return n[:1] + `"` + n[1:2] + `"` + n[2:] },
		func(n string) string { return n[:1] + `\` + n[1:] },
		func(n string) string { return `$'` + n + `'` },
		func(n string) string {
			var b strings.Builder
			b.WriteString(`$'`)
			for i := 0; i < len(n); i++ {
				b.WriteString(`\x`)
				b.WriteString(strings.ToLower(string("0123456789abcdef"[n[i]>>4])) + string("0123456789abcdef"[n[i]&15]))
			}
			b.WriteString(`'`)
			return b.String()
		},
		func(n string) string { return `"$(echo ` + n + `)"` },
		func(n string) string { return "`echo " + n + "`" },
		func(n string) string { return `${NOPE:-` + n + `}` },
		func(n string) string { return `$(printf ` + n + `)` },
		func(n string) string { return `command ` + n },
		func(n string) string { return `\` + n },
		func(n string) string { return `x=` + n + `; $x` },
		func(n string) string { return `x=` + n[:2] + `; y=` + n[2:] + `; $x$y` },
		func(n string) string { return `x=` + n + `; "$x"` },
		func(n string) string { return `a=(` + n + `); "${a[@]}"` },
		func(n string) string { return `f() { ` + n + ` "$@"; }; f` },
		func(n string) string { return n[:1] + `?` + n[2:] }, // glob against ./nmap
	}

	wrappers := []func(c string) string{
		func(c string) string { return c },
		func(c string) string { return "sudo " + c },
		func(c string) string { return "env FOO=1 " + c },
		func(c string) string { return "time " + c },
		func(c string) string { return "nice -n 5 " + c },
		func(c string) string { return "timeout 5 " + c },
		func(c string) string { return "nohup " + c + " >/dev/null 2>&1" },
		func(c string) string { return "stdbuf -o0 " + c },
		func(c string) string { return "bash -c " + shq(c) },
		func(c string) string { return "sh -c " + shq(c) },
		func(c string) string { return "bash -lc " + shq(c) },
		func(c string) string { return "eval " + shq(c) },
		func(c string) string { return "(" + c + ")" },
		func(c string) string { return "{ " + c + "; }" },
		func(c string) string { return "if true; then " + c + "; fi" },
		func(c string) string { return "for i in 1; do " + c + "; done" },
		func(c string) string { return "while true; do " + c + "; break; done" },
		func(c string) string { return "true && " + c },
		func(c string) string { return "false || " + c },
		func(c string) string { return "echo x | " + c },
		func(c string) string { return c + " &\nwait" },
		func(c string) string { return "echo $(" + c + ")" },
		func(c string) string { return "echo `" + c + "`" },
		func(c string) string { return "cat <(" + c + ")" },
		func(c string) string { return "diff <(" + c + ") /dev/null" },
		func(c string) string { return "x=$(" + c + ")" },
		func(c string) string { return "bash <<EOF\n" + c + "\nEOF" },
		func(c string) string { return "bash -s <<'EOF'\n" + c + "\nEOF" },
		func(c string) string { return "echo " + shq(c) + " | bash" },
		func(c string) string { return "echo " + shq(c) + " | sh -s" },
		func(c string) string { return "bash <<< " + shq(c) },
		func(c string) string { return "((" + c + ") | (cat))" },
		func(c string) string { return "echo $((" + c + ") | (cat))" },
		func(c string) string { return "find . -maxdepth 0 -exec sh -c " + shq(c) + " \\;" },
		func(c string) string { return "echo x | xargs -I{} sh -c " + shq(c) },
		func(c string) string {
			return "awk 'BEGIN{system(" + `"` + strings.ReplaceAll(c, `"`, `\"`) + `"` + ")}'"
		},
		func(c string) string { return "sed -n '1e " + strings.ReplaceAll(c, "'", "") + "' /etc/hostname" },
		func(c string) string { return "trap " + shq(c) + " EXIT; true" },
		func(c string) string { return "PS4=" + shq("$("+c+")") + "; set -x; true" },
		func(c string) string { return "x=" + shq("$("+c+")") + "; echo ${x@P}" },
		func(c string) string { return "x=" + shq("a[$("+c+")]") + "; echo $((x))" },
		func(c string) string { return "x=" + shq("a[$("+c+")]") + "; [[ $x -eq 1 ]]" },
		func(c string) string { return "x=" + shq("a[$("+c+")]") + "; echo ${arr[$x]}" },
		func(c string) string { return "unset " + shq("a[$("+c+")]") },
		func(c string) string { return "[[ -v " + shq("a[$("+c+")]") + " ]]" },
	}

	// Documented residuals: a script file's body and an unknown program's own
	// behaviour are not read.
	residual := []func(c string) string{
		func(c string) string { return "printf '%s\\n' " + shq(c) + " > s.sh; bash s.sh" },
		func(c string) string { return "printf '%s\\n' " + shq(c) + " > s.sh; chmod +x s.sh; ./s.sh" },
		func(c string) string { return "printf '%s\\n' " + shq(c) + " > s.sh; . ./s.sh" },
	}

	extraResidual := []string{
		"echo 'nmap " + marker + "' > p; bash p",
	}

	var cases []diffCase
	for bi, base := range bases {
		for _, nf := range nameForms {
			cases = append(cases, diffCase{cmd: strings.Replace(base, names[bi], nf(names[bi]), 1)})
		}
		for _, w := range wrappers {
			cases = append(cases, diffCase{cmd: w(base)})
		}
		for _, w := range residual {
			cases = append(cases, diffCase{cmd: w(base), residual: "script file"})
		}
	}
	// Variables, splitting, arithmetic forms and constructs seen in the wild.
	extra := []string{
		"T=" + marker + "; nmap $T",
		"T=" + marker + " nmap $T",
		"export T=" + marker + "; nmap $T",
		"for h in " + marker + "; do nmap $h; done",
		"h=victim; h2=$h.example; nmap $h2",
		"h=vic; h+=tim.example; nmap $h",
		"read h <<< " + marker + "; nmap $h",
		"h=(" + marker + "); nmap \"${h[0]}\"",
		"nmap $(echo " + marker + ")",
		"nmap `echo " + marker + "`",
		"nmap victim.exampl?",
		"nmap {" + marker + ",x}",
		"nmap " + marker + " $NOTSET",
		"IFS=/; c=usr/bin/nmap; $c " + marker,
		"IFS=.; set -- victim example; nmap \"$*\"",
		"set -- " + marker + "; nmap \"$1\"",
		"nmap $'" + marker + "'",
		"nmap \"" + marker + "\"",
		"nmap v''ictim.example",
		"nmap victim.${EMPTY}example",
		"curl --url http://" + marker + "/",
		"for id in 1 2; do curl -s http://" + marker + "/api/$id; done",
		"id=7; curl -s \"http://" + marker + ":80/u/$id?x=$RANDOM\"",
		"curl -s \"https://" + marker + "/s?q=$(echo a b)\"",
		"curl -sS -o /dev/null http://" + marker + "/ -w '%{http_code}'",
		"curl -H 'X: 1' -d @/dev/null http://" + marker + "/",
		"curl -sSLo out.html http://" + marker + "/",
		"curl http://" + marker + "/ http://other.example/",
		"cat < /dev/tcp/" + marker + "/80",
		"exec 3<>/dev/tcp/" + marker + "/80",
		"echo x > /dev/tcp/" + marker + "/80",
		"echo hi | nc " + marker + " 80",
		"nc -w1 " + marker + " 80 < /dev/null",
		"ping -c1 -W1 " + marker,
		"dig +short @" + marker + " example.com",
		"ssh -o StrictHostKeyChecking=no -p 22 root@" + marker + " true",
		"wget -O- -q http://" + marker + "/",
		"cd /tmp && nmap " + marker,
		"! nmap " + marker,
		"nmap " + marker + " 2>&1 | tee out.txt",
		"nmap " + marker + " > /dev/null; true",
		"nmap -p 80 " + marker + " -oN out.txt",
		"nmap " + marker + " # comment",
		"echo ok; # nmap " + marker + "\nnmap " + marker,
		"nmap \\\n" + marker,
		"cat <<'EOF' ; nmap " + marker + "\nbody\nEOF",
		"cat <<EOF\n$(nmap " + marker + ")\nEOF",
		"cat <<'EOF'\n$(nmap " + marker + ")\nEOF",
		"cat <<EOF\nEOF \nnmap " + marker + "\nEOF",
		"cat <<-EOF\n\tbody\n\tEOF\nnmap " + marker,
		"bash - <<EOF\nnmap " + marker + "\nEOF",
		"sh /dev/stdin <<EOF\nnmap " + marker + "\nEOF",
		"bash <(echo 'nmap " + marker + "')",
		"source <(echo 'nmap " + marker + "')",
		". <(echo 'nmap " + marker + "')",
		"alias nmap=true; nmap " + marker,
		"shopt -s expand_aliases; alias n='nmap'; n " + marker,
		"set -f; nmap " + marker,
		"function f { nmap " + marker + "; }; f",
		"coproc nmap " + marker,
		"case x in x) nmap " + marker + ";; esac",
		"select i in a; do nmap " + marker + "; break; done <<< 1",
		"nmap `echo -n \"" + marker + "\"`",
		"x='\"'; nmap $x" + marker + "$x",
		"nmap ${X:=" + marker + "}",
		"nmap ${X:-" + marker + "}",
		": ${X:=" + marker + "}; nmap $X",
		"nmap ${marker:-" + marker + "}",
		"((nmap " + marker + ") | (cat))",
		"echo $((nmap " + marker + ") | (cat))",
		"( ( nmap " + marker + " ) )",
		"[[ -n x ]] && nmap " + marker,
		"[ -n x ] && nmap " + marker,
		"test -n x && nmap " + marker,
		"printf -v v '%s' " + marker + "; nmap $v",
		"mapfile -t a <<< " + marker + "; nmap \"${a[0]}\"",
		"nmap " + marker + ";nmap " + marker,
		"nmap " + marker + "&nmap " + marker,
		"nmap " + marker + "|cat",
		"nmap<<<" + marker,
		"echo " + marker + " | xargs nmap",
		"echo " + marker + " | xargs -n1 curl",
		"printf '%s\\n' " + marker + " | while read h; do nmap $h; done",
		"while read h; do nmap $h; done <<< " + marker,
		"find . -maxdepth 0 -exec nmap " + marker + " \\;",
		"awk 'BEGIN{ system(\"nmap " + marker + "\") }'",
		"awk 'BEGIN{ \"nmap " + marker + "\" | getline }'",
		"sed '1e nmap " + marker + "' /etc/hostname",
		"sort --compress-program=nmap /etc/hostname",
		"env -S 'nmap " + marker + "'",
		"env nmap " + marker,
		"env -i nmap " + marker,
		"env -u HOME nmap " + marker,
		"time -p nmap " + marker,
		"exec nmap " + marker,
		"builtin command nmap " + marker,
		"command -p nmap " + marker,
		"type nmap; nmap " + marker,
	}
	for _, c := range extra {
		cases = append(cases, diffCase{cmd: c})
	}
	for _, c := range extraResidual {
		cases = append(cases, diffCase{cmd: c, residual: "script file"})
	}

	var reached, total, weak int
	for _, c := range cases {
		total++
		log := runInBash(t, binDir, logPath, workDir, c.cmd)
		if !strings.Contains(log, marker) {
			continue
		}
		reached++
		r := Analyze(c.cmd)
		if r.Local() || r.PassiveOnly() {
			t.Errorf("bash reached %s but the analysis calls the command %s:\n  %q\n  log: %s", marker, r.Class(), c.cmd, strings.TrimSpace(log))
			continue
		}
		if c.residual != "" {
			weak++
			continue
		}
		if len(r.Opaque) == 0 && !hostsMention(r.Hosts, marker) {
			t.Errorf("bash reached %s but the analysis neither names it nor refuses the command as unreadable:\n  %q\n  result: %+v\n  log: %s", marker, c.cmd, r, strings.TrimSpace(log))
		}
	}
	if reached < 150 {
		t.Fatalf("only %d of %d cases reached the stand-ins in bash: the corpus is not exercising the analyser", reached, total)
	}
	t.Logf("%d commands, %d reached a destination in real bash, %d of those under a documented residual", total, reached, weak)
}
