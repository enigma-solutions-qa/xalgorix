// Package shellgate reads a model-written shell command line (or Python program)
// and says how far it can reach, without running it: nothing, only the fixed
// passive-recon sources, or a set of network destinations a scope can be checked
// against.
//
// It is a deterministic, fail-closed reader, not a sandbox. Whatever it cannot
// read exactly (a program name built from a variable, eval, xargs, a pipe into a
// shell, a destination hidden in $(...) or a brace expansion, a target-list file)
// is reported as Opaque and refused by the caller; whatever it can read is
// reported as hosts the caller must authorise. What it cannot do is look inside a
// script file or a program's own configuration: see the package notes in the
// hand-over for the residual risks.
package shellgate

import (
	"net/url"
	"path"
	"regexp"
	"strings"
)

const (
	maxDepth        = 8
	maxCommandBytes = 256 * 1024
)

// Result is what the analysis of one command line found.
type Result struct {
	// Opaque lists the reasons the line cannot be read well enough to authorise.
	// A line with any is refused whatever the engagement says.
	Opaque []string
	// Unrecognized are programs that are on no list (and Python code): they cannot
	// be shown to stay off the network.
	Unrecognized []string
	// NetPrograms are known network-capable programs that were invoked.
	NetPrograms []string
	// Hosts are the destinations the line names, as written (URL, host:port, IP,
	// CIDR): each must be authorised by the caller.
	Hosts []string
	// PassiveHosts are passive-source hosts consulted; they are never scope-checked.
	PassiveHosts []string
	// Programs are every program seen, for the audit trail.
	Programs []string
	// Python is set when Python code was analysed.
	Python bool
	// Invocations are the program runs that can reach a network (a known
	// network program, a program the gate cannot read, Python code, a /dev/tcp
	// redirection), each with its own arguments and the destinations it names.
	// The scope check uses Hosts; the effect check (effects.go) needs to know
	// which program reaches which destination, and with which flags.
	Invocations []Invocation
}

// Invocation kinds.
const (
	RunNet          = "net"          // a program in netSpecs
	RunUnrecognized = "unrecognized" // a program on no list, a script file, another interpreter
	RunPython       = "python"       // Python code
	RunSocket       = "socket"       // a /dev/tcp or /dev/udp redirection
)

// Invocation is one program run that can reach a network.
type Invocation struct {
	// Program is the program as classified: its base name when it is on the
	// search path or in a system directory, the path as written otherwise.
	Program string
	// Kind is one of the Run* constants.
	Kind string
	// Args are its arguments after the program name, as resolved.
	Args []string
	// Hosts are the destinations this run names, as written.
	Hosts []string
}

// Local reports that nothing in the line can reach a network.
func (r Result) Local() bool {
	return len(r.Opaque) == 0 && len(r.Unrecognized) == 0 && len(r.NetPrograms) == 0 &&
		len(r.Hosts) == 0 && len(r.PassiveHosts) == 0
}

// PassiveOnly reports that the line reaches only passive-recon sources.
func (r Result) PassiveOnly() bool {
	return len(r.Opaque) == 0 && len(r.Unrecognized) == 0 && len(r.NetPrograms) == 0 &&
		len(r.Hosts) == 0 && len(r.PassiveHosts) > 0
}

// Class names the result for the audit trail.
func (r Result) Class() string {
	switch {
	case len(r.Opaque) > 0:
		return "opaque"
	case len(r.Hosts) > 0 || len(r.NetPrograms) > 0:
		return "network"
	case len(r.Unrecognized) > 0:
		return "unrecognized"
	case len(r.PassiveHosts) > 0:
		return "passive"
	}
	return "local"
}

type env struct {
	vars  map[string]string
	track bool
}

func (e *env) stop() {
	e.vars = map[string]string{}
	e.track = false
}

type rword struct {
	text  string
	dyn   bool
	glob  bool
	brace bool
}

func newRword(w word, vars map[string]string) rword {
	t, d := w.resolve(vars)
	return rword{text: t, dyn: d, glob: w.glob, brace: w.brace}
}

type analyzer struct {
	res Result
	// cur is the program run being read, so that the destinations found while
	// reading it are recorded against it.
	cur *Invocation
}

// begin opens the record of one program run and returns the function that
// closes it. Runs nest (a here-document fed to a shell holds commands of its
// own), so closing restores the run that was open before.
func (a *analyzer) begin(program, kind string, args []rword) func() {
	prev := a.cur
	inv := &Invocation{Program: program, Kind: kind}
	for _, w := range args {
		inv.Args = append(inv.Args, w.text)
	}
	a.cur = inv
	return func() {
		a.res.Invocations = append(a.res.Invocations, *inv)
		a.cur = prev
	}
}

// Analyze reads one shell command line.
func Analyze(command string) Result {
	a := &analyzer{}
	if len(command) > maxCommandBytes {
		a.opaque("the command is too long to analyse")
		return a.res
	}
	a.line(command, nil, 0)
	return a.res
}

func addUniq(dst *[]string, s string) {
	for _, x := range *dst {
		if x == s {
			return
		}
	}
	*dst = append(*dst, s)
}

func (a *analyzer) opaque(msg string)     { addUniq(&a.res.Opaque, msg) }
func (a *analyzer) unrecognized(s string) { addUniq(&a.res.Unrecognized, s) }
func (a *analyzer) netProgram(s string)   { addUniq(&a.res.NetPrograms, s) }
func (a *analyzer) program(s string)      { addUniq(&a.res.Programs, s) }
func (a *analyzer) passiveHost(s string)  { addUniq(&a.res.PassiveHosts, s) }
func (a *analyzer) host(s string) bool {
	addUniq(&a.res.Hosts, s)
	if a.cur != nil {
		addUniq(&a.cur.Hosts, s)
	}
	return true
}

func (a *analyzer) line(src string, vars map[string]string, depth int) {
	if depth > maxDepth {
		a.opaque("substitutions are nested too deeply to read")
		return
	}
	lr := lex(src)
	for _, m := range lr.opaque {
		a.opaque(m)
	}
	e := &env{vars: map[string]string{}, track: !lr.hasLoop}
	if e.track {
		for k, v := range vars {
			e.vars[k] = v
		}
	}
	for i := range lr.cmds {
		a.command(&lr.cmds[i], e, depth)
	}
}

func straightSep(s string) bool { return s == "" || s == ";" || s == "\n" }

func (a *analyzer) subsOf(w word, e *env, depth int) {
	for _, s := range w.subs {
		var vars map[string]string
		if e.track {
			vars = e.vars
		}
		a.line(s, vars, depth+1)
	}
}

func (a *analyzer) command(c *simple, e *env, depth int) {
	for _, m := range c.opaque {
		a.opaque(m)
	}
	if c.writesUnknown {
		e.stop()
	}
	straight := !c.control && straightSep(c.sepBefore) && straightSep(c.sepAfter)

	// Substitutions inside the command run before it, with the variables as they
	// stand now.
	for _, as := range c.assigns {
		a.subsOf(as.value, e, depth)
	}
	for _, w := range c.words {
		a.subsOf(w, e, depth)
	}
	for _, r := range c.redirs {
		a.subsOf(r.target, e, depth)
	}

	args := make([]rword, len(c.words))
	for i, w := range c.words {
		args[i] = newRword(w, e.vars)
	}
	a.redirects(c, e)

	if len(args) == 0 {
		for _, as := range c.assigns {
			a.assignment(as, e, straight)
		}
		a.heredocSubs(c, e, depth)
		return
	}
	for _, as := range c.assigns {
		if isDangerousEnv(as.name) {
			a.opaque("setting " + as.name + " changes what runs or where it connects")
		}
	}
	a.run(c, args, e, straight, depth)
}

func (a *analyzer) assignment(as assign, e *env, straight bool) {
	if isDangerousEnv(as.name) {
		a.opaque("setting " + as.name + " changes what runs or where it connects")
		delete(e.vars, as.name)
		return
	}
	if !e.track || !straight || as.plusEq {
		delete(e.vars, as.name)
		return
	}
	val, dyn := as.value.resolve(e.vars)
	if dyn {
		delete(e.vars, as.name)
		return
	}
	e.vars[as.name] = val
}

// redirects reads /dev/tcp and /dev/udp targets (a network connection written as
// a redirection) and refuses writes to client configuration files.
func (a *analyzer) redirects(c *simple, e *env) {
	for _, r := range c.redirs {
		text, dyn := r.target.resolve(e.vars)
		switch r.op {
		case "<<", "<<-":
			continue
		}
		for _, pfx := range []string{"/dev/tcp/", "/dev/udp/"} {
			if strings.HasPrefix(text, pfx) {
				rest := strings.TrimPrefix(text, pfx)
				hostPart, portPart, _ := strings.Cut(rest, "/")
				if dyn && (strings.ContainsRune(hostPart, dynMark) || strings.ContainsRune(portPart, dynMark)) || hostPart == "" {
					a.opaque("a /dev/tcp destination is built from an expansion")
					continue
				}
				proto := strings.TrimSuffix(strings.TrimPrefix(pfx, "/dev/"), "/")
				a.netProgram(proto)
				target := hostPart
				if portPart != "" {
					target += ":" + portPart
				}
				end := a.begin(proto, RunSocket, nil)
				a.host(target)
				end()
			}
		}
		switch r.op {
		case ">", ">>", ">|", "&>", "&>>", "<>":
			// The directory part may come from an expansion the gate cannot
			// read ($HOME/.curlrc): the file name is what is matched, so only
			// a target whose file name is itself built at run time is let by.
			base := text
			if i := strings.LastIndexByte(text, '/'); i >= 0 {
				base = text[i+1:]
			}
			if (!dyn || !strings.ContainsRune(base, dynMark)) && sensitiveWritePath(text) {
				a.opaque("writing " + strings.ReplaceAll(text, string(dynMark), "…") + " could redirect later traffic or run code")
			}
		}
	}
}

// heredocSubs analyses the substitutions an unquoted here-document body runs.
func (a *analyzer) heredocSubs(c *simple, e *env, depth int) {
	for _, r := range c.redirs {
		if r.here != nil && !r.here.quoted {
			var vars map[string]string
			if e.track {
				vars = e.vars
			}
			for _, s := range nestedSubs(r.here.body) {
				a.line(s, vars, depth+1)
			}
		}
	}
}

type progKind int

const (
	kindData progKind = iota // reads its here-document as data
	kindShell
	kindPython
	kindOther // another interpreter or an unknown program: the body may carry destinations
)

// bodies handles the here-document / here-string input of a command according to
// what the program does with it.
func (a *analyzer) bodies(c *simple, e *env, kind progKind, depth int) {
	for _, r := range c.redirs {
		var body string
		switch {
		case r.here != nil:
			body = r.here.body
			if !r.here.quoted {
				var vars map[string]string
				if e.track {
					vars = e.vars
				}
				for _, s := range nestedSubs(body) {
					a.line(s, vars, depth+1)
				}
			}
		case r.op == "<<<":
			text, dyn := r.target.resolve(e.vars)
			if dyn && (kind == kindShell || kind == kindPython) {
				a.opaque("a here-string that carries code is built from an expansion")
				continue
			}
			body = text
		default:
			continue
		}
		switch kind {
		case kindShell:
			a.line(body, nil, depth+1)
		case kindPython:
			a.python(body)
		case kindOther:
			if hosts, dyn := scanDestinations(body, false); true {
				for _, h := range hosts {
					a.host(h)
				}
				if dyn {
					a.opaque("a destination in the input is built from an expansion")
				}
			}
		}
	}
}

var systemDirs = set("/bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /usr/games /snap/bin")

var arrayAssignRe = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)(\[[^\]]*\])\+?=`)

var pythonRe = regexp.MustCompile(`^(?:python[0-9.]*|pypy[0-9]*)$`)

// run classifies one simple command.
func (a *analyzer) run(c *simple, args []rword, e *env, straight bool, depth int) {
	args, ok := a.stripWrappers(args)
	if !ok || len(args) == 0 {
		a.bodies(c, e, kindData, depth)
		return
	}
	p := args[0]
	if m := arrayAssignRe.FindStringSubmatch(p.text); m != nil {
		// a[idx]=value: an assignment, whose index the shell evaluates.
		if !subscriptsSafe(m[2]) {
			a.opaque("array assignment: " + arithRefusal)
		}
		delete(e.vars, m[1])
		a.bodies(c, e, kindData, depth)
		return
	}
	if p.dyn || p.glob || p.brace {
		a.opaque("the program name is built from an expansion or a pattern")
		return
	}
	text := p.text
	name := text
	pathOK := true
	if strings.Contains(text, "/") {
		if strings.HasPrefix(text, "/") && systemDirs[path.Dir(text)] {
			name = path.Base(text)
		} else {
			pathOK = false
		}
	}
	if !pathOK {
		// A program at a path outside the system directories (a script, a binary the
		// scan built): its behaviour is unknown.
		end := a.begin(text, RunUnrecognized, args[1:])
		a.unrecognized(text)
		a.program(text)
		a.scanArgs(args[1:], false)
		a.bodies(c, e, kindOther, depth)
		end()
		return
	}
	a.program(name)

	switch name {
	case "export":
		a.exportBuiltin(args, e, straight)
		a.bodies(c, e, kindData, depth)
		return
	case "declare", "typeset", "local", "readonly":
		for _, w := range args[1:] {
			if n, _, found := strings.Cut(w.text, "="); found && isDangerousEnv(n) {
				a.opaque("setting " + n + " changes what runs or where it connects")
			}
			if strings.HasPrefix(w.text, "-") && !strings.HasPrefix(w.text, "--") && strings.ContainsAny(w.text[1:], "in") {
				a.opaque(name + " " + w.text + " makes later assignments evaluate their value as an expression or follow a name")
			}
		}
		a.checkSubscripts(name, args[1:])
		e.stop()
		a.bodies(c, e, kindData, depth)
		return
	case "let":
		for _, w := range args[1:] {
			if w.dyn || !arithSafe(w.text) {
				a.opaque("let: " + arithRefusal)
				break
			}
		}
		e.stop()
		a.bodies(c, e, kindData, depth)
		return
	case "read", "unset", "mapfile", "readarray", "getopts":
		a.checkSubscripts(name, args[1:])
		e.stop()
		a.bodies(c, e, kindData, depth)
		return
	case "shift", "set":
		e.stop()
		a.bodies(c, e, kindData, depth)
		return
	case "test", "[", "[[":
		a.checkTestVariable(name, args[1:])
		if name == "[[" {
			a.checkNumericCompare(args[1:])
		}
	case "printf":
		for i, w := range args[1:] {
			if strings.HasPrefix(w.text, "-v") {
				e.stop()
				target := strings.TrimPrefix(w.text, "-v")
				if target == "" && i+2 < len(args) {
					target = args[i+2].text
				}
				if !subscriptsSafe(target) {
					a.opaque("printf -v: " + arithRefusal)
				}
			}
		}
	case "command":
		// `command -v name` only looks a program up.
		if len(args) > 1 && (args[1].text == "-v" || args[1].text == "-V") {
			a.bodies(c, e, kindData, depth)
			return
		}
		a.opaque("command runs another program the gate cannot see")
		return
	}

	switch {
	case opaquePrograms[name] != "":
		a.opaque(opaquePrograms[name] + " runs or loads something the gate cannot read")
		return
	case shellPrograms[name]:
		a.shell(c, name, args, e, depth)
		return
	case pythonRe.MatchString(name):
		end := a.begin(name, RunPython, args[1:])
		a.interpreter(c, name, args, e, true, depth)
		end()
		return
	case interpreterRe.MatchString(name):
		end := a.begin(name, RunUnrecognized, args[1:])
		a.interpreter(c, name, args, e, false, depth)
		end()
		return
	}
	if name == "openssl" && !opensslNetwork(args) {
		a.bodies(c, e, kindData, depth)
		return
	}
	if chk, ok := inertPrograms[name]; ok {
		if chk != nil {
			if why := chk(args); why != "" {
				a.opaque(name + ": " + why)
				return
			}
		}
		if inertWriters[name] {
			if f := sensitiveOperand(args[1:]); f != "" {
				a.opaque(name + " is given " + strings.ReplaceAll(f, string(dynMark), "…") +
					", a client configuration or shell start-up file it could write, which could redirect later traffic or run code (to only read such a file, pass it through cat or a redirection)")
			}
		}
		a.bodies(c, e, kindData, depth)
		return
	}
	if a.passive(name, args) {
		a.bodies(c, e, kindData, depth)
		return
	}
	if spec, ok := lookupNetSpec(name); ok {
		if isHelpInvocation(args) {
			a.net(name, spec, args) // prints usage or a version: reaches nothing
			a.bodies(c, e, kindData, depth)
			return
		}
		end := a.begin(name, RunNet, args[1:])
		a.net(name, spec, args)
		a.bodies(c, e, kindData, depth)
		end()
		return
	}
	end := a.begin(name, RunUnrecognized, args[1:])
	a.unrecognized(name)
	a.scanArgs(args[1:], false)
	a.bodies(c, e, kindOther, depth)
	end()
}

// opensslNetwork reports whether an openssl command line uses a subcommand that
// opens a connection (or listens); the others (x509, req, enc, dgst, rand ...)
// are local.
func opensslNetwork(args []rword) bool {
	for _, w := range args[1:] {
		if strings.HasPrefix(w.text, "-") {
			continue
		}
		switch w.text {
		case "s_client", "s_server", "s_time", "ocsp", "ts", "cmp":
			return true
		}
		return false
	}
	return true // no subcommand: let the destination rule decide
}

func (a *analyzer) exportBuiltin(args []rword, e *env, straight bool) {
	for _, w := range args[1:] {
		if strings.HasPrefix(w.text, "-") {
			continue
		}
		n, v, found := strings.Cut(w.text, "=")
		if !found {
			continue
		}
		if isDangerousEnv(n) {
			a.opaque("setting " + n + " changes what runs or where it connects")
			delete(e.vars, n)
			continue
		}
		if !subscriptsSafe(n) || strings.ContainsRune(n, dynMark) {
			a.opaque("export: " + arithRefusal)
			continue
		}
		if !isIdent(n) || w.dyn || w.glob || !e.track || !straight || strings.ContainsRune(v, dynMark) {
			delete(e.vars, n)
			continue
		}
		e.vars[n] = v
	}
}

// checkSubscripts refuses a builtin argument that carries an array index which is
// not a plain number: the shell evaluates it as an expression.
func (a *analyzer) checkSubscripts(name string, args []rword) {
	for _, w := range args {
		t := w.text
		if strings.HasPrefix(t, "-") && !strings.Contains(t, "[") {
			continue // a flag
		}
		target := t
		if i := strings.IndexByte(t, '='); i >= 0 {
			target = t[:i]
		}
		if strings.ContainsRune(target, dynMark) || !subscriptsSafe(target) {
			a.opaque(name + ": " + arithRefusal)
			return
		}
	}
}

// checkTestVariable reads the variable-name tests (test -v NAME, [[ -R NAME ]]),
// which evaluate an array index in the name.
func (a *analyzer) checkTestVariable(name string, args []rword) {
	for i, w := range args {
		if (w.text == "-v" || w.text == "-R") && i+1 < len(args) {
			next := args[i+1]
			if next.dyn || !subscriptsSafe(next.text) {
				a.opaque(name + ": " + arithRefusal)
				return
			}
		}
	}
}

// checkNumericCompare reads a [[ ... ]] whose -eq/-lt/... operators evaluate their
// operands as arithmetic.
func (a *analyzer) checkNumericCompare(args []rword) {
	numeric := false
	for _, w := range args {
		switch w.text {
		case "-eq", "-ne", "-lt", "-le", "-gt", "-ge":
			numeric = true
		}
	}
	if !numeric {
		return
	}
	for _, w := range args {
		switch w.text {
		case "-eq", "-ne", "-lt", "-le", "-gt", "-ge", "!", "(", ")", "&&", "||", "]]":
			continue
		}
		if w.dyn || (!arithSafe(w.text) && !strings.HasPrefix(w.text, "-")) {
			a.opaque("[[: " + arithRefusal)
			return
		}
	}
}

// scanArgs reads destinations out of an unrecognised program's arguments.
func (a *analyzer) scanArgs(args []rword, bareNames bool) {
	for _, w := range args {
		hosts, dyn := scanDestinations(w.text, bareNames)
		for _, h := range hosts {
			a.host(h)
		}
		if dyn {
			a.opaque("a destination is built from an expansion")
		}
	}
}

type wrapperSpec struct {
	value      map[string]bool
	positional int
}

var wrappers = map[string]wrapperSpec{
	"sudo":     {set("-u -g -C -D -h -p -r -t -U -T -R --user --group --prompt --role --type --other-user"), 0},
	"env":      {set("-u -C --unset --chdir"), 0},
	"timeout":  {set("-k -s --kill-after --signal"), 1},
	"nice":     {set("-n --adjustment"), 0},
	"ionice":   {set("-c -n -p -P -u --class --classdata"), 0},
	"nohup":    {nil, 0},
	"setsid":   {nil, 0},
	"stdbuf":   {set("-i -o -e --input --output --error"), 0},
	"time":     {set("-f -o --format --output"), 0},
	"unbuffer": {nil, 0},
}

// stripWrappers peels sudo/env/timeout/nice/nohup/time/... off the front and
// returns the command they run. ok is false when a wrapper was used in a way the
// gate cannot read (a shell, an inline string of options).
func (a *analyzer) stripWrappers(args []rword) ([]rword, bool) {
	for len(args) > 0 {
		if args[0].dyn || args[0].glob || args[0].brace {
			return args, true
		}
		name := args[0].text
		if strings.Contains(name, "/") {
			if strings.HasPrefix(name, "/") && systemDirs[path.Dir(name)] {
				name = path.Base(name)
			} else {
				return args, true
			}
		}
		spec, isWrapper := wrappers[name]
		if !isWrapper {
			return args, true
		}
		a.program(name)
		i := 1
		for i < len(args) {
			t := args[i].text
			if t == "--" {
				i++
				break
			}
			if name == "env" && strings.Contains(t, "=") && !strings.HasPrefix(t, "-") {
				n, _, _ := strings.Cut(t, "=")
				if isDangerousEnv(n) {
					a.opaque("setting " + n + " changes what runs or where it connects")
				}
				i++
				continue
			}
			if !strings.HasPrefix(t, "-") || t == "-" {
				break
			}
			switch {
			case name == "sudo" && (t == "-s" || t == "-i" || t == "-e" || strings.HasPrefix(t, "--shell") || strings.HasPrefix(t, "--login") || strings.HasPrefix(t, "--edit")):
				a.opaque("sudo " + t + " opens a shell or an editor")
				return nil, false
			case name == "sudo" && (t == "-l" || t == "-v" || t == "-k" || t == "-K"):
				return nil, true // lists or refreshes credentials: runs nothing
			case name == "env" && (t == "-S" || strings.HasPrefix(t, "--split-string")):
				a.opaque("env -S splits a string into a command the gate cannot read")
				return nil, false
			}
			if spec.value[t] && i+1 < len(args) {
				i += 2
				continue
			}
			i++
		}
		for k := 0; k < spec.positional && i < len(args); k++ {
			i++
		}
		if i >= len(args) {
			return nil, true // a wrapper with nothing to run prints and exits
		}
		args = args[i:]
	}
	return args, true
}

// shell reads `sh -c '...'` and friends.
func (a *analyzer) shell(c *simple, name string, args []rword, e *env, depth int) {
	script := -1
	i := 1
	sawC := false
loop:
	for i < len(args) {
		t := args[i].text
		switch {
		case t == "--":
			i++
			break loop
		case t == "-o" || t == "+o" || t == "-O" || t == "+O":
			i += 2
		case strings.HasPrefix(t, "--"):
			if t == "--rcfile" || t == "--init-file" {
				a.opaque(name + " " + t + " loads a start-up file the gate cannot see")
				return
			}
			i++
		case strings.HasPrefix(t, "-") && len(t) > 1 || strings.HasPrefix(t, "+") && len(t) > 1:
			flags := t[1:]
			if strings.ContainsAny(flags, "si") && !strings.Contains(flags, "c") {
				a.opaque(name + " " + t + " reads commands interactively or from standard input")
				return
			}
			if strings.Contains(flags, "c") {
				sawC = true
				i++
				break loop
			}
			i++
		default:
			break loop
		}
	}
	if sawC {
		if i >= len(args) {
			a.opaque(name + " -c has no command")
			return
		}
		if args[i].dyn {
			a.opaque(name + " -c runs a command string built from an expansion")
			return
		}
		a.line(args[i].text, nil, depth+1)
		a.bodies(c, e, kindData, depth)
		return
	}
	if i < len(args) {
		script = i
	}
	if script >= 0 && (args[script].dyn || isStdinPath(args[script].text)) {
		// The script is whatever a substitution prints, or standard input itself.
		if !args[script].dyn && hasBody(c) {
			a.bodies(c, e, kindShell, depth)
			return
		}
		a.opaque(name + " runs a script that is produced at run time or read from standard input, which the gate cannot see")
		return
	}
	if script >= 0 {
		// A script file: its body is not visible.
		end := a.begin(name+" "+args[script].text, RunUnrecognized, args[script+1:])
		a.unrecognized(name + " " + args[script].text)
		a.scanArgs(args[script+1:], false)
		a.bodies(c, e, kindOther, depth)
		end()
		return
	}
	// No -c and no file: the shell reads commands from standard input.
	if hasBody(c) {
		a.bodies(c, e, kindShell, depth)
		return
	}
	a.opaque(name + " reads its commands from standard input, which the gate cannot see")
}

// isStdinPath reports the spellings of standard input a shell can be told to
// read its script from.
func isStdinPath(p string) bool {
	if p == "-" || p == "/dev/stdin" {
		return true
	}
	for _, pfx := range []string{"/dev/fd/", "/proc/self/fd/", "/proc/thread-self/fd/"} {
		if strings.HasPrefix(p, pfx) {
			return true
		}
	}
	return strings.HasPrefix(p, "/proc/") && strings.Contains(p, "/fd/")
}

func hasBody(c *simple) bool {
	for _, r := range c.redirs {
		if r.here != nil || r.op == "<<<" {
			return true
		}
	}
	return false
}

// interpreter reads `python3 -c '...'`, `perl -e '...'` and friends.
func (a *analyzer) interpreter(c *simple, name string, args []rword, e *env, isPython bool, depth int) {
	a.unrecognized(name)
	if isPython {
		for i := 1; i < len(args); i++ {
			t := args[i].text
			if t == "-c" || (strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && strings.HasSuffix(t, "c") && len(t) > 2 && !strings.ContainsAny(t[1:len(t)-1], "mWX")) {
				if i+1 < len(args) {
					if args[i+1].dyn {
						a.opaque("python -c runs code built from an expansion")
					} else {
						a.python(args[i+1].text)
					}
					a.scanArgs(args[i+2:], false)
					a.bodies(c, e, kindData, depth)
					return
				}
			}
		}
	}
	rest := args[1:]
	hasCode := false
	for _, w := range rest {
		if !strings.HasPrefix(w.text, "-") || w.text == "-" {
			hasCode = true
		}
		if strings.HasPrefix(w.text, "-e") || strings.HasPrefix(w.text, "-r") || strings.HasPrefix(w.text, "-E") || w.text == "-c" || w.text == "-m" {
			hasCode = true
		}
	}
	a.scanArgs(rest, false)
	switch {
	case hasBody(c):
		kind := kindOther
		if isPython {
			kind = kindPython
		}
		a.bodies(c, e, kind, depth)
	case !hasCode:
		a.opaque(name + " reads its program from standard input, which the gate cannot see")
	default:
		a.bodies(c, e, kindOther, depth)
	}
}

// net reads a known network-capable program.
func (a *analyzer) net(name string, spec *netSpec, args []rword) {
	if isHelpInvocation(args) {
		return // prints usage or a version: reaches nothing
	}
	a.netProgram(name)
	found := 0
	add := func(h string) { found++; a.host(h) }

	destValue := func(v rword, flag string) {
		switch {
		case v.dyn:
			if hosts, ok := literalURL(v.text); ok && !v.brace {
				for _, h := range hosts {
					add(h)
				}
			} else {
				a.opaque(name + " " + flag + ": the destination is built from an expansion")
			}
		case strings.TrimSpace(v.text) == "":
		default:
			if hosts, dyn := scanDestinations(v.text, true); len(hosts) > 0 || dyn {
				for _, h := range hosts {
					add(h)
				}
				if dyn {
					a.opaque(name + " " + flag + ": the destination is built from an expansion")
				}
			} else if cand, ok := positionalCandidate(v.text); ok {
				add(cand)
			}
		}
	}

	endOfFlags := false
	for i := 1; i < len(args); i++ {
		t := args[i]
		text := t.text
		if text == "--" && !endOfFlags {
			endOfFlags = true
			continue
		}
		if !endOfFlags && strings.HasPrefix(text, "-") && len(text) > 1 && !allDigits(strings.TrimPrefix(text, "-")) {
			flag, attached, hasAttached := strings.Cut(text, "=")
			if why, bad := spec.refuse[flag]; bad {
				a.opaque(name + " " + flag + ": " + why)
				continue
			}
			if spec.clusters && !strings.HasPrefix(text, "--") && len(text) > 2 && !hasAttached {
				skip, destAttached := a.cluster(name, spec, text)
				if destAttached != "" {
					destValue(rword{text: destAttached, dyn: strings.ContainsRune(destAttached, dynMark)}, text)
				}
				if skip != "" {
					if i+1 < len(args) {
						if skip == "dest" {
							destValue(args[i+1], text)
						}
						i++
					}
				}
				continue
			}
			if flag == "-o" && (name == "ssh" || name == "scp" || name == "sftp") {
				v := attached
				if !hasAttached && i+1 < len(args) {
					v = args[i+1].text
				}
				lv := strings.ToLower(v)
				for _, bad := range []string{"proxycommand", "proxyjump", "localcommand", "remotecommand", "knownhostscommand"} {
					if strings.HasPrefix(lv, bad) {
						a.opaque(name + " -o " + bad + " runs another command or hops through another host")
					}
				}
			}
			switch {
			case spec.dest[flag]:
				if hasAttached {
					destValue(rword{text: attached, dyn: strings.ContainsRune(attached, dynMark)}, flag)
				} else if i+1 < len(args) {
					destValue(args[i+1], flag)
					i++
				}
			case spec.value[flag]:
				if !hasAttached {
					i++
				}
			default:
				if hasAttached {
					a.flagValue(name, flag, attached, add)
				}
				if !strings.HasPrefix(text, "--") && len(text) > 2 {
					// An undeclared short flag may carry its value in the same word
					// (-uhttp://host): read any destination out of it.
					a.flagValue(name, flag, text[2:], add)
				}
			}
			continue
		}
		// A plain argument.
		if t.dyn && !t.brace {
			// http://host/api/$id: the expansion follows a literal authority.
			if hosts, ok := literalURL(text); ok {
				for _, h := range hosts {
					add(h)
				}
				continue
			}
		}
		if t.dyn || t.brace || (t.glob && !strings.Contains(text, "/")) {
			a.opaque(name + ": an argument is built from an expansion or a pattern, so the destination cannot be read")
			continue
		}
		hosts, dyn := scanDestinations(text, true)
		for _, h := range hosts {
			add(h)
		}
		if dyn {
			a.opaque(name + ": a destination is built from an expansion")
		}
		if len(hosts) == 0 && spec.positional && !spec.skip[strings.ToLower(text)] {
			if cand, ok := positionalCandidate(text); ok {
				add(cand)
			}
		}
	}
	if found == 0 && !hasOpaqueFor(a, name) {
		a.opaque(name + " names no destination the gate can read (it may take its targets from a file, standard input or a configuration)")
	}
}

func hasOpaqueFor(a *analyzer, name string) bool {
	for _, o := range a.res.Opaque {
		if strings.HasPrefix(o, name+" ") || strings.HasPrefix(o, name+":") {
			return true
		}
	}
	return false
}

// flagValue reads a --flag=value that is not a known value flag: it may still
// carry a destination.
func (a *analyzer) flagValue(name, flag, v string, add func(string)) {
	if strings.ContainsRune(v, dynMark) {
		if hosts, dyn := scanDestinations(v, true); dyn || len(hosts) > 0 {
			a.opaque(name + " " + flag + ": the destination is built from an expansion")
		}
		return
	}
	hosts, _ := scanDestinations(v, false)
	for _, h := range hosts {
		add(h)
	}
}

// cluster reads a bundled short-flag word (-sSLo): it refuses a flag that cannot
// be scope-checked, and reports when the cluster ends in a flag that takes the
// next word ("value" or "dest") or carries its value in the same word.
func (a *analyzer) cluster(name string, spec *netSpec, text string) (skip string, destAttached string) {
	for i := 1; i < len(text); i++ {
		f := "-" + string(text[i])
		if why, bad := spec.refuse[f]; bad {
			a.opaque(name + " " + f + ": " + why)
		}
		if spec.value[f] || spec.dest[f] {
			rest := text[i+1:]
			switch {
			case rest == "" && spec.dest[f]:
				return "dest", ""
			case rest == "":
				return "value", ""
			case spec.dest[f]:
				return "", rest
			}
			return "", ""
		}
	}
	return "", ""
}

// passive recognises the fixed passive-recon lookups and records the hosts they
// consult. It returns false for anything else, so the command is then judged as
// an ordinary network command.
func (a *analyzer) passive(name string, args []rword) bool {
	switch name {
	case "curl", "wget", "whois", "subfinder", "assetfinder", "findomain", "amass":
		// A lookup can save its answer to a file (-o, -O). Saved over a client
		// configuration or shell start-up file, it would decide where a later
		// lookup connects, so that is refused in any mode.
		if f := sensitiveOperand(args[1:]); f != "" {
			a.opaque(name + " writing " + strings.ReplaceAll(f, string(dynMark), "…") + " could redirect later traffic or run code")
			return false
		}
	}
	if name == "wget" {
		// wget saves what it fetches under the last segment of the URL unless -O
		// names a file, so a URL can name the file that is written too.
		for _, w := range args[1:] {
			if f := urlSaveName(w.text); f != "" && sensitiveWritePath(f) {
				a.opaque("wget saving " + f + " could redirect later traffic or run code")
				return false
			}
		}
	}
	for _, w := range args[1:] {
		if w.dyn || w.brace {
			return false
		}
	}
	switch name {
	case "curl":
		return a.passiveFetch(name, args, curlPassiveFlags, curlPassiveValueFlags)
	case "wget":
		return a.passiveFetch(name, args, wgetPassiveFlags, wgetPassiveValueFlags)
	case "whois":
		for _, w := range args[1:] {
			if strings.HasPrefix(w.text, "-") && w.text != "-H" {
				return false
			}
			// A query written object@server names the server to ask.
			if strings.Contains(w.text, "@") {
				return false
			}
		}
		a.passiveHost("whois")
		return true
	case "subfinder":
		return a.passiveTool(name, args, set("-silent -all -nc -v -recursive -nW? -version"), set("-d -o -t -timeout -max-time -s -es -pc -config?"), "-d")
	case "assetfinder":
		return a.passiveTool(name, args, set("--subs-only"), nil, "")
	case "findomain":
		return a.passiveTool(name, args, set("-q --quiet"), set("-t --target -u --unique-output -o"), "-t --target")
	case "amass":
		if len(args) < 3 || args[1].text != "enum" {
			return false
		}
		sawPassive := false
		for _, w := range args[2:] {
			if w.text == "-passive" {
				sawPassive = true
			}
		}
		if !sawPassive {
			return false
		}
		return a.passiveTool(name, append([]rword{args[0]}, args[2:]...), set("-passive -silent -nocolor -src"), set("-d -o -dir -timeout"), "-d")
	}
	return false
}

var (
	curlPassiveFlags      = set("-s -S -L -k -f -g -G -i -I -v -N --silent --show-error --location --insecure --fail --globoff --compressed --include --head --verbose --no-buffer --http1.1 --http2 -sS -sL -sSL -Ls -fsSL -fsS -sk -ksL -skL -fSL -4 -6")
	curlPassiveValueFlags = set("-m --max-time --connect-timeout --retry --retry-delay --retry-max-time -H --header -A --user-agent -o --output -w --write-out --max-redirs")
	wgetPassiveFlags      = set("-q -nv -nc -c --no-check-certificate --quiet --no-verbose --spider --no-cache -S --server-response -4 -6")
	wgetPassiveValueFlags = set("-O -o -T --timeout -t --tries -U --user-agent --header --max-redirect")
)

// passiveFetch accepts a curl/wget GET whose every URL is a passive source.
func (a *analyzer) passiveFetch(name string, args []rword, flags, valueFlags map[string]bool) bool {
	var urls []string
	for i := 1; i < len(args); i++ {
		t := args[i].text
		switch {
		case t == "--url" && i+1 < len(args):
			urls = append(urls, args[i+1].text)
			i++
		case strings.HasPrefix(t, "--url="):
			urls = append(urls, strings.TrimPrefix(t, "--url="))
		case strings.HasPrefix(t, "-") && len(t) > 1:
			flag, _, hasAttached := strings.Cut(t, "=")
			switch {
			case flags[flag]:
			case valueFlags[flag]:
				_, val, _ := strings.Cut(t, "=")
				if !hasAttached {
					i++
					if i < len(args) {
						val = args[i].text
					}
				}
				if (flag == "-H" || flag == "--header") && hostHeader(val) {
					return false
				}
			case !strings.HasPrefix(t, "--") && len(t) > 2 && clusterOK(t, flags):
			default:
				return false
			}
		default:
			urls = append(urls, t)
		}
	}
	if len(urls) == 0 {
		return false
	}
	var seen []string
	for _, u := range urls {
		host, ok := passiveURLHost(u)
		if !ok {
			return false
		}
		seen = append(seen, host)
	}
	for _, h := range seen {
		a.passiveHost(h)
	}
	return true
}

// hostHeader reports whether a -H/--header value sets a header that names a
// host (Host, X-Forwarded-Host), or is read from a file. A lookup needs neither,
// and the passive reading must not depend on what a server does with one.
func hostHeader(v string) bool {
	if strings.HasPrefix(v, "@") {
		return true
	}
	name, _, _ := strings.Cut(v, ":")
	return strings.Contains(strings.ToLower(name), "host")
}

// urlSaveName returns the file name a download of URL t is saved under when no
// output file is named: the last segment of its path, unescaped. It is "" when t
// is not a URL or its path names no file.
func urlSaveName(t string) string {
	_, rest, ok := strings.Cut(t, "://")
	if !ok {
		return ""
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	i := strings.LastIndexByte(rest, '/')
	if i < 0 {
		return ""
	}
	base := rest[i+1:]
	if u, err := url.PathUnescape(base); err == nil {
		base = u
	}
	return base
}

func clusterOK(t string, flags map[string]bool) bool {
	for i := 1; i < len(t); i++ {
		if !flags["-"+string(t[i])] {
			return false
		}
	}
	return true
}

// PassiveSource reports whether rawURL is a URL of one of the fixed passive-recon
// sources, and returns its host. It is the reading the shell gets for a curl or
// wget URL, exported for callers that judge the destination of a request tool:
// an absolute URL, no userinfo and no escapes in the host, port 80 or 443, and a
// host on the passive list (a search engine only for its search path, and never
// a source's "fetch this URL now" endpoint).
func PassiveSource(rawURL string) (string, bool) { return passiveURLHost(rawURL) }

// passiveURLHost returns the host of u when it is a passive source.
func passiveURLHost(u string) (string, bool) {
	hosts, dyn := scanDestinations(u, false)
	if dyn || len(hosts) != 1 || !strings.Contains(u, "://") {
		return "", false
	}
	raw := hosts[0]
	rest := raw[strings.Index(raw, "://")+3:]
	rest = strings.TrimLeft(rest, `/\`)
	auth := rest
	p := ""
	if j := strings.IndexAny(auth, `/?#\`); j >= 0 {
		auth, p = auth[:j], rest[j:]
	}
	if strings.ContainsAny(auth, "@\\") || strings.Contains(auth, "%") {
		return "", false // userinfo and escapes are how a name is made to read two ways
	}
	h := strings.ToLower(auth)
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		if h[i+1:] != "80" && h[i+1:] != "443" {
			return "", false
		}
		h = h[:i]
	}
	if isPassiveHost(h) {
		if passiveSubmitPath(h, p) {
			return "", false // it has the source fetch a URL: that is not a lookup
		}
		return h, true
	}
	if want, ok := passiveSearchHosts[h]; ok && strings.HasPrefix(p, want) {
		return h, true
	}
	return "", false
}

func (a *analyzer) passiveTool(name string, args []rword, flags, valueFlags map[string]bool, targetFlags string) bool {
	targets := set(targetFlags)
	sawTarget := targetFlags == ""
	for i := 1; i < len(args); i++ {
		t := args[i].text
		flag, _, hasAttached := strings.Cut(t, "=")
		switch {
		case flags[t]:
		case valueFlags[flag]:
			if targets[flag] {
				sawTarget = true
			}
			if !hasAttached {
				i++
			}
		case !strings.HasPrefix(t, "-") && name == "assetfinder":
			sawTarget = true
		default:
			return false
		}
	}
	if !sawTarget {
		return false
	}
	a.passiveHost(name)
	return true
}
