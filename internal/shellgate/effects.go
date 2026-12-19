package shellgate

import (
	"path"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/effect"
)

// The tool-to-effect table.
//
// tables.go says how far a command can reach. This file says what a program
// run does to the destination it reaches, so that a run which is more than
// observation can be held for an operator the way a typed capability is
// (internal/enforce, effect holds).
//
// The table lists what is known to be read-only. Everything else that reaches
// a target is held:
//
//   - a program in readOnlyPrograms, run without one of its raising flags, is
//     observation (the tools the typed layer runs as read-only capabilities:
//     port and TLS scans, DNS, fingerprinting, content discovery with GET);
//   - a program in intrusivePrograms is built to exploit a weakness or to guess
//     credentials online, whatever its flags: it needs an operator present and
//     an approval, as an intrusive typed capability does;
//   - any other run that names a destination changes the target, or cannot be
//     shown not to: a write method on an HTTP client, a script selection or
//     template set the table does not know, an interactive client, a program on
//     no list, Python, a raw socket. It needs an approval.
//
// Flags are read where they change the effect, and only there. The HTTP clients
// are read by an allow-list (a flag that is not known to be harmless holds the
// run), because a missed write flag would let a write through.

// RunEffect is what one program run does to the destinations it names.
type RunEffect struct {
	// Label names the run for the operator and for the approval that covers it:
	// the program, and the HTTP method where the flags show a write ("curl
	// POST").
	Label string
	// Hosts are the destinations the run names, as written.
	Hosts []string
	// Class is the effect.
	Class effect.Class
	// Why says, for anything but read-only, what makes it so.
	Why string
}

// Effects classifies every program run in r that reaches a destination. A run
// that names none is left out unless its program is intrusive by purpose: the
// gate holds what reaches a target, and local work is not its business.
func Effects(r Result) []RunEffect {
	var out []RunEffect
	attributed := map[string]bool{}
	for _, inv := range r.Invocations {
		for _, h := range inv.Hosts {
			attributed[h] = true
		}
		class, label, why := classifyRun(inv)
		if len(inv.Hosts) == 0 && class != effect.Intrusive {
			continue
		}
		out = append(out, RunEffect{Label: label, Hosts: inv.Hosts, Class: class, Why: why})
	}
	// A destination no run was recorded for: the reader could not tell which
	// program reaches it, so it is held.
	var loose []string
	for _, h := range r.Hosts {
		if !attributed[h] {
			loose = append(loose, h)
		}
	}
	if len(loose) > 0 {
		out = append(out, RunEffect{Label: "shell", Hosts: loose, Class: effect.Mutating,
			Why: "the gate cannot tell which program reaches it"})
	}
	return out
}

// effectAliases maps a program name to the table entry that governs it.
var effectAliases = map[string]string{
	"testssl.sh": "testssl", "sslscan2": "sslscan", "wafw00f.py": "wafw00f",
	"cme": "crackmapexec", "nxc": "netexec", "enum4linux-ng": "enum4linux",
	"ncat": "nc", "netcat": "nc", "nc.traditional": "nc", "nc.openbsd": "nc",
}

// readOnlyPrograms observe a target: they probe, resolve, fingerprint or fetch
// with GET. The value lists the flags that take a run out of that (a tuning or
// plugin selection, automatic form filling); a nil list means no flag does.
var readOnlyPrograms = map[string]map[string]bool{
	"ping": nil, "ping6": nil, "fping": nil, "arping": nil, "traceroute": nil, "tracepath": nil, "mtr": nil,
	"dig": nil, "nslookup": nil, "host": nil, "dnsrecon": nil, "dnsenum": nil, "fierce": nil,
	"amass": nil, "subfinder": nil, "httprobe": nil, "whatweb": nil, "wafw00f": nil,
	"sslscan": nil, "sslyze": nil, "testssl": nil, "openssl": nil,
	"masscan": nil, "naabu": nil, "snmpwalk": nil,
	"gospider": nil, "hakrawler": nil, "dirb": nil,
	"nikto":  set("-Tuning -Plugins -mutate -mutate-options -evasion"),
	"katana": set("-aff -automatic-form-fill -fx -form-extraction -headless -hl -sc -system-chrome"),
}

// flagReaders read the programs whose effect depends on more than the presence
// of a flag: the HTTP clients (method and body), nmap (script selection),
// nuclei (template selection).
var flagReaders = map[string]func(inv Invocation) (effect.Class, string, string){
	"curl": curlEffect,
	"wget": wgetEffect,
	"httpx": func(inv Invocation) (effect.Class, string, string) {
		return methodFlagEffect(inv, "-x -request-methods", "-body")
	},
	"ffuf":     func(inv Invocation) (effect.Class, string, string) { return methodFlagEffect(inv, "-X", "-d -data") },
	"gobuster": func(inv Invocation) (effect.Class, string, string) { return methodFlagEffect(inv, "-m --method", "") },
	"feroxbuster": func(inv Invocation) (effect.Class, string, string) {
		return methodFlagEffect(inv, "-m --methods", "--data")
	},
	"nmap":   nmapEffect,
	"nuclei": nucleiEffect,
}

// intrusivePrograms are built to exploit a weakness, to run commands on the
// target or to guess credentials online. The typed layer declares its
// counterparts intrusive (credentials.auth_test, the aggressive vulnerability
// scan, the red-team capabilities); the bounded SQL-injection probe exists as
// the typed web_sqli_probe, and the free-form tool is held here to the stricter
// rule because its flags reach well past a probe.
var intrusivePrograms = set("hydra medusa ncrack patator crowbar sqlmap commix msfconsole crackmapexec netexec responder ettercap")

func classifyRun(inv Invocation) (effect.Class, string, string) {
	name := inv.Program
	if inv.Kind != RunNet {
		// A program outside the system directories, or one named with its
		// script: judge the program word alone.
		name = path.Base(strings.Fields(name + " x")[0])
	}
	if alias, ok := effectAliases[name]; ok {
		name = alias
	}
	if intrusivePrograms[name] {
		return effect.Intrusive, name, name + " is built to exploit a weakness or to guess credentials, whatever its flags"
	}
	switch inv.Kind {
	case RunPython:
		return effect.Mutating, "python", "Python code that reaches a target can send any request"
	case RunSocket:
		return effect.Mutating, inv.Program + " socket", "a raw connection can carry anything"
	case RunUnrecognized:
		return effect.Mutating, name, "the gate cannot read what " + name + " does to the target"
	}
	if read, ok := flagReaders[name]; ok {
		return read(inv)
	}
	if raise, ok := readOnlyPrograms[name]; ok {
		for _, a := range inv.Args {
			flag, _, _ := strings.Cut(a, "=")
			if raise[flag] {
				return effect.Mutating, name, name + " " + flag + " goes beyond the read-only probing the gate knows this tool for"
			}
		}
		return effect.ReadOnly, name, ""
	}
	return effect.Mutating, name, name + " is not a tool this gate knows to be read-only"
}

// httpRun is what the flags of an HTTP client come to.
type httpRun struct {
	method  string // an explicit method flag, upper case
	data    bool   // a flag that sends a body
	upload  bool   // a flag that uploads a file
	asQuery bool   // curl -G: the data goes into the query string of a GET
	head    bool
	headers []string
	bodies  []string // what the data flags carry, as written
	urls    []string // the plain arguments: what the client fetches
	unknown string   // the first flag that is not known to be harmless
}

// class turns the flags and the URLs of an HTTP client run into its effect.
// hosts are the destinations the analyzer read, used when the run has no plain
// argument of its own (a tool that takes its URL from a flag).
func (h httpRun) class(prog string, hosts []string) (effect.Class, string, string) {
	method := h.method
	switch {
	case method != "":
	case h.upload:
		method = "PUT"
	case h.data && !h.asQuery:
		method = "POST"
	case h.head:
		method = "HEAD"
	default:
		method = "GET"
	}
	// The data is read for what the request rules look at (a method-override
	// field); with curl -G it is the query string instead of a body.
	data := strings.Join(h.bodies, "&")
	body, query := "", ""
	switch {
	case (h.data && !h.asQuery) || h.upload:
		if body = data; strings.TrimSpace(body) == "" {
			body = "(a body)"
		}
	case h.data:
		query = data
	}
	urls := h.urls
	if len(urls) == 0 {
		urls = hosts
	}
	if len(urls) == 0 {
		urls = []string{""}
	}
	class, why := effect.ReadOnly, ""
	for _, u := range urls {
		if u != "" && !strings.Contains(u, "://") {
			u = "http://" + u // as the client reads a URL written without a scheme
		}
		if query != "" {
			sep := "?"
			if strings.Contains(u, "?") {
				sep = "&"
			}
			u += sep + query
		}
		c, w := effect.HTTP{Method: method, URL: u, Body: body, Headers: strings.Join(h.headers, "\n")}.Classify()
		if c > class {
			class, why = c, w
		}
	}
	label := prog
	if !effect.SafeMethod(method) {
		label = prog + " " + method
	}
	if class == effect.ReadOnly && h.unknown != "" {
		return effect.Mutating, prog, prog + " " + h.unknown + " is not a flag this gate knows to keep a request read-only"
	}
	return class, label, why
}

var (
	curlReadFlags = union(curlPassiveFlags, set("-O --remote-name -J --remote-header-name --path-as-is --http1.0 --http2-prior-knowledge "+
		"--tlsv1.0 --tlsv1.1 --tlsv1.2 --tlsv1.3 --no-keepalive --no-sessionid --raw --tr-encoding --ignore-content-length "+
		"-# --progress-bar --no-progress-meter --fail-with-body --basic --digest --ntlm --negotiate --anyauth "+
		"-n --netrc-optional --create-dirs --styled-output --no-styled-output --ssl --ssl-reqd --ssl-no-revoke "+
		"--tcp-nodelay --tcp-fastopen -q --disable -Z --parallel --get --fail-early --no-alpn --trace-time"))
	curlReadValueFlags = union(curlPassiveValueFlags, set("-b --cookie -c --cookie-jar -e --referer -u --user -D --dump-header "+
		"-r --range -z --time-cond --limit-rate --cacert --capath --cert --key --ciphers --tls-max --oauth2-bearer "+
		"--max-filesize --keepalive-time --expect100-timeout -y --speed-time -Y --speed-limit -C --continue-at "+
		"--stderr --trace --trace-ascii --pinnedpubkey --local-port --happy-eyeballs-timeout-ms --proto --url"))
	curlDataFlags = set("-d --data --data-raw --data-binary --data-urlencode --data-ascii --json -F --form --form-string")

	wgetReadFlags = union(wgetPassiveFlags, set("-r --recursive -np --no-parent -k --convert-links -p --page-requisites -m --mirror "+
		"-N --timestamping -E --adjust-extension -nd --no-directories -x --force-directories -nH --no-host-directories "+
		"--no-cookies --keep-session-cookies -d --debug -v --verbose --show-progress --no-dns-cache --no-hsts --inet4-only --inet6-only"))
	wgetReadValueFlags = union(wgetPassiveValueFlags, set("-P --directory-prefix -l --level -A --accept -R --reject -w --wait --waitretry "+
		"--limit-rate -Q --quota --referer --load-cookies --save-cookies --http-user --http-password --user --password "+
		"--ca-certificate --certificate --private-key --read-timeout --dns-timeout --connect-timeout -a --append-output "+
		"-D --domains --exclude-domains -I --include-directories -X --exclude-directories --secure-protocol --bind-address"))
	wgetDataFlags = set("--post-data --post-file --body-data --body-file")
)

func union(a, b map[string]bool) map[string]bool {
	out := make(map[string]bool, len(a)+len(b))
	for k := range a {
		out[k] = true
	}
	for k := range b {
		out[k] = true
	}
	return out
}

func curlEffect(inv Invocation) (effect.Class, string, string) {
	h := readHTTPFlags(inv.Args, httpFlagSpec{
		method: set("-X --request"), data: curlDataFlags, upload: set("-T --upload-file"),
		header: set("-H --header"), read: curlReadFlags, readValue: curlReadValueFlags,
		asQuery: set("-G --get"), head: set("-I --head"),
	})
	return h.class("curl", inv.Hosts)
}

func wgetEffect(inv Invocation) (effect.Class, string, string) {
	h := readHTTPFlags(inv.Args, httpFlagSpec{
		method: set("--method"), data: wgetDataFlags,
		header: set("--header"), read: wgetReadFlags, readValue: wgetReadValueFlags,
		head: set("--spider"),
	})
	return h.class("wget", inv.Hosts)
}

type httpFlagSpec struct {
	method, data, upload, header map[string]bool
	read, readValue              map[string]bool
	asQuery, head                map[string]bool
}

// readHTTPFlags walks the arguments of an HTTP client the way the client reads
// them: long flags with a separate or an attached value, short flags alone or
// bundled, the last one of a bundle taking the rest of the word or the next
// word as its value.
func readHTTPFlags(args []string, spec httpFlagSpec) httpRun {
	var h httpRun
	takesValue := func(f string) bool {
		return spec.method[f] || spec.data[f] || spec.upload[f] || spec.header[f] || spec.readValue[f]
	}
	apply := func(f, v string) {
		switch {
		case spec.method[f]:
			h.method = strings.ToUpper(strings.TrimSpace(v))
		case spec.data[f]:
			h.data = true
			h.bodies = append(h.bodies, v)
		case spec.upload[f]:
			h.upload = true
		case spec.header[f]:
			h.headers = append(h.headers, v)
		}
	}
	flagOnly := func(f string) bool {
		switch {
		case spec.asQuery[f]:
			h.asQuery = true
		case spec.head[f]:
			h.head = true
		case spec.read[f]:
		default:
			return false
		}
		return true
	}
	for i := 0; i < len(args); i++ {
		t := args[i]
		if t == "--" {
			h.urls = append(h.urls, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(t, "-") || t == "-" {
			h.urls = append(h.urls, t)
			continue
		}
		if strings.HasPrefix(t, "--") {
			f, v, attached := strings.Cut(t, "=")
			switch {
			case takesValue(f):
				if !attached && i+1 < len(args) {
					i++
					v = args[i]
				}
				if f == "--url" {
					h.urls = append(h.urls, v)
				}
				apply(f, v)
			case flagOnly(f):
			default:
				if h.unknown == "" {
					h.unknown = f
				}
			}
			continue
		}
		// Short flags, possibly bundled.
		for j := 1; j < len(t); j++ {
			f := "-" + string(t[j])
			if takesValue(f) {
				v := t[j+1:]
				if v == "" && i+1 < len(args) {
					i++
					v = args[i]
				}
				apply(f, v)
				break
			}
			if !flagOnly(f) {
				if h.unknown == "" {
					h.unknown = f
				}
				break
			}
		}
	}
	return h
}

// methodFlagEffect reads a content-discovery or probing tool that sends GET
// unless a method flag says otherwise, or a body flag is given.
func methodFlagEffect(inv Invocation, methodFlags, bodyFlags string) (effect.Class, string, string) {
	mf, bf := set(methodFlags), set(bodyFlags)
	h := httpRun{}
	for i := 0; i < len(inv.Args); i++ {
		f, v, attached := strings.Cut(inv.Args[i], "=")
		switch {
		case mf[f]:
			if !attached && i+1 < len(inv.Args) {
				i++
				v = inv.Args[i]
			}
			// A list of methods: the most severe one decides.
			for _, m := range strings.FieldsFunc(strings.ToUpper(v), func(r rune) bool { return r == ',' || r == ' ' }) {
				if h.method == "" || !effect.SafeMethod(m) {
					h.method = m
				}
				if m == "DELETE" {
					h.method = m
					break
				}
			}
		case bf[f]:
			if !attached && i+1 < len(inv.Args) {
				i++
				v = inv.Args[i]
			}
			h.data = true
			h.bodies = append(h.bodies, v)
		}
	}
	return h.class(inv.Program, inv.Hosts)
}

// benignScriptCategories are the nmap script categories that only observe.
var benignScriptCategories = set("default safe discovery version")

// nmapEffect: a scan is observation; a script selection is, too, as long as it
// stays inside the categories that only observe. Any other selection (a named
// script, another category, an expression with "not") is held as intrusive: the
// typed layer runs its bounded script scan as net_vuln_scan and declares the
// wider one intrusive.
func nmapEffect(inv Invocation) (effect.Class, string, string) {
	for i, t := range inv.Args {
		var sel string
		switch {
		case t == "--script" && i+1 < len(inv.Args):
			sel = inv.Args[i+1]
		case strings.HasPrefix(t, "--script="):
			sel = strings.TrimPrefix(t, "--script=")
		default:
			continue
		}
		if !benignScriptSelection(sel) {
			return effect.Intrusive, "nmap --script",
				"its script selection goes beyond the default, safe, discovery and version categories, which is where nmap stops only observing"
		}
	}
	return effect.ReadOnly, "nmap", ""
}

func benignScriptSelection(sel string) bool {
	items := strings.FieldsFunc(strings.ToLower(sel), func(r rune) bool {
		return r == ',' || r == '(' || r == ')' || r == ' ' || r == '\t' || r == '"' || r == '\''
	})
	if len(items) == 0 {
		return false
	}
	for _, it := range items {
		switch it {
		case "and", "or":
			continue
		}
		if !benignScriptCategories[it] {
			return false // a named script, another category, or "not"
		}
	}
	return true
}

var (
	nucleiReadFlags = set("-silent -nc -no-color -v -verbose -j -jsonl -json -stats -ni -no-interactsh -duc -disable-update-check " +
		"-or -omit-raw -nm -no-meta -ts -timestamp -fr -follow-redirects -fhr -follow-host-redirects -sr -system-resolvers")
	nucleiReadValueFlags = set("-u -target -s -severity -es -exclude-severity -o -output -H -header -timeout -retries " +
		"-rl -rate-limit -c -concurrency -bs -bulk-size -etags -exclude-tags -eid -exclude-id -mr -max-redirects")
)

// nucleiEffect: the default template run is what the typed layer runs as a
// read-only scan. A flag that selects templates, tags, workflows or another
// mode is outside what the gate can classify, so the run is held.
func nucleiEffect(inv Invocation) (effect.Class, string, string) {
	for i := 0; i < len(inv.Args); i++ {
		t := inv.Args[i]
		if !strings.HasPrefix(t, "-") {
			continue
		}
		f, _, attached := strings.Cut(t, "=")
		switch {
		case nucleiReadValueFlags[f]:
			if !attached {
				i++
			}
		case nucleiReadFlags[f]:
		default:
			return effect.Mutating, "nuclei", "nuclei " + f + " selects templates or a mode beyond the default read-only run"
		}
	}
	return effect.ReadOnly, "nuclei", ""
}
