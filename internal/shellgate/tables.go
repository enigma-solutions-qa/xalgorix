package shellgate

import (
	"net/url"
	"regexp"
	"strings"
)

// Hosts a passive lookup may query. These are the third-party recon sources the
// activity policy already treats as passive (agent_guard.go isAllowedPassiveLookup);
// a request to one of them sends nothing to the scan target.
var passiveHosts = set("crt.sh web.archive.org dns.bufferover.run urlscan.io otx.alienvault.com alienvault.com censys.io shodan.io rapiddns.io certspotter.com securitytrails.com virustotal.com github.com")

// passiveSearchHosts are search engines, passive only for their /search path.
var passiveSearchHosts = map[string]string{"google.com": "/search", "www.google.com": "/search", "bing.com": "/search", "www.bing.com": "/search"}

// passiveSubmitHosts are passive sources that also have a "fetch this URL now"
// endpoint, with the first path segment that names it. A request to it is not a
// lookup: the source requests the URL it is given, there and then, which sends
// traffic to the scan target on the scan's behalf.
var passiveSubmitHosts = map[string]string{"web.archive.org": "save"}

// passiveSubmitPath reports whether path (as it follows the host in a URL) is
// the submit endpoint of the passive source host, or could be read as it by the
// server. It fails closed: a path it cannot read plainly (an escape that does
// not decode once, a dot segment) counts as one.
func passiveSubmitPath(host, path string) bool {
	segment := ""
	for h, s := range passiveSubmitHosts {
		if host == h || strings.HasSuffix(host, "."+h) {
			segment = s
		}
	}
	if segment == "" {
		return false
	}
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	decoded, err := url.PathUnescape(strings.ReplaceAll(path, `\`, "/"))
	if err != nil || strings.Contains(decoded, "%") {
		return true
	}
	first := ""
	for _, s := range strings.Split(strings.ToLower(decoded), "/") {
		switch s {
		case "":
			continue
		case ".", "..":
			return true
		}
		if first == "" {
			first = s
		}
	}
	return first == segment
}

func isPassiveHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if passiveHosts[host] {
		return true
	}
	for h := range passiveHosts {
		if strings.HasSuffix(host, "."+h) {
			return true
		}
	}
	return false
}

// inert programs: they read and write local files and standard streams and have
// no way to open a network connection or start another program through their
// arguments. The check, when present, refuses the flags that break that.
var inertPrograms = map[string]func(args []rword) string{
	"cat": nil, "tac": nil, "head": nil, "tail": nil, "wc": nil, "uniq": nil, "cut": nil,
	"tr": nil, "nl": nil, "rev": nil, "fold": nil, "fmt": nil, "paste": nil, "join": nil,
	"comm": nil, "column": nil, "expand": nil, "unexpand": nil, "od": nil, "xxd": nil,
	"hexdump": nil, "strings": nil, "base64": nil, "base32": nil, "md5sum": nil,
	"sha1sum": nil, "sha224sum": nil, "sha256sum": nil, "sha384sum": nil, "sha512sum": nil,
	"b2sum": nil, "cksum": nil, "sum": nil, "diff": nil, "cmp": nil, "file": nil, "stat": nil,
	"ls": nil, "dir": nil, "vdir": nil, "du": nil, "df": nil, "pwd": nil, "seq": nil,
	"basename": nil, "dirname": nil, "realpath": nil, "readlink": nil, "which": nil,
	"whereis": nil, "id": nil, "whoami": nil, "groups": nil, "uname": nil, "nproc": nil,
	"arch": nil, "printenv": nil, "mkdir": nil, "rmdir": nil, "touch": nil, "rm": nil,
	"grep": nil, "egrep": nil, "fgrep": nil, "jq": nil, "gzip": nil, "gunzip": nil,
	"zcat": nil, "bzip2": nil, "bunzip2": nil, "bzcat": nil, "xz": nil, "unxz": nil,
	"xzcat": nil, "tree": nil, "shuf": nil, "expr": nil, "numfmt": nil, "iconv": nil,
	"tput": nil, "clear": nil, "yes": nil, "tty": nil, "printf": nil, "echo": nil,
	"sleep": nil, "true": nil, "false": nil, "test": nil, "[": nil, "[[": nil, "]]": nil,
	":": nil, "cd": nil, "pushd": nil, "popd": nil, "exit": nil, "return": nil, "wait": nil,
	"type": nil, "ulimit": nil, "umask": nil, "jobs": nil, "help": nil, "for": nil, "((": nil,
	"sort": checkSort, "date": checkDate, "hostname": checkHostname, "find": checkFind,
	"searchsploit": checkSearchsploit, "sed": checkSed, "awk": checkAwk, "gawk": checkAwk, "mawk": checkAwk, "tee": nil,
	"cp": checkCopyMove, "mv": checkCopyMove, "ln": checkCopyMove, "chmod": nil,
}

// checkCopyMove allows moving local files about, but not onto a client
// configuration or shell start-up file (the same names a redirection may not
// write): that would change where a later command's traffic goes.
func checkCopyMove(args []rword) string {
	for _, a := range args[1:] {
		if !strings.HasPrefix(a.text, "-") && sensitiveWritePath(a.text) {
			return args[0].text + " onto " + a.text + " could redirect later traffic or run code"
		}
	}
	return ""
}

func checkSort(args []rword) string {
	for _, a := range args[1:] {
		if strings.HasPrefix(a.text, "--compress-program") {
			return "sort --compress-program starts another program"
		}
	}
	return ""
}

func checkDate(args []rword) string {
	for _, a := range args[1:] {
		if a.text == "-s" || strings.HasPrefix(a.text, "--set") || strings.HasPrefix(a.text, "-s") && !strings.HasPrefix(a.text, "--") && len(a.text) > 2 && a.text[1] == 's' {
			return "date would set the system clock"
		}
	}
	return ""
}

// checkSearchsploit allows the local exploit-database search; its update flag
// pulls from the network.
func checkSearchsploit(args []rword) string {
	for _, w := range args[1:] {
		t := w.text
		if t == "-u" || t == "--update" || (strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && strings.Contains(t[1:], "u")) {
			return "-u updates the database over the network"
		}
	}
	return ""
}

func checkHostname(args []rword) string {
	for _, a := range args[1:] {
		if !strings.HasPrefix(a.text, "-") {
			return "hostname with an argument would change the host name"
		}
	}
	return ""
}

func checkFind(args []rword) string {
	for _, a := range args[1:] {
		switch a.text {
		case "-exec", "-execdir", "-ok", "-okdir":
			return "find " + a.text + " runs another program"
		case "-fprint", "-fprint0", "-fprintf", "-fls":
			return "find " + a.text + " writes a file the gate does not check"
		}
	}
	return ""
}

// checkSed accepts only inline scripts built from commands that cannot run a
// program or write outside the usual streams: s///, y///, p d q Q = n N g G h H x l,
// with numeric, $ and /re/ addresses. Anything else (e, w, r, a, i, c, labels,
// script files) is refused.
func checkSed(args []rword) string {
	var scripts []string
	explicit := false
	positional := 0
	for i := 1; i < len(args); i++ {
		t := args[i].text
		switch {
		case t == "-e" || t == "--expression":
			if i+1 < len(args) {
				scripts = append(scripts, args[i+1].text)
				i++
				explicit = true
			}
		case strings.HasPrefix(t, "--expression="):
			scripts = append(scripts, strings.TrimPrefix(t, "--expression="))
			explicit = true
		case t == "-f" || strings.HasPrefix(t, "--file") || t == "-i" && false:
			return "sed reads its script from a file the gate cannot see"
		case strings.HasPrefix(t, "-") && len(t) > 1:
			// -n -E -r -s -z -u --posix --quiet ... and -i[SUFFIX]; a cluster that
			// ends in e takes the next word as the script.
			if strings.HasPrefix(t, "--") {
				continue
			}
			if strings.ContainsAny(t[1:], "f") {
				return "sed reads its script from a file the gate cannot see"
			}
			if strings.HasSuffix(t, "e") && i+1 < len(args) {
				scripts = append(scripts, args[i+1].text)
				i++
				explicit = true
			}
		default:
			positional++
			if !explicit && positional == 1 {
				scripts = append(scripts, t)
			}
		}
	}
	if len(scripts) == 0 {
		return ""
	}
	for _, s := range scripts {
		if !sedScriptOK(s) {
			return "the sed script uses a command the gate cannot prove inert (only s, y, p, d, q, =, n, N, g, G, h, H, x are accepted)"
		}
	}
	return ""
}

var sedAddrRe = regexp.MustCompile(`^(?:\d+|\$|/(?:[^/\\]|\\.)*/[IM]*)(?:,(?:\d+|\$|\+\d+|~\d+|/(?:[^/\\]|\\.)*/[IM]*))?!?`)

func sedScriptOK(s string) bool {
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == ';' || s[i] == '\n' || s[i] == '{' || s[i] == '}') {
			i++
		}
		if i >= len(s) {
			return true
		}
		if loc := sedAddrRe.FindStringIndex(s[i:]); loc != nil && loc[0] == 0 {
			i += loc[1]
			for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
				i++
			}
			if i >= len(s) {
				return false
			}
		}
		switch s[i] {
		case 'p', 'd', 'q', 'Q', '=', 'n', 'N', 'g', 'G', 'h', 'H', 'x', 'l':
			i++
			if i < len(s) && (s[i] >= '0' && s[i] <= '9') {
				for i < len(s) && s[i] >= '0' && s[i] <= '9' {
					i++
				}
			}
		case 's', 'y':
			cmd := s[i]
			i++
			if i >= len(s) {
				return false
			}
			delim := s[i]
			if delim == '\\' || delim == '\n' || delim == ' ' || delim == ';' {
				return false
			}
			i++
			parts := 0
			for parts < 2 {
				for i < len(s) && s[i] != delim {
					if s[i] == '\\' {
						i++
					}
					i++
				}
				if i >= len(s) {
					return false
				}
				i++ // the delimiter
				parts++
			}
			if cmd == 's' {
				for i < len(s) && strings.IndexByte("gpiImM0123456789", s[i]) >= 0 {
					i++
				}
			}
			if i < len(s) && strings.IndexByte(" \t;}\n", s[i]) < 0 {
				return false // an unknown flag (e, w ...)
			}
		default:
			return false
		}
	}
	return true
}

// checkAwk accepts inline programs that cannot start a process, read a command's
// output or open a network socket.
func checkAwk(args []rword) string {
	script := ""
	for i := 1; i < len(args); i++ {
		t := args[i].text
		switch {
		case t == "-f" || strings.HasPrefix(t, "--file") || t == "-i" || strings.HasPrefix(t, "--include") ||
			t == "-l" || strings.HasPrefix(t, "--load") || t == "-E" || strings.HasPrefix(t, "--exec"):
			return "awk loads a program or extension the gate cannot see"
		case t == "-v" || t == "-F":
			i++
		case strings.HasPrefix(t, "-") && len(t) > 1:
		default:
			if script == "" {
				script = t
			}
		}
	}
	if script == "" {
		return ""
	}
	for _, bad := range []string{"system", "getline", "/inet", "/dev/", "@load", "@include", "popen"} {
		if strings.Contains(script, bad) {
			return "the awk program uses " + bad + ", which can start a process or open a connection"
		}
	}
	for i := 0; i < len(script); i++ {
		if script[i] == '|' {
			if i+1 < len(script) && script[i+1] == '|' {
				i++
				continue
			}
			return "the awk program pipes to a command"
		}
	}
	// print > "file" writes a file from inside the program.
	for _, lit := range strings.Split(script, `"`) {
		if sensitiveWritePath(lit) {
			return "the awk program names " + strings.TrimSpace(lit) + ", which could redirect later traffic or run code"
		}
	}
	return ""
}

// shells and interpreters run code the gate has to read from an argument.
var shellPrograms = set("bash sh dash zsh ksh ash fish csh tcsh")

var interpreterRe = regexp.MustCompile(`^(?:python[0-9.]*|pypy[0-9]*|perl[0-9.]*|ruby[0-9.]*|node|nodejs|php[0-9.]*|lua[0-9.]*|luajit|tclsh[0-9.]*|wish|Rscript|julia|java|groovy|jshell|deno|bun|osascript|pwsh)$`)

// opaquePrograms run something else the gate cannot see, so they are refused.
var opaquePrograms = map[string]string{
	"eval": "eval", "exec": "exec", "source": "source", ".": "source", "xargs": "xargs", "parallel": "parallel",
	"watch": "watch", "trap": "trap", "alias": "alias", "unalias": "alias", "at": "at", "batch": "at",
	"crontab": "crontab", "su": "su", "runuser": "runuser", "setpriv": "setpriv", "chroot": "chroot",
	"nsenter": "nsenter", "unshare": "unshare", "docker": "docker", "podman": "podman", "kubectl": "kubectl",
	"lxc": "lxc", "systemd-run": "systemd-run", "script": "script", "expect": "expect", "strace": "strace",
	"ltrace": "ltrace", "gdb": "gdb", "proxychains": "proxychains", "proxychains4": "proxychains",
	"torsocks": "torsocks", "tsocks": "tsocks", "torify": "torify", "busybox": "busybox", "builtin": "builtin",
	"enable": "enable", "hash": "hash", "coproc": "coproc", "ssh-agent": "ssh-agent", "flock": "flock",
	"taskset": "taskset", "cpulimit": "cpulimit", "sudoedit": "sudoedit", "doas": "doas", "pkexec": "pkexec",
	"nohup.out": "nohup",
}

// dangerousEnv are variables whose value changes what a program is or where it
// connects. Setting one in front of a command is refused.
var dangerousEnv = set("PATH LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT BASH_ENV ENV IFS SHELLOPTS BASHOPTS PS4 PROMPT_COMMAND CDPATH GLOBIGNORE PYTHONSTARTUP PYTHONPATH PYTHONHOME PERL5OPT PERL5LIB RUBYOPT RUBYLIB NODE_OPTIONS NODE_PATH JAVA_TOOL_OPTIONS _JAVA_OPTIONS GCONV_PATH HOSTALIASES LOCALDOMAIN RES_OPTIONS NLSPATH HOME XDG_CONFIG_HOME CURL_HOME WGETRC GIT_SSH GIT_SSH_COMMAND GIT_PROXY_COMMAND RSYNC_RSH SSH_AUTH_SOCK PAGER MANPAGER GIT_PAGER LESSOPEN LESSCLOSE EDITOR VISUAL BROWSER SHELL GIT_ASKPASS SSH_ASKPASS PERL5DB PYTHONINSPECT PYTHONUSERBASE SSLKEYLOGFILE CURL_CA_BUNDLE SSL_CERT_FILE SSL_CERT_DIR")

func isDangerousEnv(name string) bool {
	if dangerousEnv[name] {
		return true
	}
	u := strings.ToUpper(name)
	return strings.HasSuffix(u, "_PROXY") || strings.HasPrefix(u, "GIT_CONFIG") || strings.HasPrefix(u, "LD_")
}

// sensitiveWriteNames are client configuration and shell start-up files that can
// redirect a later command's traffic or run code; writing one is refused.
var sensitiveWriteNames = set(".curlrc _curlrc curlrc .wgetrc wgetrc .wget2rc wget2rc .netrc _netrc hosts resolv.conf nsswitch.conf whois.conf ld.so.preload ssh_config proxychains.conf proxychains4.conf .proxychains .bashrc .profile .bash_profile .bash_login .bash_logout .zshrc .zshenv .gitconfig .torrc")

// sensitiveWriteDirs hold the configuration of the passive-recon tools the gate
// lets run without an engagement: a file there can name a proxy or a resolver
// for them.
var sensitiveWriteDirs = []string{"/.config/subfinder/", "/.config/amass/"}

// SensitiveWritePath reports whether p names a client configuration or shell
// start-up file (see sensitiveWriteNames). It is the list the shell gate refuses
// writes to, exported so that another write door (the file-edit tool) is held to
// the same list.
func SensitiveWritePath(p string) bool { return sensitiveWritePath(p) }

func sensitiveWritePath(p string) bool {
	p = strings.TrimSpace(p)
	if p == "" {
		return false
	}
	base := p
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		base = p[i+1:]
	}
	if sensitiveWriteNames[base] {
		return true
	}
	for _, d := range sensitiveWriteDirs {
		if strings.Contains(p, d) {
			return true
		}
	}
	return strings.Contains(p, "/.ssh/") && base == "config"
}

// inertWriters are the inert programs that can write a file their arguments
// name: an output option or operand, an edit in place, or a file whose name the
// output's is derived from. One that names a client configuration or shell
// start-up file is refused, whichever argument names it: the gate does not work
// out which operand is the output.
var inertWriters = set("tee sort shuf iconv tree uniq xxd sed awk gawk mawk gzip gunzip bzip2 bunzip2 xz unxz")

var compressedSuffixes = []string{".gz", ".bz2", ".xz", ".lzma", ".Z", ".zst"}

// writeCandidates returns the file names one argument may stand for: the
// argument itself, the value attached to a long option (--output=F) or to a
// short one (-oF, -uoF), the value of an assignment (awk's -v f=F), and each of
// those with a compression suffix removed.
func writeCandidates(t string) []string {
	var out []string
	switch {
	case strings.HasPrefix(t, "--"):
		if _, v, ok := strings.Cut(t, "="); ok {
			out = append(out, v)
		}
	case strings.HasPrefix(t, "-") && len(t) > 2:
		for i := 2; i < len(t); i++ {
			out = append(out, t[i:])
		}
	case !strings.HasPrefix(t, "-"):
		out = append(out, t)
		if _, v, ok := strings.Cut(t, "="); ok {
			out = append(out, v)
		}
	}
	for _, c := range out {
		for _, sfx := range compressedSuffixes {
			if strings.HasSuffix(c, sfx) {
				out = append(out, strings.TrimSuffix(c, sfx))
			}
		}
	}
	return out
}

// sensitiveOperand returns the first argument that names a client configuration
// or shell start-up file, if any. The directory part of a name may come from an
// expansion the gate cannot read ($HOME/.curlrc): the file name is what is
// matched.
func sensitiveOperand(args []rword) string {
	for _, w := range args {
		for _, c := range writeCandidates(w.text) {
			if strings.Contains(c, "://") {
				continue // a URL is fetched, not written
			}
			if sensitiveWritePath(c) {
				return c
			}
		}
	}
	return ""
}

// netSpec describes how one network tool takes its destinations.
type netSpec struct {
	positional bool              // plain arguments are destinations (single-label names count)
	value      map[string]bool   // flags whose next word is a value, not a destination
	dest       map[string]bool   // flags whose value is a destination
	refuse     map[string]string // flags that make the destination impossible to check
	skip       map[string]bool   // plain arguments that are never destinations (record types, services)
	clusters   bool              // short flags can be bundled (-sSLx), so each letter is a flag
}

// bundled marks a spec whose short flags can be bundled into one word.
func (s *netSpec) bundled() *netSpec {
	s.clusters = true
	return s
}

func mkSpec(positional bool, value, dest, refuse, skip string) *netSpec {
	s := &netSpec{positional: positional, value: set(value), dest: set(dest), refuse: map[string]string{}, skip: set(skip)}
	for _, f := range strings.Split(refuse, "|") {
		if f == "" {
			continue
		}
		if i := strings.IndexByte(f, ':'); i > 0 {
			s.refuse[f[:i]] = f[i+1:]
		} else {
			s.refuse[f] = "this flag changes where the traffic goes"
		}
	}
	return s
}

const (
	why_list  = "reads its targets from a file or standard input, which cannot be scope-checked"
	why_proxy = "routes the traffic through another host, which cannot be scope-checked"
)

var rrTypes = "a aaaa mx ns txt soa cname ptr srv any axfr ixfr caa ds dnskey rrsig nsec nsec3 naptr hinfo loc sshfp tlsa uri"

// netSpecs are the network-capable programs the gate knows. Every one of them is
// held to "name a destination the scope allows": with none found, it is refused.
var netSpecs = map[string]*netSpec{
	"nmap": mkSpec(true,
		"-p -oN -oX -oG -oA -oS -e -S -g -D --source-port --script --script-args --script-args-file --script-help --top-ports --port-ratio --max-rate --min-rate --max-retries --host-timeout --scan-delay --max-scan-delay --min-parallelism --max-parallelism --min-hostgroup --max-hostgroup --min-rtt-timeout --max-rtt-timeout --initial-rtt-timeout --data --data-string --data-length --ip-options --ttl --spoof-mac --dns-servers --datadir --exclude --excludefile --version-intensity --stylesheet --servicedb --versiondb -M --max-os-tries",
		"-sI -b", "-iL:"+why_list+"|-iR:picks random targets|--resume:resumes a scan whose targets are in a file|--proxies:"+why_proxy+"|--proxy:"+why_proxy, ""),
	"masscan": mkSpec(false,
		"-p --ports -e --rate --adapter --adapter-ip --adapter-port --adapter-mac --router-mac -oX -oJ -oG -oL -oB -oD --source-port --exclude --excludefile --wait --banners-timeout --max-rate --top-ports",
		"--range", "-iL:"+why_list+"|--includefile:"+why_list+"|-c:reads a configuration file|--conf:reads a configuration file|--resume:resumes a scan whose targets are in a file", ""),
	"curl": mkSpec(true,
		"-H --header -d --data --data-raw --data-binary --data-urlencode --data-ascii -X --request -o --output -u --user -A --user-agent -e --referer -b --cookie -c --cookie-jar -w --write-out -m --max-time --connect-timeout --retry --retry-delay --retry-max-time -F --form --form-string -T --upload-file --cacert --cert --key --capath --ciphers --limit-rate -r --range -z --time-cond --max-redirs --proxy-user --trace --trace-ascii -D --dump-header --oauth2-bearer --pinnedpubkey --keepalive-time --local-port --expect100-timeout -Y --speed-limit -y --speed-time -C --continue-at --tls-max --tlsv1 --http-version --json --stderr --aws-sigv4 --compressed-ssh --request-target --happy-eyeballs-timeout-ms",
		"--url", "-x:"+why_proxy+"|--proxy:"+why_proxy+"|--preproxy:"+why_proxy+"|--socks4:"+why_proxy+"|--socks4a:"+why_proxy+"|--socks5:"+why_proxy+"|--socks5-hostname:"+why_proxy+"|--resolve:pins the name to another address|--connect-to:connects to another host than the URL names|--interface:binds another interface|--unix-socket:talks to a local socket|--abstract-unix-socket:talks to a local socket|--doh-url:resolves through another host|-K:reads a configuration file|--config:reads a configuration file|--next:starts another transfer the gate cannot pair with its flags", "").bundled(),
	"wget": mkSpec(true,
		"-O -o -a -P -U --user-agent --header --post-data --post-file --method --body-data --body-file -T --timeout -t --tries -w --wait --waitretry -Q --quota -l --level -A --accept -R --reject -I --include -X --exclude -D --domains --exclude-domains --http-user --http-password --load-cookies --save-cookies --referer --limit-rate --bind-address --ca-certificate --certificate --private-key --read-timeout --dns-timeout --connect-timeout",
		"", "-i:"+why_list+"|--input-file:"+why_list+"|-e:runs a wgetrc command|--execute:runs a wgetrc command|--config:reads a configuration file|-B:"+why_list+"|--base:"+why_list+"|-Y:"+why_proxy+"|--proxy:"+why_proxy, "").bundled(),
	"ssh": mkSpec(true, "-p -i -l -o -F -c -m -E -S -I -b -B -Q", "",
		"-L:forwards a port to another host|-R:forwards a port to another host|-D:opens a proxy|-J:jumps through another host|-W:forwards to another host|-w:opens a tunnel", "").bundled(),
	"scp":  mkSpec(true, "-P -i -l -o -F -c -S -J -D", "", "-J:jumps through another host", "").bundled(),
	"sftp": mkSpec(true, "-P -i -l -o -F -c -S -J -b -B -D -R -s", "", "-J:jumps through another host", "").bundled(),
	"nc":   ncSpec(), "ncat": ncSpec(), "netcat": ncSpec(), "nc.traditional": ncSpec(), "nc.openbsd": ncSpec(),
	"ping": pingSpec(), "ping6": pingSpec(), "fping": pingSpec(), "hping3": pingSpec(), "arping": pingSpec(),
	"traceroute": pingSpec(), "tracepath": pingSpec(), "mtr": pingSpec(),
	"dig":      mkSpec(true, "-p -b -c -f -k -m -q -t -x -y", "", "", rrTypes).bundled(),
	"nslookup": mkSpec(true, "", "", "", rrTypes),
	"host":     mkSpec(true, "-t -c -W -R -m -N", "", "", rrTypes).bundled(),
	"nikto":    mkSpec(false, "-p -port -o -output -Format -Tuning -timeout -useragent -id -evasion -mutate -Display -Plugins -config -root -vhost", "-h -host", "-useproxy:"+why_proxy, ""),
	"hydra": mkSpec(true, "-l -L -p -P -C -s -t -T -w -W -m -o -e -x -u -S -O -4 -6 -I", "", "-M:"+why_list,
		"ssh ftp ftps http-get http-post http-head http-get-form http-post-form https-get https-post https-get-form https-post-form http-proxy smb rdp mysql postgres telnet smtp smtps pop3 pop3s imap imaps vnc snmp ldap ldaps ldap2 ldap3 mssql oracle redis mongodb cisco cisco-enable sip rexec rlogin rsh pcanywhere teamspeak xmpp irc nntp svn firebird afp asterisk memcached s7-300 radmin2 icq"),
	"sqlmap": mkSpec(false, "--data --cookie --headers --user-agent --referer --level --risk --technique --dbms --threads --tamper --prefix --suffix --timeout --retries --delay -p --param --method --string --not-string --code --os --output-dir --csv-del --time-sec --union-cols --eval --safe-url --safe-freq --skip --skip-static --crawl -D -T -C --sql-query --load-cookies --proxy-cred --auth-type --auth-cred",
		"-u --url -d -g", "-r:reads a raw request file|-l:reads a log file of requests|-m:"+why_list+"|-c:reads a configuration file|--proxy:"+why_proxy+"|--tor:"+why_proxy+"|-x:reads a sitemap whose hosts are unchecked", ""),
	"ffuf": mkSpec(false, "-w -H -X -d -mc -ml -mr -ms -mw -fc -fl -fr -fs -fw -t -p -rate -timeout -o -of -e -recursion-depth -maxtime -maxtime-job -b -acc -ft -fe -mode -input-cmd -input-num",
		"-u", "-request:reads a raw request file|-request-proto:applies to a raw request file|-x:"+why_proxy+"|-replay-proxy:"+why_proxy+"|-config:reads a configuration file|-input-cmd:runs a command to produce input", ""),
	"gobuster": mkSpec(false, "-w -t -x -a -c -o -s -b -H --delay -P -U --timeout --useragent --wordlist --threads --extensions --cookies --headers --statuscodes --exclude-length --username --password --pattern --output",
		"-u --url -p --proxy --domain", "--proxy-from-file:reads a proxy file", ""),
	"feroxbuster": mkSpec(false, "-w -t -d -T -a -x -H -b -C -S -s -o --depth --threads --wordlist --timeout --user-agent --extensions --headers --cookies --status-codes --output --scan-limit --parallel --rate-limit --time-limit",
		"-u --url", "--stdin:"+why_list+"|--proxy:"+why_proxy+"|-p:"+why_proxy+"|--replay-proxy:"+why_proxy+"|--resume-from:resumes a scan whose targets are in a file", ""),
	"dirb":         mkSpec(true, "-a -c -H -o -p -P -u -X -x -z", "", "-p:"+why_proxy+"|-P:"+why_proxy, ""),
	"nuclei":       mkSpec(false, "-t -templates -w -workflows -s -severity -o -H -timeout -retries -rl -c -bs -tags -etags -a -author -id -eid -tp -newer-than -ud -nmhe -rld", "-u -target", "-l:"+why_list+"|-list:"+why_list+"|-im:"+why_list+"|-input-mode:"+why_list+"|-resume:resumes a scan whose targets are in a file|-config:reads a configuration file|-proxy:"+why_proxy+"|-p:"+why_proxy+"|-cc:reads a configuration file", ""),
	"httpx":        mkSpec(false, "-o -H -timeout -retries -rl -threads -t -mc -fc -ml -fl -ms -fs -path -paths -p -ports -method -body", "-u -target", "-l:"+why_list+"|-list:"+why_list+"|-proxy:"+why_proxy+"|-http-proxy:"+why_proxy+"|-config:reads a configuration file|-rr:reads a raw request file", ""),
	"whatweb":      mkSpec(true, "-a --aggression -U --user-agent -H --header -c --cookie -t --max-threads --open-timeout --read-timeout --wait --log-brief --log-json --log-verbose -p --plugins", "", "-i:"+why_list+"|--input-file:"+why_list+"|--proxy:"+why_proxy, ""),
	"wpscan":       mkSpec(false, "-e --enumerate --api-token -t --max-threads --passwords --usernames --user-agent --headers --cookie-string --request-timeout --connect-timeout --throttle -o --output -f --format", "--url", "--proxy:"+why_proxy, ""),
	"wafw00f":      mkSpec(true, "-o -f -t -H -a", "", "-i:"+why_list+"|-p:"+why_proxy+"|--proxy:"+why_proxy, ""),
	"sslscan":      mkSpec(true, "--connect-timeout --sleep --xml --certs", "", "--targets:"+why_list, ""),
	"sslyze":       mkSpec(true, "--json_out --sni --timeout", "", "--targets_in:"+why_list+"|--proxy_settings:"+why_proxy, ""),
	"testssl":      mkSpec(true, "--logfile --jsonfile --csvfile --htmlfile --ip --nodns --mapping --openssl-timeout --connect-timeout", "", "--file:"+why_list+"|-iL:"+why_list+"|--proxy:"+why_proxy, ""),
	"enum4linux":   mkSpec(true, "-u -p -w -k -R", "", "", ""),
	"smbclient":    mkSpec(true, "-U -W -p -m -I -s -t -c -d -l -D -T", "", "-s:reads a configuration file|-I:connects to another address than the name", ""),
	"smbmap":       mkSpec(false, "-u -p -d -s -r --depth --download --upload --delete", "-H --host", "--host-file:"+why_list, ""),
	"rpcclient":    mkSpec(true, "-U -c -W -p -s -m -d -l", "", "", ""),
	"crackmapexec": mkSpec(true, "-u -p -d -H -M -o -t --timeout --threads --port --users --passwords --shares --exec-method --server --server-host --server-port", "", "-x:runs a command on the target|-X:runs a command on the target", ""),
	"netexec":      mkSpec(true, "-u -p -d -H -M -o -t --timeout --threads --port --users --passwords --shares --exec-method", "", "-x:runs a command on the target|-X:runs a command on the target", ""),
	"snmpwalk":     mkSpec(true, "-v -c -r -t -O -m -M -u -l -a -A -x -X -p", "", "", ""),
	"onesixtyone":  mkSpec(true, "-c -o -p -w", "", "-i:"+why_list, ""),
	"dnsrecon":     mkSpec(false, "-t -n -D -r -j -c --lifetime", "-d --domain", "", ""),
	"dnsenum":      mkSpec(true, "--dnsserver --threads --timeout --pages --scrap --file --subfile -o --output -w", "", "", ""),
	"fierce":       mkSpec(false, "--domain --subdomains --subdomain-file --dns-servers --range --delay --traverse", "--domain", "", ""),
	"amass":        mkSpec(false, "-d -o -config -dir -timeout -r -w -addr -asn -cidr -p", "-d", "-df:"+why_list+"|-config:reads a configuration file|-rf:reads a resolver file", ""),
	"subfinder":    mkSpec(false, "-d -o -t -timeout -max-time -s -es -rl -pc -config", "-d", "-dL:"+why_list+"|-r:"+why_proxy+"|-rL:"+why_proxy+"|-proxy:"+why_proxy, ""),
	"httprobe":     mkSpec(false, "-c -p -t", "", "", ""),
	"naabu":        mkSpec(false, "-p -top-ports -o -rate -c -timeout -retries -exclude-hosts -exclude-ports", "-host -hosts", "-l:"+why_list+"|-list:"+why_list+"|-proxy:"+why_proxy+"|-config:reads a configuration file", ""),
	"katana":       mkSpec(false, "-d -depth -o -c -p -rl -timeout -H -headers -fs -fr -cs -cos -ef -em -f -fields", "-u", "-list:"+why_list+"|-proxy:"+why_proxy+"|-config:reads a configuration file", ""),
	"gospider":     mkSpec(false, "-o -t -c -d -m -H --user-agent --cookie --blacklist --whitelist --whitelist-domain --depth --delay --random-delay --timeout", "-s --site", "-S:"+why_list+"|--sites:"+why_list+"|-p:"+why_proxy+"|--proxy:"+why_proxy, ""),
	"hakrawler":    mkSpec(false, "-d -t -h -u", "-url", "-proxy:"+why_proxy, ""),
	"arjun":        mkSpec(false, "-o -m -t -d -c -w -T -H --headers --include", "-u", "-i:"+why_list+"|--proxy:"+why_proxy, ""),
	"commix":       mkSpec(false, "--data --cookie --headers --user-agent --referer --level --technique --os --timeout --retries --delay -p --param --method", "-u --url", "-m:"+why_list+"|--proxy:"+why_proxy+"|--tor:"+why_proxy+"|-r:reads a raw request file", ""),
	"wfuzz":        mkSpec(false, "-w -H -d -b -t -s -f -z -p --hc --hl --hw --hh --sc --sl --sw --sh", "-u", "-p:"+why_proxy+"|--proxy:"+why_proxy, ""),
	"telnet":       mkSpec(true, "-b -e -l -S", "", "", "").bundled(),
	"ftp":          mkSpec(true, "", "", "", ""),
	"openssl":      mkSpec(false, "-servername -cert -key -CAfile -CApath -cipher -starttls", "-connect", "-proxy:"+why_proxy, ""),
	"socat":        mkSpec(false, "", "", "", ""),
	"msfconsole":   mkSpec(false, "-m -p", "-x", "-r:reads a resource script|--resource:reads a resource script", ""),
}

func ncSpec() *netSpec {
	return mkSpec(true, "-p -w -s -i -q -I -O -T -P -m -g -G", "",
		"-e:runs a program on connect|-c:runs a command on connect|--exec:runs a program on connect|--sh-exec:runs a command on connect|-x:"+why_proxy+"|--proxy:"+why_proxy+"|-X:"+why_proxy, "").bundled()
}

func pingSpec() *netSpec {
	return mkSpec(true, "-c -i -s -W -w -t -I -Q -S -p -M -l -m -q -z -f -N -F -T -C -g -r -H -a -b -y -B -e -P -x", "", "", "").bundled()
}

// netAliases maps program names to the spec that governs them.
func lookupNetSpec(name string) (*netSpec, bool) {
	if s, ok := netSpecs[name]; ok {
		return s, true
	}
	switch name {
	case "testssl.sh":
		return netSpecs["testssl"], true
	case "enum4linux-ng":
		return netSpecs["enum4linux"], true
	case "nxc":
		return netSpecs["netexec"], true
	case "cme":
		return netSpecs["crackmapexec"], true
	case "wafw00f.py", "sslscan2":
		return netSpecs["wafw00f"], true
	}
	return nil, false
}

// isHelpInvocation reports a command that only asks a program to describe
// itself: the program name followed by exactly one help/version flag. Anything
// more (curl -H -h URL, nc -V 0 host 80) is read as an ordinary invocation.
func isHelpInvocation(args []rword) bool {
	if len(args) != 2 {
		return false
	}
	switch args[1].text {
	case "-h", "--help", "-help", "-hh", "-V", "--version", "-version":
		return true
	}
	return false
}
