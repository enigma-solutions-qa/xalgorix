package shellgate

import (
	"strings"
	"testing"

	"github.com/xalgord/xalgorix/v4/internal/effect"
)

// worst is the most severe effect a command line comes to, with its label.
func worst(cmd string) (effect.Class, string, []RunEffect) {
	runs := Effects(Analyze(cmd))
	class, label := effect.ReadOnly, ""
	for _, r := range runs {
		if r.Class > class {
			class, label = r.Class, r.Label
		}
	}
	return class, label, runs
}

// Nothing here is executed: the commands are only read.

func TestEffectsLocalAndPassiveCommandsAreNeverHeld(t *testing.T) {
	for _, cmd := range []string{
		"ls -la",
		"cat notes.txt | grep -i password | sort | uniq -c",
		"echo 'http://lab.invalid/' > targets.txt",
		"jq '.items[] | .url' out.json",
		"mkdir -p out && cp a.txt out/",
		"sed -n '1,20p' report.md",
		"curl -s 'https://crt.sh/?q=lab.invalid&output=json'",
		"whois lab.invalid",
		"subfinder -d lab.invalid -silent",
		"nmap --version",
		"curl --help",
		"./build.sh",                  // a program the gate cannot read, naming no destination
		"python3 -c 'print(1+1)'",     // Python that uses no network library
		"go build ./...",              // unrecognized, local
		"tar xzf loot.tgz -C extract", // unrecognized, local
	} {
		if runs := Effects(Analyze(cmd)); len(runs) != 0 {
			t.Errorf("%q: local or passive work must not be held: %+v", cmd, runs)
		}
	}
	for _, code := range []string{
		"import json\nprint(json.dumps({'a': 1}))",
		"data = open('out.txt').read()\nprint(len(data))",
	} {
		if runs := Effects(AnalyzePython(code)); len(runs) != 0 {
			t.Errorf("python %q: local work must not be held: %+v", code, runs)
		}
	}
}

func TestEffectsObservationToolsAreReadOnly(t *testing.T) {
	for _, cmd := range []string{
		"nmap -sT -Pn -p 80,443 lab.invalid",
		"nmap -sV -sC -T4 lab.invalid",
		"nmap --script default,safe lab.invalid",
		"nmap --script=discovery -p 443 lab.invalid",
		"nmap --script 'default or safe' lab.invalid",
		"masscan -p1-1000 --rate 500 10.9.8.7",
		"ping -c 1 lab.invalid",
		"dig +short lab.invalid",
		"host lab.invalid",
		"whatweb http://lab.invalid/",
		"wafw00f http://lab.invalid/",
		"sslscan lab.invalid:443",
		"testssl.sh lab.invalid:443",
		"openssl s_client -connect lab.invalid:443",
		"nikto -h http://lab.invalid",
		"katana -u http://lab.invalid/ -d 2",
		"gospider -s http://lab.invalid/",
		"dirb http://lab.invalid/",
		"ffuf -u http://lab.invalid/FUZZ -w words.txt",
		"gobuster dir -u http://lab.invalid/ -w words.txt",
		"feroxbuster -u http://lab.invalid/ -w words.txt",
		"httpx -u http://lab.invalid/ -title -status-code",
		"nuclei -u http://lab.invalid/ -severity high,critical -silent",
		"curl -s http://lab.invalid/",
		"curl -sS -L -k -m 10 -A agent -H 'Accept: application/json' -o /dev/null -w '%{http_code}' http://lab.invalid/api",
		"curl -I http://lab.invalid/",
		"curl -G -d q=apple http://lab.invalid/search",
		"curl --connect-timeout 5 --max-time 20 -b 'sid=abc' http://lab.invalid/profile",
		"curl -s http://lab.invalid/a http://lab.invalid/b",
		"wget -q -O - http://lab.invalid/robots.txt",
		"wget --spider http://lab.invalid/",
		"sudo -n timeout 30 nmap -sT lab.invalid",
		"bash -c 'curl -s http://lab.invalid/'",
		"for p in a b; do curl -s http://lab.invalid/$p; done",
	} {
		class, label, runs := worst(cmd)
		if len(runs) == 0 {
			t.Errorf("%q: a run that reaches a target must be classified", cmd)
			continue
		}
		if class != effect.ReadOnly {
			t.Errorf("%q: %v (%s), want read-only: %+v", cmd, class, label, runs)
		}
	}
}

func TestEffectsStateChangingRunsNeedAnApproval(t *testing.T) {
	cases := []struct{ cmd, label, why string }{
		{"curl -X POST http://lab.invalid/api/users", "curl POST", "POST changes state"},
		{"curl -XPOST http://lab.invalid/api/users", "curl POST", ""},
		{"curl -sX PUT http://lab.invalid/api/users/1", "curl PUT", ""},
		{"curl --request PATCH http://lab.invalid/api/users/1", "curl PATCH", ""},
		{"curl -d 'a=1' http://lab.invalid/api/users", "curl POST", ""},
		{"curl --data-raw '{}' -H 'Content-Type: application/json' http://lab.invalid/api", "curl POST", ""},
		{"curl --json '{\"a\":1}' http://lab.invalid/api", "curl POST", ""},
		{"curl -F file=@a.txt http://lab.invalid/upload", "curl POST", ""},
		{"curl -T a.txt http://lab.invalid/files/a.txt", "curl PUT", ""},
		{"curl -X GET -d 'a=1' http://lab.invalid/api", "curl", "sends a body with GET"},
		{"curl -s http://lab.invalid/admin/users/7/delete", "curl", `"delete"`},
		// A flag the reader does not know to be harmless holds the run.
		{"curl -s --some-new-flag http://lab.invalid/", "curl", "--some-new-flag is not a flag this gate knows"},
		{"wget --post-data 'a=1' http://lab.invalid/api", "wget POST", ""},
		{"wget --method=PUT --body-data x http://lab.invalid/api/1", "wget PUT", ""},
		{"ffuf -X POST -d 'a=FUZZ' -u http://lab.invalid/api -w words.txt", "ffuf POST", ""},
		{"gobuster dir -m POST -u http://lab.invalid/ -w words.txt", "gobuster POST", ""},
		{"feroxbuster -u http://lab.invalid/ -m PUT -w words.txt", "feroxbuster PUT", ""},
		{"httpx -u http://lab.invalid/ -x POST", "httpx POST", ""},
		{"nuclei -u http://lab.invalid/ -t custom/", "nuclei", "selects templates"},
		{"nuclei -u http://lab.invalid/ -tags rce", "nuclei", "selects templates"},
		{"nikto -h http://lab.invalid -Tuning 9", "nikto", "goes beyond the read-only probing"},
		{"katana -u http://lab.invalid/ -aff", "katana", "goes beyond the read-only probing"},
		// Interactive clients and tools on no read-only list.
		{"ssh root@lab.invalid", "ssh", "not a tool this gate knows to be read-only"},
		{"nc lab.invalid 80", "nc", "not a tool this gate knows to be read-only"},
		{"telnet lab.invalid 23", "telnet", ""},
		{"smbclient -L lab.invalid", "smbclient", ""},
		{"curl -G -d 'delete=1' http://lab.invalid/admin", "curl", `"delete"`},
		{"wpscan --url http://lab.invalid/", "wpscan", ""},
		{"wfuzz -u http://lab.invalid/FUZZ -w words.txt", "wfuzz", ""},
		// A program the gate cannot read, an interpreter, a raw socket.
		{"./exploit http://lab.invalid/", "exploit", "cannot read what"},
		{"mytool --target lab.invalid:8080", "mytool", "cannot read what"},
		{"python3 -c \"import requests; requests.get('http://lab.invalid/')\"", "python", "Python code"},
		{"perl -e 'print 1' http://lab.invalid/", "perl", "cannot read what"},
		{"echo hi > /dev/tcp/lab.invalid/80", "tcp socket", "raw connection"},
	}
	for _, c := range cases {
		class, label, runs := worst(c.cmd)
		if class != effect.Mutating || label != c.label {
			t.Errorf("%q: %v %q, want mutating %q: %+v", c.cmd, class, label, c.label, runs)
			continue
		}
		for _, r := range runs {
			if r.Class == effect.Mutating && (r.Why == "" || (c.why != "" && !strings.Contains(r.Why, c.why))) {
				t.Errorf("%q: reason %q lacks %q", c.cmd, r.Why, c.why)
			}
			if r.Class == effect.Mutating && len(r.Hosts) == 0 {
				t.Errorf("%q: a held run names its destination: %+v", c.cmd, r)
			}
		}
	}
	if runs := Effects(AnalyzePython("import requests\nrequests.get('http://lab.invalid/x')")); len(runs) != 1 ||
		runs[0].Class != effect.Mutating || runs[0].Label != "python" || len(runs[0].Hosts) != 1 {
		t.Errorf("python_action code that reaches a target: %+v", runs)
	}
}

func TestEffectsExploitationToolsAreIntrusive(t *testing.T) {
	// The names only: what makes each of them intrusive is its purpose, whatever
	// the flags.
	for _, cmd := range []string{
		"hydra lab.invalid ssh",
		"medusa -h lab.invalid -M ssh",
		"ncrack lab.invalid:22",
		"patator ssh_login host=lab.invalid",
		"sqlmap -u 'http://lab.invalid/item?id=1' --batch",
		"commix -u 'http://lab.invalid/item?id=1'",
		"crackmapexec smb lab.invalid",
		"cme smb lab.invalid",
		"netexec smb lab.invalid",
		"nxc smb lab.invalid",
		"msfconsole -q -x 'use auxiliary/scanner/http/title; set RHOSTS lab.invalid; run'",
		"/usr/bin/hydra lab.invalid ssh",
		"sudo -n hydra lab.invalid ssh",
		"bash -c 'hydra lab.invalid ssh'",
	} {
		class, label, runs := worst(cmd)
		if class != effect.Intrusive {
			t.Errorf("%q: %v (%s), want intrusive: %+v", cmd, class, label, runs)
		}
	}
	// Intrusive by purpose even when it names no destination of its own.
	for _, cmd := range []string{"responder -I eth0", "ettercap -T -q", "msfconsole -q"} {
		if class, _, runs := worst(cmd); class != effect.Intrusive {
			t.Errorf("%q: %v, want intrusive with no destination: %+v", cmd, class, runs)
		}
	}
	// nmap stops being observation where its script selection leaves the
	// categories that only observe.
	for _, cmd := range []string{
		"nmap --script vuln lab.invalid",
		"nmap --script=default,vuln lab.invalid",
		"nmap --script 'not intrusive' lab.invalid",
		"nmap --script http-title lab.invalid",
		"nmap -sV --script \"default and not safe\" lab.invalid",
	} {
		if class, label, runs := worst(cmd); class != effect.Intrusive || label != "nmap --script" {
			t.Errorf("%q: %v %q, want intrusive: %+v", cmd, class, label, runs)
		}
	}
	// curl: the request rules apply to what its flags come to.
	for _, c := range []struct{ cmd, label string }{
		{"curl -X DELETE http://lab.invalid/api/users/1", "curl DELETE"},
		{"curl -H 'X-HTTP-Method-Override: DELETE' -X POST http://lab.invalid/api/users/1", "curl POST"},
		{"curl -X POST http://lab.invalid/api/users/1/delete", "curl POST"},
		{"curl -d '_method=delete' http://lab.invalid/api/users/1", "curl POST"},
		{"curl -G --data-urlencode '_method=delete' http://lab.invalid/api/users/1", "curl"},
		{"ffuf -X POST -d '_method=FUZZ' -u http://lab.invalid/api -w words.txt", "ffuf POST"},
	} {
		if class, label, runs := worst(c.cmd); class != effect.Intrusive || label != c.label {
			t.Errorf("%q: %v %q, want intrusive %q: %+v", c.cmd, class, label, c.label, runs)
		}
	}
}

// One line can run several programs: each is classified with its own
// destinations, so an approval can be asked for the one that needs it.
func TestEffectsClassifyEachRunWithItsOwnDestinations(t *testing.T) {
	runs := Effects(Analyze("curl -s http://a.lab.invalid/ && curl -X POST http://b.lab.invalid/api; nmap -sT c.lab.invalid"))
	if len(runs) != 3 {
		t.Fatalf("runs = %+v", runs)
	}
	want := []struct {
		label string
		class effect.Class
		host  string
	}{
		{"curl", effect.ReadOnly, "http://a.lab.invalid/"},
		{"curl POST", effect.Mutating, "http://b.lab.invalid/api"},
		{"nmap", effect.ReadOnly, "c.lab.invalid"},
	}
	for i, w := range want {
		r := runs[i]
		if r.Label != w.label || r.Class != w.class || len(r.Hosts) != 1 || r.Hosts[0] != w.host {
			t.Errorf("run %d: %+v, want %+v", i, r, w)
		}
	}
}
