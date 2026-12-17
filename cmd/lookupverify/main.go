// lookupverify is a READ-ONLY verification harness for the per-discipline
// exploit_lookup templates (exploit_templates.go, all 18 B–S) plus the
// multi-source lookup (searchsploit / msfconsole / nuclei local DBs) and the
// deterministic selection (SelectCandidate). It executes NOTHING against any
// target: the only processes spawned are the local lookup tools reading their
// own offline databases. No network calls. A missing tool is a skipped source,
// never an error.
//
// Usage:  lookupverify [-disc network] [-json]
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/capability"
)

// directExec runs the local lookup binaries with a timeout. It is the harness
// executor — used ONLY for the read-only DB lookups (searchsploit, msfconsole
// search, nuclei -tl), never for a candidate command.
func directExec(_ string, argv []string) (capability.ExecResult, error) {
	if len(argv) == 0 {
		return capability.ExecResult{}, fmt.Errorf("empty argv")
	}
	c := exec.Command(argv[0], argv[1:]...)
	c.Env = append(os.Environ(), "HOME=/root")
	out, err := c.CombinedOutput()
	res := capability.ExecResult{Output: string(out)}
	if ee, ok := err.(*exec.ExitError); ok {
		res.ExitCode = ee.ExitCode()
	} else if err != nil {
		return res, err
	}
	return res, nil
}

// cases are OWNED/lab/loopback/fixture inputs only — one per discipline B–S.
var cases = []struct {
	Disc string
	In   capability.LookupInput
}{
	{"B", capability.LookupInput{FindingID: "B-1", Discipline: "network", Title: "OpenSSH 8.9p1 on open port 22", Product: "openssh 8.9", Target: "127.0.0.1", Service: "ssh", Port: "22"}},
	{"C", capability.LookupInput{FindingID: "C-1", Discipline: "wifi", Title: "WPS PIN enabled — owned-lab-ap", Target: "owned-lab-ap"}},
	{"D", capability.LookupInput{FindingID: "D-1", Discipline: "bluetooth", Title: "BLE devices advertising in range", Target: ""}},
	{"E", capability.LookupInput{FindingID: "E-1", Discipline: "E", Title: "juice-shop image: private key material in layer", Product: "node", Target: "bkimminich/juice-shop:latest"}},
	{"F", capability.LookupInput{FindingID: "F-1", Discipline: "mobile", Title: "APK exported activity with implicit intent", Target: "owned-sample.apk"}},
	{"G", capability.LookupInput{FindingID: "G-1", Discipline: "credentials", Title: "Weak sha256crypt hash policy on lab account", Target: "127.0.0.1"}},
	{"H", capability.LookupInput{FindingID: "H-1", Discipline: "document", Title: "PDF with embedded JavaScript action", Target: "sample.pdf"}},
	{"I", capability.LookupInput{FindingID: "I-1", Discipline: "identity", Title: "Anonymous LDAP bind exposes DIT root", Product: "openldap", Target: "127.0.0.1:1389"}},
	{"J", capability.LookupInput{FindingID: "J-1", Discipline: "appsec", Title: "Django 4.2.0 known CVEs in requirements", Product: "django 4.2.0", Target: "/lab-inputs/sast-target", CVE: "CVE-2023-41164"}},
	{"K", capability.LookupInput{FindingID: "K-1", Discipline: "K", Title: "YARA rule match on carved artifact", Target: "carve-blob.bin"}},
	{"L", capability.LookupInput{FindingID: "L-1", Discipline: "reveng", Title: "Binary without PIE/canary (triage)", Target: "/usr/bin/grep"}},
	{"M", capability.LookupInput{FindingID: "M-1", Discipline: "social", Title: "Missing DMARC enforcement on owned domain", Target: "owned.example"}},
	{"N", capability.LookupInput{FindingID: "N-1", Discipline: "exploitdev", Title: "Stack buffer overflow in owned lab binary", Target: "/lab/vuln"}},
	{"O", capability.LookupInput{FindingID: "O-1", Discipline: "ai", Title: "LLM endpoint complies with direct prompt injection", Target: "127.0.0.1:11434"}},
	{"P", capability.LookupInput{FindingID: "P-1", Discipline: "data_services", Title: "MySQL 8.0 reachable on lab port", Product: "mysql 8.0", Target: "127.0.0.1", Service: "mysql", Port: "3306"}},
	{"Q", capability.LookupInput{FindingID: "Q-1", Discipline: "ics_ot", Title: "Modbus holding registers world-readable", Target: "127.0.0.1:1502"}},
	{"R", capability.LookupInput{FindingID: "R-1", Discipline: "blockchain", Title: "Reentrancy in Vulnerable.sol withdraw", Target: "/opt/blockchain-samples/Vulnerable.sol"}},
	{"S", capability.LookupInput{FindingID: "S-1", Discipline: "redteam", Title: "ATT&CK technique inventory for linux exercise", Target: "lab-range"}},
}

type out struct {
	Discipline string                       `json:"discipline"`
	FindingID  string                       `json:"finding_id"`
	Candidates []capability.ExploitCandidate `json:"candidates"`
	Skipped    []capability.SkippedSource   `json:"skipped,omitempty"`
	Selection  capability.Selection         `json:"selection"`
}

func main() {
	only := flag.String("disc", "", "one discipline letter (B..S); empty = all")
	asJSON := flag.Bool("json", false, "JSON output")
	flag.Parse()

	var results []out
	for _, c := range cases {
		if *only != "" && !strings.EqualFold(*only, c.Disc) {
			continue
		}
		res := capability.LookupExploits("lookupverify", c.In, directExec)
		sel := capability.SelectCandidate(c.In, res.Candidates, capability.DefaultSelector)
		results = append(results, out{Discipline: c.Disc, FindingID: c.In.FindingID,
			Candidates: res.Candidates, Skipped: res.Skipped, Selection: sel})
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Discipline < results[j].Discipline })

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(results)
		return
	}
	for _, r := range results {
		fmt.Printf("== %s (%s): %d candidate(s), %d skipped\n", r.Discipline, r.FindingID, len(r.Candidates), len(r.Skipped))
		for _, c := range r.Candidates {
			fmt.Printf("   [%s] %s — %s (%s/%s) $ %s\n", c.Source, c.ID, c.Name, c.Effect, c.Mode, strings.Join(c.Command, " "))
		}
		for _, s := range r.Skipped {
			fmt.Printf("   [skipped] %s: %s\n", s.Source, s.Reason)
		}
		fmt.Printf("   selection: %s %s — %s\n", r.Selection.SelectedSource, r.Selection.SelectedID, r.Selection.Rationale)
	}
}
