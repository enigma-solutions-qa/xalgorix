package engagement

import (
	"regexp"
	"sort"
	"strings"
)

// Intake is the result of parsing a free-text engagement request into structured
// parameters. It is a SUGGESTION for the operator to review — it authorizes
// nothing and activates nothing (the Authorization + Activate gate is unchanged).
type Intake struct {
	Targets     []string `json:"targets"`
	Disciplines []string `json:"disciplines"` // discipline letters, sorted
	Mode        string   `json:"mode,omitempty"`
	// Recognized reports whether the parser matched at least one target or
	// discipline. When false the caller should ask the operator rather than act on
	// an empty guess.
	Recognized bool `json:"recognized"`
}

// disciplineKeywords maps a lowercase keyword/phrase to a discipline letter.
// Single words are matched on whole-word boundaries; multi-word phrases on
// substring. The map is explicit and conservative: an unrecognized request maps
// to nothing rather than being guessed.
var disciplineKeywords = map[string]string{
	"web": "A", "webapp": "A", "website": "A", "owasp": "A",
	"network": "B", "port": "B", "ports": "B", "nmap": "B",
	"wifi": "C", "wi-fi": "C", "wireless": "C", "802.11": "C",
	"bluetooth": "D", "ble": "D", "gatt": "D",
	"cloud": "E", "kubernetes": "E", "k8s": "E", "container": "E", "aws": "E", "azure": "E", "gcp": "E",
	"mobile": "F", "android": "F", "ios": "F", "apk": "F", "ipa": "F",
	"password": "G", "credential": "G", "credentials": "G", "hash": "G", "cracking": "G",
	"pdf": "H", "document": "H",
	"iam": "I", "ldap": "I", "kerberos": "I",
	"sast": "J", "sca": "J", "secrets": "J",
	"forensics": "K", "dfir": "K",
	"reversing": "L", "disassembly": "L",
	"phishing": "M",
	"rop": "N",
	"ai": "O", "llm": "O", "rag": "O", "jailbreak": "O",
	"database": "P", "postgres": "P", "mysql": "P",
	"ics": "Q", "ot": "Q", "scada": "Q", "plc": "Q", "embedded": "Q", "modbus": "Q",
	"blockchain": "R", "solidity": "R", "evm": "R",
}

// disciplinePhrases maps multi-word phrases (matched as substrings) to letters.
var disciplinePhrases = map[string]string{
	"active directory":      "I",
	"source code":           "J",
	"incident response":     "K",
	"reverse engineering":   "L",
	"binary analysis":       "L",
	"social engineering":    "M",
	"exploit development":   "N",
	"binary exploitation":   "N",
	"prompt injection":      "O",
	"smart contract":        "R",
	"red team":              "S",
	"adversary emulation":   "S",
}

// modePhrases maps mode intent to an operating mode. Order matters: the most
// restrictive recognized intent wins when several appear, and nothing is ever
// escalated to a more intrusive mode than the text states.
var modeOrder = []struct {
	phrase string
	mode   string
}{
	{"read-only", "passive"}, {"read only", "passive"}, {"passive", "passive"}, {"non-intrusive", "passive"},
	{"attended", "attended"},
	{"approval", "approval"}, {"gated", "approval"}, {"ask first", "approval"},
	{"active", "active"}, {"intrusive", "active"},
}

var (
	wordRe   = regexp.MustCompile(`[a-z0-9][a-z0-9._-]*`)
	schemeRe = regexp.MustCompile(`^https?://`)
	hostRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+(:[0-9]{1,5})?(/.*)?$`)
	ipv4Re   = regexp.MustCompile(`^(\d{1,3}\.){3}\d{1,3}(:[0-9]{1,5})?(/\d{1,2})?$`)
)

// ParseIntake deterministically extracts targets, disciplines and mode from free
// text. It makes NO network calls and runs NO model — ambiguous or unrecognized
// intent is simply not matched, never guessed. The mode is left empty unless the
// text states one (it is never escalated to something more intrusive than
// written).
func ParseIntake(text string) Intake {
	lower := strings.ToLower(text)
	var in Intake
	discSet := map[string]bool{}

	// Multi-word discipline phrases (substring).
	for phrase, letter := range disciplinePhrases {
		if strings.Contains(lower, phrase) {
			discSet[letter] = true
		}
	}

	// Tokenize for single-word discipline keywords and target detection. Tokens
	// keep the ORIGINAL casing for targets; keyword lookup is lowercased.
	for _, tok := range strings.FieldsFunc(text, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == ',' || r == ';' || r == '"' || r == '\''
	}) {
		clean := strings.Trim(tok, ".,;:!?)('\"")
		low := strings.ToLower(clean)
		if letter, ok := disciplineKeywords[low]; ok {
			discSet[letter] = true
			continue
		}
		if isTarget(low) {
			in.Targets = append(in.Targets, clean)
		}
	}

	// Mode: first recognized intent in the restrictive-first order.
	for _, m := range modeOrder {
		if strings.Contains(lower, m.phrase) {
			in.Mode = m.mode
			break
		}
	}

	for d := range discSet {
		in.Disciplines = append(in.Disciplines, d)
	}
	sort.Strings(in.Disciplines)
	in.Targets = dedupStrings(in.Targets)
	in.Recognized = len(in.Targets) > 0 || len(in.Disciplines) > 0
	return in
}

// Draft builds a Draft, UNAUTHORIZED engagement from the intake. The operator
// still supplies Authorization and calls Activate — ParseIntake/Draft never
// bypass that gate.
func (in Intake) Draft(name string) *Engagement {
	return &Engagement{
		Name:        name,
		Scope:       Scope{Targets: append([]string(nil), in.Targets...)},
		Disciplines: append([]string(nil), in.Disciplines...),
		Mode:        in.Mode,
		Status:      StatusDraft,
	}
}

func isTarget(tok string) bool {
	if tok == "" {
		return false
	}
	if schemeRe.MatchString(tok) {
		return true
	}
	if ipv4Re.MatchString(tok) {
		return true
	}
	// A bare word with no dot is not a target (avoids treating "scan" as a host).
	return strings.Contains(tok, ".") && hostRe.MatchString(tok)
}

func dedupStrings(in []string) []string {
	if len(in) == 0 {
		return in
	}
	seen := map[string]bool{}
	out := in[:0]
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
