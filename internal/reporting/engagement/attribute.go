package engagement

import (
	"crypto/sha1"
	"encoding/hex"
	"sort"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/reporting"
	"github.com/xalgord/xalgorix/v4/internal/specialist"
)

// classifyFinding runs the EXISTING deterministic specialist classifier over a
// finding's text plus its inferred framework mappings, returning the matched
// discipline ids in A–R order. Reusing Classify (rather than a private keyword
// table) keeps attribution in lock-step with operator-request classification.
func classifyFinding(cat *specialist.Catalog, v reporting.Vuln) []string {
	m := reporting.InferMappings(v)
	text := strings.Join([]string{
		v.Title, v.Description, v.Impact, v.TechnicalAnalysis,
		v.OWASP, v.CWE, m.OWASPName, m.CWEName, v.Method, v.Endpoint,
	}, " ")
	return cat.Classify(text)
}

// attribution holds, for one finding, the assigned specialists it maps to and
// the full set of disciplines it classified to (assigned or not — used to
// surface coverage gaps in the consolidated report).
type attribution struct {
	assigned []string // ids ∩ assigned, A–R order
	all      []string // every classified id, A–R order
}

func attributeFinding(cat *specialist.Catalog, assignedSet map[string]bool, v reporting.Vuln) attribution {
	all := classifyFinding(cat, v)
	var assigned []string
	for _, id := range all {
		if assignedSet[id] {
			assigned = append(assigned, id)
		}
	}
	return attribution{assigned: assigned, all: all}
}

// kindFor maps an attribution to the FindingView.Attribution enum for a given
// specialist id.
func kindFor(a attribution) Attribution {
	switch len(a.assigned) {
	case 0:
		return Unattributed
	case 1:
		return AttributedSingle
	default:
		return AttributedShared
	}
}

// normalizeIdentity is the canonical finding identity used for de-duplication
// and for retest matching: lower-cased, whitespace-collapsed title + target +
// endpoint + method + cve. The finding ID is deliberately NOT part of it: IDs
// ("XALG-1", "XALG-2", …) are assigned sequentially per scan, so the same
// weakness found again in a retest carries a different ID, and two different
// weaknesses in two scans can share one. Matching on the ID reported a
// persisting finding as "not reproduced" and mislabelled unrelated findings.
func normalizeIdentity(v reporting.Vuln) string {
	norm := func(s string) string { return strings.Join(strings.Fields(strings.ToLower(s)), " ") }
	return strings.Join([]string{
		norm(v.Title), norm(v.Target), norm(v.Endpoint), norm(v.Method), norm(v.CVE),
	}, "\x1f")
}

// assetKey is the "same asset" grouping key: target + endpoint, normalised.
func assetKey(v reporting.Vuln) string {
	norm := func(s string) string { return strings.Join(strings.Fields(strings.ToLower(s)), " ") }
	return norm(v.Target) + "\x1f" + norm(v.Endpoint)
}

// dedupeVulns returns the input findings with canonical-identity duplicates
// removed (first occurrence wins), preserving order, plus the list of duplicate
// correlations discovered.
func dedupeVulns(vulns []reporting.Vuln) (unique []reporting.Vuln, correlations []Correlation) {
	seen := make(map[string]int) // identity → index into unique
	dupIDs := make(map[string][]string)
	for _, v := range vulns {
		key := normalizeIdentity(v)
		if _, ok := seen[key]; ok {
			dupIDs[key] = append(dupIDs[key], v.ID)
			continue
		}
		seen[key] = len(unique)
		unique = append(unique, v)
		dupIDs[key] = []string{v.ID}
	}
	// Emit a duplicate correlation for any identity with more than one member.
	keys := make([]string, 0, len(dupIDs))
	for k, ids := range dupIDs {
		if len(ids) > 1 {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		ids := dupIDs[k]
		correlations = append(correlations, Correlation{
			Kind:       CorrelationDuplicate,
			FindingIDs: ids,
			Note:       "Identical finding reported more than once (same identity); counted once in the combined totals.",
		})
	}
	return unique, correlations
}

// sameAssetCorrelations groups DISTINCT findings that affect the same
// target+endpoint, so the consolidated report can show that several weaknesses
// compound on one asset. Findings with no endpoint are ignored (too coarse).
func sameAssetCorrelations(unique []reporting.Vuln) []Correlation {
	byAsset := make(map[string][]string)
	order := []string{}
	label := make(map[string]string)
	for _, v := range unique {
		if strings.TrimSpace(v.Endpoint) == "" {
			continue
		}
		k := assetKey(v)
		if _, ok := byAsset[k]; !ok {
			order = append(order, k)
			lbl := strings.TrimSpace(v.Target)
			if ep := strings.TrimSpace(v.Endpoint); ep != "" {
				if lbl != "" {
					lbl += " "
				}
				lbl += ep
			}
			label[k] = lbl
		}
		byAsset[k] = append(byAsset[k], v.ID)
	}
	var out []Correlation
	for _, k := range order {
		ids := byAsset[k]
		if len(ids) < 2 {
			continue
		}
		out = append(out, Correlation{
			Kind:       CorrelationSameAsset,
			Asset:      label[k],
			FindingIDs: ids,
			Note:       "Multiple distinct findings affect the same asset; review together, as they may compound.",
		})
	}
	return out
}

// shortHash returns the first n hex chars of the SHA-1 of s (deterministic ids).
func shortHash(s string, n int) string {
	sum := sha1.Sum([]byte(s))
	h := hex.EncodeToString(sum[:])
	if n > len(h) {
		n = len(h)
	}
	return h[:n]
}

// uniqueStrings returns xs de-duplicated, preserving first-seen order.
func uniqueStrings(xs []string) []string {
	seen := make(map[string]bool, len(xs))
	var out []string
	for _, x := range xs {
		x = strings.TrimSpace(x)
		if x == "" || seen[x] {
			continue
		}
		seen[x] = true
		out = append(out, x)
	}
	return out
}
