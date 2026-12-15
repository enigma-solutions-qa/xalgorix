package capability

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// cloud.go implements Category E (Cloud, Kubernetes & Container Security). The
// cloud audits are authenticated, read-only posture reviews: without a supplied
// credential they are not_assessable via the CredentialPresent seam — the
// profile's rule, "never report a missing-credential run as a successful
// assessment," made structural. The container image scan is a benign, local,
// read-only artifact analysis needing no credentials (like the document
// discipline). None mutates a target, so TargetInput is empty; the gate turns
// on prerequisites, not live-vs-lab.

var imageRefRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]*$`)

func validImageRef(v string) (string, error) {
	if hasMeta(v) || !imageRefRe.MatchString(v) {
		return "", fmt.Errorf("not a valid image reference %q", v)
	}
	return v, nil
}

// credPrereq makes a credentialed capability not_assessable when the credential
// class is known-absent. Mirrors wifiAdapterPrereq / btAdapterPrereq.
func credPrereq(kind string) Prereq {
	return Prereq{
		Kind:   PrereqCredential,
		Detail: kind + " credentials must be supplied for an authenticated assessment",
		Check: func(ec EngagementCtx) (bool, string) {
			if ec.CredentialPresent == nil {
				return true, "" // unknown here; the tool fails cleanly if absent
			}
			if ec.CredentialPresent(kind) {
				return true, ""
			}
			return false, "no " + kind + " credentials supplied: cloud assessment not_assessable (never reported as a successful run)"
		},
	}
}

// CloudCapabilities returns the Category E capabilities.
func CloudCapabilities() []*Capability {
	return []*Capability{
		{
			ID: "cloud.iam_audit", ToolName: "cloud_iam_audit", Discipline: "cloud", Category: "E",
			Title:       "Cloud IAM posture audit",
			Description: "Authenticated read-only IAM/privilege posture audit (prowler). Requires cloud credentials; not_assessable without them.",
			Inputs:      nil, TargetInput: "", Effect: ReadOnly, Mode: Active,
			Prereqs: []Prereq{credPrereq("aws")},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"prowler", "aws", "--services", "iam", "--no-banner"}, nil
			},
			Normalize: normalizeProwler,
		},
		{
			ID: "cloud.storage_exposure", ToolName: "cloud_storage_exposure", Discipline: "cloud", Category: "E",
			Title:       "Cloud storage exposure audit",
			Description: "Authenticated read-only object-storage exposure audit (prowler s3). Requires cloud credentials; not_assessable without them.",
			Inputs:      nil, TargetInput: "", Effect: ReadOnly, Mode: Active,
			Prereqs: []Prereq{credPrereq("aws")},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"prowler", "aws", "--services", "s3", "--no-banner"}, nil
			},
			Normalize: normalizeProwler,
		},
		{
			ID: "container.image_scan", ToolName: "container_image_scan", Discipline: "container", Category: "E",
			Title:       "Container image vulnerability scan",
			Description: "Scan a container image for known vulnerabilities (trivy). Read-only, local, no credentials.",
			Inputs: []Input{{Name: "image", Description: "Container image reference (repo/name:tag)", Required: true, Validate: validImageRef}},
			TargetInput: "", Effect: ReadOnly, Mode: Passive,
			Prereqs: []Prereq{{Kind: PrereqTarget, Detail: "a container image reference is required"}},
			Adapter: func(in map[string]string) ([]string, error) {
				// --timeout raises trivy's default 5m so a large local image's copy
				// does not hit "context deadline exceeded" (the §14.13e deadline).
				return []string{"trivy", "image", "--quiet", "--no-progress", "--timeout", "10m", in["image"]}, nil
			},
			Normalize: normalizeTrivy,
		},
	}
}

// normalizeProwler turns prowler FAIL lines into findings. The exact prowler
// report format is pinned against a golden sample in a later pass ([open]); a
// FAIL line is a failed control. No parseable result -> not_assessable.
var prowlerSevRe = regexp.MustCompile(`(?i)\b(critical|high|medium|low)\b`)

func normalizeProwler(raw ExecResult, in map[string]string) ([]Finding, error) {
	var fs []Finding
	saw := false
	for _, line := range strings.Split(raw.Output, "\n") {
		l := strings.TrimSpace(line)
		if l == "" {
			continue
		}
		if strings.Contains(l, "PASS") || strings.Contains(l, "FAIL") {
			saw = true
		}
		if !strings.Contains(l, "FAIL") {
			continue
		}
		sev := "medium"
		if m := prowlerSevRe.FindStringSubmatch(l); m != nil {
			sev = strings.ToLower(m[1])
		}
		fs = append(fs, Finding{Severity: sev, Status: StatusFound, Confidence: "tool-asserted",
			Title: "Cloud control failed", Detail: l,
			Evidence: []Evidence{{Kind: "output-excerpt", Detail: l}}})
	}
	if !saw {
		return []Finding{{Severity: "info", Status: StatusNotAssessable, Confidence: "needs-review",
			Title: "prowler produced no parseable PASS/FAIL report", Detail: "re-run with valid credentials and scope",
			Evidence: []Evidence{{Kind: "command", Detail: "prowler"}}}}, nil
	}
	return fs, nil
}

var trivyCountRe = regexp.MustCompile(`(?i)(CRITICAL|HIGH|MEDIUM|LOW):\s*([0-9]+)`)

// normalizeTrivy summarises a trivy image scan by severity counts.
var trivyFailRe = regexp.MustCompile(`(?i)\bFATAL\b|context deadline exceeded|analyze error|failed to (copy|download|pull|analyze)`)

func normalizeTrivy(raw ExecResult, in map[string]string) ([]Finding, error) {
	// A trivy failure (e.g. FATAL "context deadline exceeded" copying a large image)
	// must NOT read as "clean" — the §14.13e false-negative. Detect it first.
	if raw.Err != nil || raw.ExitCode != 0 || trivyFailRe.MatchString(raw.Output+"\n"+raw.Stderr) {
		reason := firstLine(raw.Stderr)
		if reason == "" {
			reason = firstLine(raw.Output)
		}
		if reason == "" {
			reason = fmt.Sprintf("trivy exited %d", raw.ExitCode)
		}
		if len(reason) > 160 {
			reason = reason[:160] + "..."
		}
		return []Finding{{Severity: "info", Status: StatusNotAssessable, Confidence: "needs-review",
			Title:    "Image scan not assessable (trivy did not complete)",
			Detail:   reason,
			Evidence: []Evidence{{Kind: "command", Detail: "trivy image"}}}}, nil
	}
	var fs []Finding
	for _, m := range trivyCountRe.FindAllStringSubmatch(raw.Output, -1) {
		n, _ := strconv.Atoi(m[2])
		if n == 0 {
			continue
		}
		sev := strings.ToLower(m[1])
		fs = append(fs, Finding{Severity: sev, Status: StatusFound, Confidence: "tool-asserted",
			Title:    fmt.Sprintf("%d %s-severity image vulnerabilit%s", n, sev, plural(n)),
			Evidence: []Evidence{{Kind: "command", Detail: "trivy image"}}})
	}
	if len(fs) == 0 {
		return []Finding{{Severity: "info", Status: StatusClean, Confidence: "tool-asserted",
			Title: "No vulnerabilities reported in the image scan",
			Evidence: []Evidence{{Kind: "command", Detail: "trivy image"}}}}, nil
	}
	return fs, nil
}

func plural(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}
