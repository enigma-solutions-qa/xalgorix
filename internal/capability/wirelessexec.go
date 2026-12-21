package capability

import (
	"fmt"
	"strings"

	"github.com/xalgord/xalgorix/v4/internal/wireless"
)

// wirelessexec.go implements the Wi-Fi discipline's (C) half of Phase 2's
// widening beyond web/network (2026-12-20, owner: "widen to all 19 test
// types"): wireless.replay_scan. It re-runs the EXACT same read-only
// `iw dev <adapter> scan` the passive posture assessment
// (internal/web/wireless_scan.go, W1-W3) already performs, through the same
// wireless sidecar, and checks whether the finding's own BSSID + posture
// issue is still observed. Nothing is transmitted beyond the scan request
// itself — no deauth, no association, no injection.
//
// Mirrors bluetooth.hci_scan/le_scan deliberately: Effect ReadOnly, Mode
// Attended, TargetInput "" (there is no live host to scope-check — the
// radio adapter the operator already selected for the scan IS what this
// runs against, exactly as Bluetooth's discovery capabilities do). Kept
// OUT of the scan-time catalog, same as every Phase 1/2 execute-only
// capability — only reachable from the dashboard's own
// POST /api/findings/{id}/execute.

// WirelessExecCapabilities returns the ONE live-replay capability this
// discipline has.
func WirelessExecCapabilities() []*Capability {
	return []*Capability{
		{
			ID: "wireless.replay_scan", ToolName: "wifi_replay_scan", Discipline: "wifi", Category: "C",
			Title: "Replay a passive Wi-Fi RF scan",
			Description: "Re-runs `iw dev <adapter> scan` through the wireless sidecar and checks whether " +
				"the finding's own BSSID/posture issue is still observed. Read-only: sends nothing beyond the scan request.",
			Inputs: []Input{
				{Name: "adapter", Description: "Radio adapter the operator selected for this scan (e.g. wlx00c0cabe238f)", Required: true, Validate: validateWirelessIface},
				{Name: "bssid", Description: "The finding's own BSSID to look for in the fresh scan", Required: true},
				{Name: "title", Description: "The finding's own stored title (wirelessFindingToVuln's \"<canonical title> — <ssid/bssid>\"); a fresh finding whose canonical title is a prefix of it is the same finding", Required: true},
			},
			TargetInput: "",
			Effect:      ReadOnly,
			Mode:        Attended,
			Prereqs:     []Prereq{wirelessAdapterPrereq()},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"iw", "dev", in["adapter"], "scan"}, nil
			},
			Normalize: normalizeWirelessReplay,
		},
	}
}

// wirelessAdapterPrereq mirrors btAdapterPrereq: when the host wires
// EngagementCtx.HardwarePresent, an absent radio yields not_assessable;
// otherwise the requirement is declared and the tool fails cleanly.
func wirelessAdapterPrereq() Prereq {
	return Prereq{
		Kind:   PrereqHardware,
		Detail: "a radio adapter reachable from the wireless sidecar is required",
		Check: func(ec EngagementCtx) (bool, string) {
			if ec.HardwarePresent == nil {
				return true, ""
			}
			if ec.HardwarePresent("wifi") {
				return true, ""
			}
			return false, "no radio adapter is reachable from this scan; run the Wi-Fi discipline on its own with an adapter selected"
		},
	}
}

func validateWirelessIface(v string) (string, error) {
	if hasMeta(v) {
		return "", fmt.Errorf("illegal characters in radio adapter name %q", v)
	}
	if strings.TrimSpace(v) == "" {
		return "", fmt.Errorf("radio adapter name is required")
	}
	return v, nil
}

// normalizeWirelessReplay parses the fresh `iw scan` output with the SAME
// wireless.ParseIWScan + wireless.Assess the live passive assessment uses,
// then checks whether a finding with the same BSSID whose canonical title
// is a prefix of the stored finding's title is still present — exactly the
// "did the finding's own evidence reappear" test web.replay_poc's marker
// match performs, adapted to a structured radio observation instead of an
// HTTP response body.
func normalizeWirelessReplay(raw ExecResult, in map[string]string) ([]Finding, error) {
	cmd := "iw dev " + in["adapter"] + " scan"
	excerpt := raw.Output
	if len(excerpt) > 4000 {
		excerpt = excerpt[:4000] + "\n... (truncated)"
	}
	evidence := []Evidence{{Kind: "command", Detail: cmd}, {Kind: "output-excerpt", Detail: excerpt}}

	if raw.ExitCode != 0 {
		return []Finding{{
			Severity:   "info",
			Status:     StatusNotAssessable,
			Confidence: "tool-asserted",
			Title:      "RF scan did not complete",
			Detail:     fmt.Sprintf("%s exited %d", cmd, raw.ExitCode),
			Evidence:   evidence,
		}}, nil
	}

	bssid := strings.ToUpper(strings.TrimSpace(in["bssid"]))
	title := in["title"]
	for _, f := range wireless.Assess(wireless.ParseIWScan(raw.Output)) {
		if bssid != "" && strings.EqualFold(f.BSSID, bssid) && f.Title != "" && strings.HasPrefix(title, f.Title) {
			return []Finding{{
				Severity:   f.Severity,
				Status:     StatusFound,
				Confidence: "validated",
				Title:      "replayed RF scan reproduced the finding: " + f.Title,
				Detail:     f.Detail,
				Evidence:   evidence,
			}}, nil
		}
	}
	return []Finding{{
		Severity:   "info",
		Status:     StatusClean,
		Confidence: "tool-asserted",
		Title:      "replayed RF scan completed — finding not reproduced",
		Detail:     "the access point was not observed with the same posture issue in this fresh scan (it may be off-air, reconfigured, or out of range)",
		Evidence:   evidence,
	}}, nil
}
