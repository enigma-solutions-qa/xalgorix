package capability

import (
	"fmt"
	"regexp"
	"strings"
)

var dottedIdentRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)

func validIdentDotted(v string) (string, error) {
	if !dottedIdentRe.MatchString(v) {
		return "", fmt.Errorf("not a valid package/bundle id %q", v)
	}
	return v, nil
}

// mobile.go implements Category F (Mobile Application Security). Static APK
// analysis is unattended and read-only; dynamic instrumentation is ATTENDED-ONLY
// and needs a connected device (HardwarePresent seam) — "do not claim
// instrumentation ran without a device."

func mobileDevicePrereq() Prereq {
	return Prereq{Kind: PrereqHardware, Detail: "a connected Android/iOS device or emulator is required",
		Check: func(ec EngagementCtx) (bool, string) {
			if ec.HardwarePresent == nil {
				return true, ""
			}
			if ec.HardwarePresent("mobile-device") {
				return true, ""
			}
			return false, "no connected device: dynamic instrumentation not_assessable (never a fake pass)"
		}}
}

func dangerousPerms() map[string]string {
	return map[string]string{
		"READ_SMS": "medium", "RECEIVE_SMS": "medium", "READ_CALL_LOG": "medium",
		"READ_CONTACTS": "low", "ACCESS_FINE_LOCATION": "low", "RECORD_AUDIO": "low", "CAMERA": "low",
	}
}

// MobileCapabilities returns the Category F capabilities.
func MobileCapabilities() []*Capability {
	return []*Capability{
		{
			ID: "mobile.apk_static", ToolName: "mob_apk_static", Discipline: "mobile", Category: "F",
			Title:       "APK manifest & permission review",
			Description: "Static review of an APK's manifest, flags and permissions (aapt). Read-only, unattended.",
			Inputs:      binPathInput("Path to the supplied APK"), TargetInput: "", Effect: ReadOnly, Mode: Passive,
			Prereqs: []Prereq{{Kind: PrereqTarget, Detail: "a supplied APK is required"}},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"aapt", "dump", "badging", in["path"]}, nil
			},
			Normalize: normalizeAPKStatic,
		},
		{
			ID: "mobile.dynamic_instrument", ToolName: "mob_dynamic", Discipline: "mobile", Category: "F",
			Title:       "Dynamic instrumentation (device)",
			Description: "Instrument a running app on a connected device (frida). ATTENDED-ONLY and device-gated; not_assessable without a device.",
			Inputs: []Input{
				{Name: "package", Description: "App package/bundle id", Required: true, Validate: validIdentDotted},
			},
			TargetInput: "", Effect: ReadOnly, Mode: Attended,
			Prereqs: []Prereq{mobileDevicePrereq()},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"frida", "-U", "-n", in["package"], "-q"}, nil
			},
			Normalize: normalizeInstrument,
		},
	}
}

func normalizeAPKStatic(raw ExecResult, in map[string]string) ([]Finding, error) {
	var fs []Finding
	perms := dangerousPerms()
	for _, line := range strings.Split(raw.Output, "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(l, "application-debuggable") {
			fs = append(fs, Finding{Severity: "medium", Status: StatusFound, Confidence: "tool-asserted",
				Title: "App is debuggable (release hardening gap)", Evidence: []Evidence{{Kind: "command", Detail: "aapt"}}})
			continue
		}
		if strings.HasPrefix(l, "uses-permission") {
			for p, sev := range perms {
				if strings.Contains(l, p) {
					fs = append(fs, Finding{Severity: sev, Status: StatusFound, Confidence: "tool-asserted",
						Title: "Sensitive permission requested: " + p, Evidence: []Evidence{{Kind: "output-excerpt", Detail: l}}})
				}
			}
		}
	}
	if len(fs) == 0 {
		return []Finding{{Severity: "info", Status: StatusClean, Confidence: "tool-asserted",
			Title: "No debuggable flag or sensitive permissions flagged", Evidence: []Evidence{{Kind: "command", Detail: "aapt"}}}}, nil
	}
	return fs, nil
}

func normalizeInstrument(raw ExecResult, in map[string]string) ([]Finding, error) {
	return []Finding{{Severity: "info", Status: StatusFound, Confidence: "needs-review",
		Title: "Instrumentation session attached (manual review)", Detail: firstLine(raw.Output),
		Evidence: []Evidence{{Kind: "command", Detail: "frida"}}}}, nil
}
