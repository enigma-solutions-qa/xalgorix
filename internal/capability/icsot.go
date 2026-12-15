package capability

import "strings"

// icsot.go implements Category Q (ICS/OT & Embedded). STRICTLY read-only: a
// passive protocol identification from a supplied capture, and a device-gated,
// read-only Modbus register READ. There is deliberately NO write/command
// capability — "never issue potentially disruptive commands to live industrial
// equipment." The live read is attended and device-gated.

func icsDevicePrereq() Prereq {
	return Prereq{Kind: PrereqHardware, Detail: "an authorised ICS/serial interface to the target device is required",
		Check: func(ec EngagementCtx) (bool, string) {
			if ec.HardwarePresent == nil {
				return true, ""
			}
			if ec.HardwarePresent("ics-interface") {
				return true, ""
			}
			return false, "no ICS interface present: live read not_assessable (never a fake pass)"
		}}
}

// ICSOTCapabilities returns the Category Q capabilities.
func ICSOTCapabilities() []*Capability {
	return []*Capability{
		{
			ID: "ics_ot.protocol_passive_id", ToolName: "ics_passive_id", Discipline: "ics_ot", Category: "Q",
			Title:       "Industrial-protocol identification (passive)",
			Description: "Identify industrial protocols from a supplied packet capture (scapy). Passive, read-only, offline.",
			Inputs:      binPathInput("Path to a supplied .pcap capture"), TargetInput: "", Effect: ReadOnly, Mode: Passive,
			Prereqs: []Prereq{{Kind: PrereqTarget, Detail: "a supplied packet capture is required"}},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"ics-proto-id", in["path"]}, nil
			},
			Normalize: normalizeICSProto,
		},
		{
			ID: "ics_ot.modbus_read", ToolName: "ics_modbus_read", Discipline: "ics_ot", Category: "Q",
			Title:       "Modbus register read (read-only)",
			Description: "Read Modbus holding registers from an authorised device (pymodbus). READ-ONLY and attended; never writes coils/registers. Device-gated.",
			Inputs: []Input{
				{Name: "target", Description: "Authorised Modbus endpoint (host or host:port)", Required: true, Validate: validateHost(true)},
			},
			TargetInput: "target", Effect: ReadOnly, Mode: Attended,
			Prereqs: []Prereq{icsDevicePrereq()},
			Adapter: func(in map[string]string) ([]string, error) {
				return []string{"modbus-read", "--read-only", in["target"]}, nil
			},
			Normalize: normalizeModbusRead,
		},
	}
}

var icsProtocols = []string{"modbus", "bacnet", "dnp3", "s7comm", "ethernet/ip", "profinet"}

func normalizeICSProto(raw ExecResult, in map[string]string) ([]Finding, error) {
	low := strings.ToLower(raw.Output)
	var fs []Finding
	for _, p := range icsProtocols {
		if strings.Contains(low, p) {
			fs = append(fs, Finding{Severity: "info", Status: StatusFound, Confidence: "tool-asserted",
				Title: "Industrial protocol observed: " + p, Evidence: []Evidence{{Kind: "command", Detail: "scapy (passive)"}}})
		}
	}
	if len(fs) == 0 {
		return []Finding{{Severity: "info", Status: StatusClean, Confidence: "tool-asserted",
			Title: "No industrial protocols identified in the capture", Evidence: []Evidence{{Kind: "command", Detail: "scapy (passive)"}}}}, nil
	}
	return fs, nil
}

func normalizeModbusRead(raw ExecResult, in map[string]string) ([]Finding, error) {
	if strings.TrimSpace(raw.Output) == "" {
		return []Finding{{Severity: "info", Status: StatusNotAssessable, Confidence: "needs-review",
			Title: "no response from the Modbus endpoint", Evidence: []Evidence{{Kind: "command", Detail: "pymodbus (read-only)"}}}}, nil
	}
	return []Finding{{Severity: "info", Status: StatusFound, Confidence: "validated",
		Title: "Modbus registers read (read-only)", Detail: firstLine(raw.Output),
		Evidence: []Evidence{{Kind: "output-excerpt", Detail: firstLine(raw.Output)}}}}, nil
}
