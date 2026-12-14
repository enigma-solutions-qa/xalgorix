package wireless

import "strings"

// ExecRequest is the broker's POST /api/wireless/exec body: run one radio
// command, bound to Iface, on the sidecar that has the adapter.
type ExecRequest struct {
	Command    string `json:"command"`
	Iface      string `json:"iface"`
	TimeoutSec int    `json:"timeout_sec,omitempty"`
}

// ExecResponse is the broker's reply: the command's combined output, its exit
// code, and a transport/validation error if the command never ran.
type ExecResponse struct {
	Output   string `json:"output"`
	ExitCode int    `json:"exit_code"`
	Error    string `json:"error,omitempty"`
}

// radioBinaries is the allowlist of radio tool binaries a Wi-Fi/Bluetooth
// assessment may run on the wireless sidecar. It is both the classifier the
// terminal tool uses to decide what to route to the sidecar, and the exec guard
// the broker enforces — so the broker can never be driven into running an
// arbitrary command, even on loopback with a valid token.
//
// rfkill is deliberately excluded: unblocking a radio changes host RF posture,
// which the specialist's mandatory_restrictions forbid auto-enabling.
var radioBinaries = map[string]bool{
	// Wi-Fi
	"aircrack-ng": true, "airodump-ng": true, "airmon-ng": true,
	"aireplay-ng": true, "airbase-ng": true, "besside-ng": true,
	"wifite": true, "reaver": true, "bully": true, "wash": true,
	"kismet": true, "hcxdumptool": true, "hcxpcapngtool": true,
	"mdk3": true, "mdk4": true, "cowpatty": true, "pyrit": true,
	"horst": true, "iw": true, "iwlist": true, "iwconfig": true,
	"bettercap": true,
	// Bluetooth
	"hcitool": true, "hciconfig": true, "bluetoothctl": true,
	"l2ping": true, "sdptool": true, "gatttool": true, "btmon": true,
	"crackle": true, "btlejack": true, "spooftooph": true, "bluing": true,
	"ubertooth-rx": true, "ubertooth-scan": true, "ubertooth-util": true,
	"ubertooth-btle": true,
}

// IsWirelessCommand reports whether the primary binary of a shell command is a
// radio tool from the allowlist. It skips a leading sudo, `timeout <dur>`, and
// `VAR=value` env assignments so the real tool is classified. Used by the
// terminal tool to decide ROUTING — a radio command (even a piped one) is sent
// to the sidecar rather than run locally against no radio. The broker then
// applies the stricter IsSimpleRadioCommand guard before executing anything.
func IsWirelessCommand(cmd string) bool {
	bin := PrimaryBinary(cmd)
	return bin != "" && radioBinaries[bin]
}

// shellControl are the metacharacters that could chain, redirect, or substitute
// another command into a bash -c invocation.
const shellControl = "|&;<>`$()\n{}"

// IsSimpleRadioCommand is the broker's EXECUTION guard: the command must be a
// single allowlisted radio invocation with no shell control operators, so a
// valid token can never drive the broker (which has host radio caps) into
// running an arbitrary or chained command. A radio tool piped into a parser is
// rejected — the agent runs the radio tool alone here and parses the returned
// output on its own side.
func IsSimpleRadioCommand(cmd string) bool {
	if strings.ContainsAny(cmd, shellControl) {
		return false
	}
	return IsWirelessCommand(cmd)
}

// PrimaryBinary returns the base name of the first real binary in a command,
// skipping a leading sudo, `timeout <dur>`, and VAR=value assignments. Returns
// "" if it cannot be determined (e.g. the command starts with a shell
// metacharacter or pipeline).
func PrimaryBinary(cmd string) string {
	fields := strings.Fields(cmd)
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		switch {
		case f == "sudo" || f == "command" || f == "exec":
			continue
		case f == "timeout":
			// Skip "timeout" plus its flags and the duration(s): any following
			// "-flag" tokens and bare duration values (e.g. "-k 5 300"), until
			// the real command token.
			for i+1 < len(fields) {
				next := fields[i+1]
				if strings.HasPrefix(next, "-") || isDuration(next) {
					i++
					continue
				}
				break
			}
			continue
		case strings.Contains(f, "=") && !strings.HasPrefix(f, "-") && !strings.ContainsAny(f, "/"):
			// VAR=value env assignment before the binary.
			continue
		default:
			// Reject anything that is not a bare command token.
			if strings.ContainsAny(f, "|&;<>(){}`$") {
				return ""
			}
			base := f
			if idx := strings.LastIndexByte(base, '/'); idx >= 0 {
				base = base[idx+1:]
			}
			return base
		}
	}
	return ""
}

// isDuration reports whether a token is a bare timeout duration like "300",
// "1.5", "120s", "5m". Used to skip timeout's duration argument(s).
func isDuration(s string) bool {
	if s == "" {
		return false
	}
	// Optional trailing unit.
	if u := s[len(s)-1]; u == 's' || u == 'm' || u == 'h' || u == 'd' {
		s = s[:len(s)-1]
	}
	if s == "" {
		return false
	}
	dot := false
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
		case r == '.' && !dot:
			dot = true
		default:
			return false
		}
	}
	return true
}
