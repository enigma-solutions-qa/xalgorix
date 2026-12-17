package web

import (
	"os/exec"
	"strings"
)

// tool_resolve.go maps a catalog tool label to the executable that provides it.
// Catalog labels are what operators know a tool by, and some are package or
// project names (impacket, sleuthkit's "tsk") rather than something on PATH.
// This is display-only: it feeds GET /api/tools and runs nothing.

// toolExecutables lists the real executables for labels that are not themselves
// the binary name, in order of preference. A label that is absent here is its own
// executable. The label is only tried when listed, so "set" can never match an
// unrelated program of that name.
var toolExecutables = map[string][]string{
	"afl++":            {"afl-fuzz"},
	"bac0":             {"bacnet-python"},
	"bloodhound":       {"bloodhound-ce-python", "bloodhound-python", "bloodhound"},
	"caldera":          {"caldera-server"},
	"can-utils":        {"candump", "cansend"},
	"giskard":          {"giskard-python", "giskard"},
	"impacket":         {"impacket-secretsdump", "secretsdump.py"},
	"inspect-ai":       {"inspect"},
	"libimobiledevice": {"ideviceinfo", "idevice_id"},
	"netexec":          {"netexec", "nxc"},
	"plaso":            {"log2timeline.py", "log2timeline"},
	"pwntools":         {"pwn"},
	"pyrit":            {"pyrit-python"},
	"radare2":          {"radare2", "r2"},
	"ragas":            {"ragas", "ragas-python"},
	"ropgadget":        {"ROPgadget"},
	"scoutsuite":       {"scout"},
	"set":              {"setoolkit"},
	"sipvicious":       {"svmap", "svwar"},
	"sliver":           {"sliver-client", "sliver-server"},
	"testssl.sh":       {"testssl.sh", "testssl"},
	"tsk":              {"fls", "tsk_recover"},
	"vol":              {"vol", "vol.py"},
	"xfreerdp":         {"xfreerdp", "xfreerdp3"},
}

// toolMissingReasons explains labels whose absence is expected, where "not on
// PATH" alone would read as a broken install.
var toolMissingReasons = map[string]string{
	"atomic-red-team": "test definitions (data files), no executable",
	"gatttool":        "removed from current BlueZ releases",
	"playwright":      "library, no executable on PATH",
	"pwndbg":          "gdb plugin, no launcher on PATH",
	"pymodbus":        "Python library, no executable",
}

type toolResolution struct {
	Executable string // the binary found; empty when missing
	Path       string // its PATH location; empty when missing
	Reason     string // why it is missing; empty when found
}

// resolveTool finds the executable behind a catalog label on this process's PATH.
func resolveTool(label string) toolResolution {
	candidates := toolExecutables[label]
	if len(candidates) == 0 {
		candidates = []string{label}
	}
	for _, bin := range candidates {
		if path, err := exec.LookPath(bin); err == nil {
			return toolResolution{Executable: bin, Path: path}
		}
	}
	reason := toolMissingReasons[label]
	if reason == "" {
		reason = strings.Join(candidates, " / ") + " not found on PATH"
	}
	return toolResolution{Reason: reason}
}
