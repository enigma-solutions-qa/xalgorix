// Package wireless enumerates the radio adapters (Wi-Fi + Bluetooth) that are
// visible to THIS process, for the Wi-Fi/Bluetooth specialist assessment.
//
// It is deliberately honest about hardware: it reports only interfaces the
// running process can actually see in /sys, plus best-effort monitor-mode
// capability from `iw`. In the default dashboard container (bridge network, no
// NET_ADMIN, no device passthrough) that set is empty — callers surface that as
// "no radio visible to the scanner" rather than pretending a scan can run. The
// adapters become visible when the binary runs with host radio access (the
// wireless sidecar: --net host --cap-add NET_ADMIN,NET_RAW + the USB dongle),
// which is where a Wi-Fi/Bluetooth assessment actually executes.
//
// Nothing here changes host state: it never brings an interface up/down, never
// switches a mode, never touches rfkill. Enumeration is read-only; `iw ... info`
// is a query, not a mutation.
package wireless

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Adapter is one radio interface the process can see.
type Adapter struct {
	Name           string `json:"name"`             // wlan0, wlx00c0cabe238f, hci0
	Kind           string `json:"kind"`             // "wifi" | "bluetooth"
	Driver         string `json:"driver,omitempty"` // iwlwifi, rtl8812au, ...
	MAC            string `json:"mac,omitempty"`
	State          string `json:"state,omitempty"`        // operstate: up/down/unknown
	Phy            string `json:"phy,omitempty"`          // phy0 (wifi only)
	Bus            string `json:"bus,omitempty"`          // usb | pci (wifi only)
	MonitorCapable bool   `json:"monitor_capable"`        // phy supports monitor mode
	CurrentMode    string `json:"current_mode,omitempty"` // managed | monitor | ...
}

// Inventory is the full set of radios visible to the process, with an honest
// radio_access flag + reason so the UI can distinguish "no hardware" from
// "scanner has no radio access".
type Inventory struct {
	RadioAccess bool      `json:"radio_access"`
	Reason      string    `json:"reason,omitempty"`
	WiFi        []Adapter `json:"wifi"`
	Bluetooth   []Adapter `json:"bluetooth"`
}

const netSysDir = "/sys/class/net"
const btSysDir = "/sys/class/bluetooth"

// List enumerates the Wi-Fi and Bluetooth adapters visible to this process.
// Read-only and best-effort: any sub-probe that fails leaves its field empty
// rather than failing the whole call.
func List(ctx context.Context) Inventory {
	inv := Inventory{WiFi: []Adapter{}, Bluetooth: []Adapter{}}
	if w := listWiFi(ctx); w != nil {
		inv.WiFi = w
	}
	if b := listBluetooth(); b != nil {
		inv.Bluetooth = b
	}

	switch {
	case len(inv.WiFi) > 0 || len(inv.Bluetooth) > 0:
		inv.RadioAccess = true
	default:
		inv.RadioAccess = false
		inv.Reason = "No radio adapters are visible to the scanner. Wireless " +
			"assessment runs in the wireless sidecar, which needs host radio " +
			"access (--net host, NET_ADMIN/NET_RAW, and the USB adapter passed " +
			"through). Start the sidecar, or plug in a supported adapter."
	}
	return inv
}

func listWiFi(ctx context.Context) []Adapter {
	entries, err := os.ReadDir(netSysDir)
	if err != nil {
		return nil
	}
	var out []Adapter
	for _, e := range entries {
		name := e.Name()
		base := filepath.Join(netSysDir, name)
		// A Wi-Fi netdev has a phy80211 symlink; plain eth/lo do not.
		if !pathExists(filepath.Join(base, "phy80211")) {
			continue
		}
		a := Adapter{Name: name, Kind: "wifi"}
		a.MAC = strings.ToLower(readTrim(filepath.Join(base, "address")))
		a.State = readTrim(filepath.Join(base, "operstate"))
		a.Driver = symlinkBase(filepath.Join(base, "device", "driver"))
		a.Bus = symlinkBase(filepath.Join(base, "device", "subsystem"))
		a.Phy = readTrim(filepath.Join(base, "phy80211", "name"))
		if a.Phy == "" {
			a.Phy = symlinkBase(filepath.Join(base, "phy80211"))
		}
		a.CurrentMode = iwDevType(ctx, name)
		a.MonitorCapable = iwPhyHasMonitor(ctx, a.Phy)
		out = append(out, a)
	}
	return out
}

func listBluetooth() []Adapter {
	entries, err := os.ReadDir(btSysDir)
	if err != nil {
		return nil
	}
	var out []Adapter
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "hci") {
			continue
		}
		base := filepath.Join(btSysDir, name)
		out = append(out, Adapter{
			Name: name,
			Kind: "bluetooth",
			MAC:  strings.ToUpper(readTrim(filepath.Join(base, "address"))),
		})
	}
	return out
}

// iwDevType returns the current interface type (managed/monitor/...) via
// `iw dev <name> info`. Empty if iw is absent or the probe fails.
func iwDevType(ctx context.Context, name string) string {
	out, ok := runIW(ctx, "dev", name, "info")
	if !ok {
		return ""
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "type ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "type "))
		}
	}
	return ""
}

// iwPhyHasMonitor reports whether the phy advertises monitor in its supported
// interface modes via `iw phy <phy> info`. Best-effort: false if unknown.
func iwPhyHasMonitor(ctx context.Context, phy string) bool {
	if phy == "" {
		return false
	}
	out, ok := runIW(ctx, "phy", phy, "info")
	if !ok {
		return false
	}
	sc := bufio.NewScanner(strings.NewReader(out))
	inModes := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "Supported interface modes:") {
			inModes = true
			continue
		}
		if inModes {
			// The mode list is indented "* monitor" lines; a non-"*" line ends it.
			if !strings.HasPrefix(line, "*") {
				inModes = false
				continue
			}
			if strings.Contains(line, "monitor") {
				return true
			}
		}
	}
	return false
}

func runIW(ctx context.Context, args ...string) (string, bool) {
	iw, err := exec.LookPath("iw")
	if err != nil {
		return "", false
	}
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, iw, args...).CombinedOutput()
	if err != nil {
		return "", false
	}
	return string(out), true
}

func pathExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func readTrim(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// symlinkBase resolves a /sys symlink and returns the final path element
// (e.g. .../driver -> .../iwlwifi => "iwlwifi"), empty on failure.
func symlinkBase(p string) string {
	dst, err := os.Readlink(p)
	if err != nil {
		return ""
	}
	return filepath.Base(dst)
}
