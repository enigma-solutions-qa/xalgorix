package terminal

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/scanctx"
	"github.com/xalgord/xalgorix/v4/internal/wireless"
)

// wireless.go routes a Wi-Fi/Bluetooth specialist's radio commands to the
// wireless sidecar. The main scanner container has no radio (bridge network, no
// NET_ADMIN, no device passthrough), so running aircrack-ng/wifite/kismet there
// would fail silently or lie. When the scan has an operator-chosen adapter and a
// radio command is issued, it is executed on the sidecar instead — the only
// place the hardware lives — bound to that interface.
//
// Only commands whose primary binary is on the radio-tool allowlist are routed;
// everything else (curl, nmap, parsers) runs locally as normal.

const (
	envWirelessAgent = "XALGORIX_WIRELESS_AGENT" // sidecar base URL
	envWirelessToken = "XALGORIX_WIRELESS_TOKEN" // shared machine Bearer token
)

// maybeRunWireless intercepts a radio command for a wireless-specialist scan.
// handled is false when the command should run locally as usual (no adapter
// chosen, or not a radio command).
func maybeRunWireless(contextID, command string) (out string, code int, handled bool) {
	sc := scanctx.Get(normalizeContextID(contextID))
	if sc == nil {
		return "", 0, false
	}
	iface := sc.WirelessIface()
	if iface == "" {
		return "", 0, false
	}
	if !wireless.IsWirelessCommand(command) {
		return "", 0, false
	}

	agent := strings.TrimSpace(os.Getenv(envWirelessAgent))
	if agent == "" {
		return "[WIRELESS] No wireless sidecar is configured (XALGORIX_WIRELESS_AGENT), " +
			"so radio tools cannot run: the scanner container has no radio access. " +
			"Start the wireless sidecar with host radio access and the adapter " +
			"passed through, then retry. Do NOT report a wireless result as if the " +
			"tool ran — it did not.", 1, true
	}

	resp, err := runWirelessViaBroker(sc.Ctx, agent, os.Getenv(envWirelessToken), iface, command)
	if err != nil {
		return fmt.Sprintf("[WIRELESS] Could not reach the wireless sidecar (%s): %v. "+
			"The radio command did not run; do not claim a wireless result.", agent, err), 1, true
	}
	if resp.Error != "" {
		return fmt.Sprintf("[WIRELESS] Sidecar refused the command on %s: %s", iface, resp.Error), 1, true
	}
	header := fmt.Sprintf("[WIRELESS] Ran on sidecar adapter %s:\n", iface)
	return header + resp.Output, resp.ExitCode, true
}

func runWirelessViaBroker(parent context.Context, agent, token, iface, command string) (wireless.ExecResponse, error) {
	var out wireless.ExecResponse
	if parent == nil {
		parent = context.Background()
	}
	// Radio captures (airodump/kismet) run long; give the broker a generous cap
	// and let it enforce its own per-command timeout.
	ctx, cancel := context.WithTimeout(parent, 20*time.Minute)
	defer cancel()

	body, err := json.Marshal(wireless.ExecRequest{Command: command, Iface: iface, TimeoutSec: 900})
	if err != nil {
		return out, err
	}
	url := strings.TrimRight(agent, "/") + "/api/wireless/exec"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json")
	if t := strings.TrimSpace(token); t != "" {
		req.Header.Set("Authorization", "Bearer "+t)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("sidecar returned HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return out, err
	}
	return out, nil
}
