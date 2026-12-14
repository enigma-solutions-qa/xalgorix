package web

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/wireless"
)

// wireless_api.go serves the radio-adapter inventory for the Wi-Fi/Bluetooth
// specialist (discipline C). The dashboard's assessment form uses it to let the
// operator pick the adapter a wireless assessment runs against.
//
// Two roles, selected by env, keep the honest-hardware contract intact:
//
//   - Main dashboard (bridge network, no radio): if XALGORIX_WIRELESS_AGENT is
//     set it reverse-proxies to the wireless sidecar's identical endpoint
//     (authenticated with XALGORIX_WIRELESS_TOKEN as a machine Bearer token), so
//     the picker lists the sidecar's real adapters. With no agent configured it
//     enumerates locally — which, in the default container, is correctly empty.
//
//   - Wireless sidecar (--net host, NET_ADMIN/NET_RAW, USB adapter passed
//     through): enumerates locally and sees the host's wlan*/hci* adapters.
//
// Read-only: it never changes interface state, mode, or rfkill.

const (
	envWirelessAgent = "XALGORIX_WIRELESS_AGENT" // sidecar base URL, e.g. http://host.docker.internal:9139
	envWirelessToken = "XALGORIX_WIRELESS_TOKEN" // shared machine Bearer token for the sidecar
)

// handleWirelessAdapters serves GET /api/wireless/adapters.
func (s *Server) handleWirelessAdapters(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	if agent := strings.TrimSpace(os.Getenv(envWirelessAgent)); agent != "" {
		if inv, ok := proxyWirelessAdapters(r.Context(), agent, os.Getenv(envWirelessToken)); ok {
			writeJSONStatus(w, http.StatusOK, inv)
			return
		}
		// Sidecar configured but unreachable: report honestly instead of
		// falling back to the (empty) local view, which would hide the fault.
		writeJSONStatus(w, http.StatusOK, wireless.Inventory{
			RadioAccess: false,
			WiFi:        []wireless.Adapter{},
			Bluetooth:   []wireless.Adapter{},
			Reason: "The wireless sidecar (" + agent + ") is not reachable. " +
				"Start it with host radio access, then retry.",
		})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	writeJSONStatus(w, http.StatusOK, wireless.List(ctx))
}

// proxyWirelessAdapters fetches the inventory from the sidecar. Returns ok=false
// on any transport/status error so the caller can report the fault.
func proxyWirelessAdapters(ctx context.Context, agent, token string) (wireless.Inventory, bool) {
	var inv wireless.Inventory
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	url := strings.TrimRight(agent, "/") + "/api/wireless/adapters"
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, url, nil)
	if err != nil {
		return inv, false
	}
	if t := strings.TrimSpace(token); t != "" {
		req.Header.Set("Authorization", "Bearer "+t)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return inv, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return inv, false
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&inv); err != nil {
		return inv, false
	}
	return inv, true
}
