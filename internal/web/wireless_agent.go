package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/xalgord/xalgorix/v4/internal/config"
	"github.com/xalgord/xalgorix/v4/internal/wireless"
)

// wireless_agent.go is the minimal radio broker run by the wireless sidecar
// (xalgorix --wireless-agent). The sidecar is the ONE place with host radio
// access (--net host, NET_ADMIN/NET_RAW, the USB adapter passed through); the
// broker lets the main dashboard enumerate the real adapters and lets a
// Wi-Fi/Bluetooth scan execute its radio commands here, bound to the chosen
// interface.
//
// Hardening: every command is checked against the radio-tool allowlist
// (wireless.IsWirelessCommand) before it runs, so a valid token never turns the
// broker into a general command runner. A shared Bearer token is REQUIRED — the
// broker refuses to start without one, because with --net host it is reachable
// beyond loopback.

const (
	envWirelessBind       = "XALGORIX_WIRELESS_BIND"  // default 0.0.0.0
	envWirelessAgentToken = "XALGORIX_WIRELESS_TOKEN" // shared Bearer token (required)
	wirelessExecMaxOutput = 2 << 20                   // 2 MiB cap on returned output
)

// StartWirelessAgent runs the broker HTTP server. Blocks until the server exits.
func StartWirelessAgent(cfg *config.Config, port int) error {
	token := strings.TrimSpace(os.Getenv(envWirelessAgentToken))
	if token == "" {
		return fmt.Errorf("wireless sidecar refuses to start without %s set (a shared Bearer token the main dashboard presents)", envWirelessAgentToken)
	}
	bind := strings.TrimSpace(os.Getenv(envWirelessBind))
	if bind == "" {
		bind = "0.0.0.0"
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSONStatus(w, http.StatusOK, map[string]string{"status": "ok", "role": "wireless-agent"})
	})
	mux.HandleFunc("/api/wireless/adapters", wirelessAgentAuth(token, handleWirelessAgentAdapters))
	mux.HandleFunc("/api/wireless/exec", wirelessAgentAuth(token, handleWirelessAgentExec))

	addr := fmt.Sprintf("%s:%d", bind, port)
	log.Printf("Enigma Security wireless sidecar (radio broker) → http://%s", addr)
	log.Printf("Radio access: enumerating adapters and executing allowlisted radio tools only.")
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	return srv.ListenAndServe()
}

// wirelessAgentAuth gates a handler on the shared Bearer token.
func wirelessAgentAuth(token string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if got == "" || got != token {
			writeJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

func handleWirelessAgentAdapters(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	writeJSONStatus(w, http.StatusOK, wireless.List(ctx))
}

func handleWirelessAgentExec(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONStatus(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req wireless.ExecRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, wireless.ExecResponse{Error: "invalid request body"})
		return
	}
	req.Command = strings.TrimSpace(req.Command)
	if req.Command == "" {
		writeJSONStatus(w, http.StatusBadRequest, wireless.ExecResponse{Error: "empty command"})
		return
	}
	// The built-in GATT client: parsed strictly and run in-process, no shell.
	if wireless.IsGATTCommand(req.Command) {
		hci, mac, err := wireless.ParseGATTCommand(req.Command)
		if err != nil {
			writeJSONStatus(w, http.StatusBadRequest, wireless.ExecResponse{Error: err.Error()})
			return
		}
		timeout := time.Duration(req.TimeoutSec) * time.Second
		if timeout <= 0 || timeout > 2*time.Minute {
			timeout = 2 * time.Minute
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		out, err := wireless.RunGATT(ctx, hci, mac)
		resp := wireless.ExecResponse{Output: out}
		if err != nil {
			resp.ExitCode = 1
			resp.Output = err.Error() + "\n" + out
		}
		writeJSONStatus(w, http.StatusOK, resp)
		return
	}
	// Allowlist + no-shell-control guard: the broker runs a single radio tool,
	// never arbitrary or chained shell, even with a valid token.
	if !wireless.IsSimpleRadioCommand(req.Command) {
		writeJSONStatus(w, http.StatusForbidden, wireless.ExecResponse{
			Error: "rejected: the sidecar runs a single allowlisted radio tool with no pipes/redirection/chaining. " +
				"Run the radio tool alone (binary seen: " + wireless.PrimaryBinary(req.Command) + ") and parse its output on your side.",
		})
		return
	}

	timeout := time.Duration(req.TimeoutSec) * time.Second
	if timeout <= 0 || timeout > 30*time.Minute {
		timeout = 15 * time.Minute
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "bash", "-c", req.Command)
	cmd.Env = append(os.Environ(), "XALGORIX_WIRELESS_IFACE="+req.Iface)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}

	out, err := cmd.CombinedOutput()
	if len(out) > wirelessExecMaxOutput {
		out = append(out[:wirelessExecMaxOutput], []byte("\n[truncated]")...)
	}
	resp := wireless.ExecResponse{Output: string(out), ExitCode: 0}
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			resp.ExitCode = ee.ExitCode()
		} else {
			resp.ExitCode = -1
			resp.Output += "\n[exec error: " + err.Error() + "]"
		}
	}
	writeJSONStatus(w, http.StatusOK, resp)
}
