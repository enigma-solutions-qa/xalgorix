# Wireless sidecar — Wi-Fi/Bluetooth specialist radio access

The Wi-Fi/Bluetooth specialist (discipline **C**) is hardware-dependent: its
tools (`aircrack-ng`, `airodump-ng`, `wifite`, `reaver`, `kismet`, `hcitool`,
`bluetoothctl`, …) need a real radio. The main dashboard container runs on a
**bridge** network, **non-privileged**, with **no device passthrough**, so it
sees no wireless adapter at all — running radio tools there would fail or, worse,
appear to "pass" with nothing behind it.

The **wireless sidecar** is the one place with host radio access. The dashboard
enumerates its adapters and routes the specialist's radio commands to it, bound
to the adapter the operator picks in the launcher. Everything else about the
scan still runs in the main dashboard.

```
browser ──► dashboard (:9137, bridge, no radio)
                │  GET /api/wireless/adapters         ─┐ proxied with the
                │  radio commands from terminal tool  ─┘ shared Bearer token
                ▼
            wireless sidecar (:9139, --net host, NET_ADMIN/NET_RAW, USB adapter)
                • enumerates /sys/class/net + iw + hciN
                • runs ONE allowlisted radio tool per request, bound to the iface
```

## What makes it honest

- The adapter list is only what the sidecar can actually see. With no sidecar
  configured (or none reachable) the picker shows "No wireless adapter is visible
  to the scanner", never a fake menu.
- A radio command issued when the sidecar is down returns a `[WIRELESS] …` notice
  and the agent is told never to report a wireless result that no radio produced.
- The broker runs a **single allowlisted radio tool** per request — no pipes,
  redirection, or chaining — so a valid token can't turn it into a general
  command runner even though it holds `NET_ADMIN`/`NET_RAW`.

## Run the sidecar

It reuses the production image (Kali-based: the wireless toolset is already
installed). Pick a shared token both sides will use:

```bash
TOKEN=$(openssl rand -hex 24)

docker run -d --name enigma-wireless \
  --restart unless-stopped \
  --net host \
  --cap-add NET_ADMIN --cap-add NET_RAW \
  --device /dev/bus/usb \
  -e XALGORIX_WIRELESS_TOKEN="$TOKEN" \
  -e XALGORIX_WIRELESS_BIND=0.0.0.0 \
  -e XALGORIX_NO_AUTO_UPDATE=1 \
  xalgorix-webterm:arui --wireless-agent --port 9139
```

- `--net host` is what makes the host's `wlan*`/`hci*` visible; a USB adapter is
  reached through `--device /dev/bus/usb` (or pass the specific `/dev/bus/usb/NNN/MMM`).
- `XALGORIX_WIRELESS_BIND=0.0.0.0` lets the bridged dashboard reach it via
  `host.docker.internal`. The endpoint is token-gated; still, keep the host
  firewalled — do not expose :9139 off the machine.
- The token is **required**; the sidecar refuses to start without it.

## Point the dashboard at it

Add to the dashboard container's environment (same token) and recreate it:

```
-e XALGORIX_WIRELESS_AGENT=http://host.docker.internal:9139
-e XALGORIX_WIRELESS_TOKEN=<the same TOKEN>
```

With both set, the Wi-Fi/Bluetooth specialist page shows the sidecar's adapters,
and radio commands during a discipline-C scan run on the sidecar, bound to the
chosen interface (also exported to the command as `$XALGORIX_WIRELESS_IFACE`).

## Verify

```bash
# From the host (token required):
curl -s -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:9139/api/wireless/adapters | jq

# A read-only radio probe through the broker:
curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"command":"iw dev wlan0 info","iface":"wlan0","timeout_sec":10}' \
  http://127.0.0.1:9139/api/wireless/exec | jq
```

## Safety

Wi-Fi/Bluetooth assessment is **ATTENDED-ONLY**. Monitor mode, deauth, and
handshake capture are active RF operations — only run them against networks you
are authorised to test, with a human present. The sidecar does not auto-enable
RF posture (`rfkill` is intentionally not on the broker's allowlist).
