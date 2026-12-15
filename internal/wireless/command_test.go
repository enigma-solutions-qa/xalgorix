package wireless

import "testing"

func TestIsWirelessCommand(t *testing.T) {
	cases := []struct {
		cmd  string
		want bool
	}{
		{"airodump-ng wlan0mon", true},
		{"sudo aircrack-ng -w list.txt cap.pcap", true},
		{"timeout 120 wifite --kill", true},
		{"timeout -k 5 300 kismet -c wlan1", true},
		{"BAND=5 airodump-ng --band a wlan0", true},
		{"/usr/sbin/iw dev wlan0 scan", true},
		{"hcitool lescan", true},
		{"bluetoothctl scan on", true},
		// Non-radio tools must NOT route to the sidecar.
		{"nmap -sV 10.0.0.1", false},
		{"curl https://example.com", false},
		{"cat /tmp/out.txt", false},
		{"", false},
		{"$(aircrack-ng)", false},      // starts with a substitution, not a bare binary
		{"rfkill unblock wifi", false}, // rfkill is intentionally not allowlisted
		// Routing is first-binary based, so a piped radio command still routes to
		// the sidecar (where the broker then refuses it — see below).
		{"airodump-ng wlan0 | tee out", true},
	}
	for _, c := range cases {
		if got := IsWirelessCommand(c.cmd); got != c.want {
			t.Errorf("IsWirelessCommand(%q) = %v, want %v", c.cmd, got, c.want)
		}
	}
}

func TestIsSimpleRadioCommand(t *testing.T) {
	cases := []struct {
		cmd  string
		want bool
	}{
		{"airodump-ng wlan0mon", true},
		{"sudo aircrack-ng -w list.txt cap.pcap", true},
		{"timeout 120 wifite --kill", true},
		// Anything that could chain/redirect/substitute another command is
		// rejected by the broker, even with an allowlisted first binary.
		{"airodump-ng wlan0 | tee out", false},
		{"aircrack-ng cap.pcap; rm -rf /tmp/x", false},
		{"airodump-ng wlan0 && nc host 1 </dev/null", false},
		{"airodump-ng $(whoami)", false},
		{"airodump-ng wlan0 > /tmp/out", false},
		{"nmap 10.0.0.1", false}, // not a radio tool at all
	}
	for _, c := range cases {
		if got := IsSimpleRadioCommand(c.cmd); got != c.want {
			t.Errorf("IsSimpleRadioCommand(%q) = %v, want %v", c.cmd, got, c.want)
		}
	}
}

func TestPrimaryBinary(t *testing.T) {
	cases := map[string]string{
		"sudo airmon-ng start wlan0":             "airmon-ng",
		"/usr/bin/wifite":                        "wifite",
		"timeout 60 reaver -i wlan0mon -b AA:BB": "reaver",
		"echo hi | grep x":                       "echo", // first binary; pipeline caught by IsSimpleRadioCommand
	}
	for cmd, want := range cases {
		if got := PrimaryBinary(cmd); got != want {
			t.Errorf("PrimaryBinary(%q) = %q, want %q", cmd, got, want)
		}
	}
}
