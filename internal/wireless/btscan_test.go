package wireless

import "testing"

func TestParseHCIScan(t *testing.T) {
	out := "Scanning ...\n\tAA:BB:CC:DD:EE:FF\tMyPhone\n\t11:22:33:44:55:66\t\n\taa:bb:cc:dd:ee:ff\tDup\n"
	devs := ParseHCIScan(out)
	if len(devs) != 2 {
		t.Fatalf("got %d devices, want 2: %+v", len(devs), devs)
	}
	if devs[0].MAC != "AA:BB:CC:DD:EE:FF" || devs[0].Name != "MyPhone" {
		t.Errorf("dev0 = %+v", devs[0])
	}
	if devs[1].Name != "" {
		t.Errorf("unnamed device kept with empty name, got %q", devs[1].Name)
	}
}

func TestBTHCIDown(t *testing.T) {
	for _, s := range []string{
		"Can't open device hci0: No such device",
		"Device is not available",
		"Network is down",
		"Input/output error",
	} {
		if !BTHCIDown(s) {
			t.Errorf("BTHCIDown(%q) = false, want true", s)
		}
	}
	if BTHCIDown("Scanning ...\n\tAA:BB:CC:DD:EE:FF\tPhone\n") {
		t.Error("clean scan output misdetected as HCI-down")
	}
}

func TestAssessBT(t *testing.T) {
	devs := []BTDevice{{MAC: "AA:BB:CC:DD:EE:FF", Name: "MyPhone"}, {MAC: "11:22:33:44:55:66"}}
	fs := AssessBT(devs)
	if len(fs) != 2 {
		t.Fatalf("got %d findings, want 2", len(fs))
	}
	if fs[0].Severity != "info" || fs[1].Severity != "low" {
		t.Errorf("severities = %s/%s, want info/low (unnamed device)", fs[0].Severity, fs[1].Severity)
	}
	if fs[0].BSSID != "AA:BB:CC:DD:EE:FF" {
		t.Errorf("finding not keyed to device MAC: %+v", fs[0])
	}
}
